// Copyright 2024-2026 Netcracker Technology Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package regogen

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/util"

	"authz-agent/internal/jsonpath"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regogen/spectables"
)

// ReplayTransport returns a transport that answers the call of each GENERAL
// or FILTERED PIP of the input in with a response that nc.pip.record reads
// back as the value [Project] was given for the PIP's operand. It replays
// values a recording resolved, such as those of the corpus, through the
// generated functions. A call it has no response for, or whose value no
// response gives, such as ABSENT, which only an anonymous request gives
// without a call, fails as a transport error, so its record reads ERROR;
// the errors name each value of a call that no response gives. Two PIPs
// whose calls are one HTTP request, with different values recorded, are an
// error too: one service gives one request one answer, so no replay
// reproduces the recording, and the request fails for both.
func ReplayTransport(in *Input) (http.RoundTripper, []error) {
	t := replay{}
	if in.calls == nil {
		return t, nil
	}
	var errs []error
	owner := map[string]string{}
	for _, r := range in.refs {
		q := in.calls.Get(strTerm(r.ID))
		v, ok := in.pipValues[r.ID]
		if r.pip == nil || q == nil || !ok || q.Get(strTerm(queryState)) != nil {
			continue
		}
		var req struct {
			Method  string `json:"method"`
			URL     string `json:"url"`
			Body    any    `json:"body"`
			Encoded string `json:"_pip_body"`
		}
		if err := util.UnmarshalJSON([]byte(q.String()), &req); err != nil {
			continue
		}
		if req.Encoded != "" {
			if err := util.UnmarshalJSON([]byte(req.Encoded), &req.Body); err != nil {
				errs = append(errs, fmt.Errorf("%s: decode the request body: %w", r.ID, err))
				continue
			}
		}
		u, err := url.Parse(req.URL)
		if err != nil {
			// nc.http.send fails before the transport, whatever was recorded
			errs = append(errs, fmt.Errorf("%s: replay: the call fails before it is sent: %w", r.ID, err))
			continue
		}
		// the url as RoundTrip reads it back from the request
		key, err := replayKey(req.Method, u.String(), req.Body)
		if err != nil {
			continue
		}
		status, body, err := pipAnswer(v, r.pipPath)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.ID, err))
		}
		a := replayAnswer{status, body, err}
		if prev, ok := t[key]; ok && prev != a {
			err = fmt.Errorf("replay: %s and %s send one request %s with different values recorded", owner[key], r.ID, key)
			errs = append(errs, err)
			a = replayAnswer{err: err}
		}
		owner[key] = r.ID
		t[key] = a
	}
	return t, errs
}

type replayAnswer struct {
	status int
	body   string
	err    error
}

type replay map[string]replayAnswer

func (t replay) RoundTrip(r *http.Request) (*http.Response, error) {
	var body any
	if r.Body != nil {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		if len(raw) > 0 {
			if err := util.UnmarshalJSON(raw, &body); err != nil {
				return nil, err
			}
		}
	}
	key, err := replayKey(r.Method, r.URL.String(), body)
	if err != nil {
		return nil, err
	}
	a, ok := t[key]
	switch {
	case !ok:
		return nil, fmt.Errorf("replay: no recorded value for %s", key)
	case a.err != nil:
		return nil, a.err
	}
	return &http.Response{StatusCode: a.status, Body: io.NopCloser(strings.NewReader(a.body)),
		Header: http.Header{}, Request: r}, nil
}

func replayKey(method, url string, body any) (string, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	return method + " " + url + " " + string(b), nil
}

// pipAnswer returns the status and the body of a response that
// [pipResolve] reads as v, with path jp, which [pipPath] gives, selecting the
// value from the body. A value no response gives is an error.
func pipAnswer(v Resolved, jp string) (int, string, error) {
	var body jsonvalue.Value
	switch v.State {
	case spectables.StateError:
		return http.StatusServiceUnavailable, "", nil
	case spectables.StatePIPNull:
		return http.StatusOK, "null", nil
	case spectables.StatePIPEmpty:
		body = []jsonvalue.Value{}
	case spectables.StateSingleOdd:
		body = v.Value
	case spectables.StateValue:
		switch x := v.Value.(type) {
		case string:
			// a string as the whole body reads as a null body, a list of one
			// string as the string
			body = x
			if jp == "" {
				body = []jsonvalue.Value{x}
			}
		case nil:
			// a body that repeats null gives null in state VALUE
			body = []jsonvalue.Value{nil, nil}
		case []jsonvalue.Value:
			body = x
			if !v.PIPList {
				// a body that repeats the list gives it as one value
				body = []jsonvalue.Value{x, x}
			}
		case *jsonvalue.Object:
			if jp == "" {
				return 0, "", fmt.Errorf("replay: no body without jsonPath gives the object %s", jsonvalue.Encode(x))
			}
			body = x
		case bool, jsonvalue.Number:
			body = x
		default:
			return 0, "", fmt.Errorf("replay: no body gives the value %s in state VALUE", jsonvalue.Encode(x))
		}
	default:
		return 0, "", fmt.Errorf("replay: no response gives the state %s", v.State)
	}
	if jp != "" {
		p, err := jsonpath.CompileRootKey(strings.TrimPrefix(jp, rootPath))
		if err != nil {
			return 0, "", fmt.Errorf("replay: the path %q: %w", jp, err)
		}
		names, ok := p.Keys()
		if !ok {
			return 0, "", fmt.Errorf("replay: the path %q is not a chain of member keys", jp)
		}
		for i := len(names) - 1; i >= 0; i-- {
			o := jsonvalue.NewObject()
			o.Set(names[i], body)
			body = o
		}
	}
	return http.StatusOK, jsonvalue.Encode(body), nil
}

// replayOf returns the transport and the errors of [ReplayTransport] for a
// request of a module with condition and the GENERAL PIPs pips, where values
// gives the PIPs their values.
func replayOf(t *testing.T, condition, pips string, values map[string]Resolved) (http.RoundTripper, []error) {
	t.Helper()
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", condition, pips), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	in, err := Project(m, Request{Body: Body{Operation: "read", ResourceType: "doc"}, Tenant: "t1", Values: values})
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	return ReplayTransport(in)
}

// ReplayTransport refuses a recording no transport can replay, naming the
// PIP: a value no response gives, and two PIPs that send one request with
// different values. A test
// that replays such a recording would read an answer the recording never
// gave.
func TestReplayTransportRefusesARecordingItCannotReplay(t *testing.T) {
	const g = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/x", "requestAttributes": {"k": "v"}}`
	const h = `{"name": "subject.h", "pipType": "GENERAL", "url": "http://g/x", "requestAttributes": {"k": "v"}}`
	value := func(s string) Resolved { return Resolved{State: "VALUE", Value: s} }
	for _, tc := range []struct {
		name, condition, pips string
		values                map[string]Resolved
		want                  []string
	}{
		{"a value no response gives", "subject.g == 'a'", g,
			map[string]Resolved{`["subj","g"]`: {State: "ABSENT"}}, []string{"subject.g", "ABSENT"}},
		{"two PIPs that send one request with different values", "subject.g == 'a' OR subject.h == 'b'", g + "," + h,
			map[string]Resolved{`["subj","g"]`: value("a"), `["subj","h"]`: value("b")},
			[]string{"subject.g", "subject.h", "different values"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, errs := replayOf(t, tc.condition, tc.pips, tc.values)
			text := fmt.Sprint(errs)
			for _, w := range tc.want {
				if !strings.Contains(text, w) {
					t.Errorf("ReplayTransport errors = %s, want an error holding %s", text, w)
				}
			}
		})
	}
}

// The control of the refusals: two PIPs that send one request with one value
// recorded replay without an error and answer that request, and a request no
// PIP sends fails.
func TestReplayTransportAnswersARecordedRequestOnly(t *testing.T) {
	const g = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/x", "requestAttributes": {"k": "v"}}`
	const h = `{"name": "subject.h", "pipType": "GENERAL", "url": "http://g/x", "requestAttributes": {"k": "v"}}`
	a := Resolved{State: "VALUE", Value: "a"}
	tr, errs := replayOf(t, "subject.g == 'a' OR subject.h == 'b'", g+","+h,
		map[string]Resolved{`["subj","g"]`: a, `["subj","h"]`: a})
	if len(errs) > 0 {
		t.Fatalf("ReplayTransport errors = %v, want none", errs)
	}
	const body = `{"requestAttributes": {"k": "v"}}`
	sent, err := http.NewRequest(http.MethodPost, "http://g/x", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := tr.RoundTrip(sent); err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("RoundTrip of the request both PIPs send = %v, %v; want 200", resp, err)
	}
	other, err := http.NewRequest(http.MethodPost, "http://g/other", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := tr.RoundTrip(other); err == nil || !strings.Contains(err.Error(), "no recorded value") {
		t.Errorf("RoundTrip of a request no PIP sends = %v, %v; want an error holding %q", resp, err, "no recorded value")
	}
}

// The module makes no call for a url that package net/url does not parse, so
// the source fails before the request reaches a transport.
func TestAURLThatDoesNotParseIsNotCalled(t *testing.T) {
	for _, tc := range []struct {
		name, url string
		called    bool
	}{
		{"a port that is not a number", "http://g:port/x", false},
		{"a numeric port", "http://g:8080/x", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pips := `{"name": "subject.g", "pipType": "GENERAL", "url": "` + tc.url + `"}`
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g == 'a'", pips),
				table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			in, err := Project(m, Request{Body: Body{Operation: "read", ResourceType: "doc"}, Tenant: "t1",
				Values: map[string]Resolved{`["subj","g"]`: {State: "VALUE", Value: "a"}}})
			if err != nil {
				t.Fatalf("Project: %v", err)
			}
			for _, r := range in.refs {
				if r.pip == nil || r.pip.Name != "subject.g" {
					continue
				}
				q := in.calls.Get(strTerm(r.ID))
				if q == nil {
					t.Fatalf("Project gave no q for subject.g with url %s", tc.url)
				}
				if called := q.Get(strTerm(queryState)) == nil; called != tc.called {
					t.Errorf("call of subject.g with url %s made = %t, want %t; q = %v", tc.url, called, tc.called, q)
				}
				return
			}
			t.Fatalf("Project read no PIP subject.g")
		})
	}
}

func TestReplayTransport_UsesTheWholeEncodedBody(t *testing.T) {
	list := "[" + strings.Repeat("1,", 1024) + "2]"
	pips := `{"name":"subject.g","pipType":"GENERAL","url":"http://g/x","requestAttributes":{"key":` + list + `}}`
	tr, errs := replayOf(t, "subject.g == 'a'", pips, map[string]Resolved{`["subj","g"]`: {State: "VALUE", Value: "a"}})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for _, tc := range []struct {
		list    string
		matched bool
	}{{list, true}, {strings.TrimSuffix(list, "2]") + "3]", false}} {
		req, err := http.NewRequest(http.MethodPost, "http://g/x", strings.NewReader(`{"requestAttributes":{"key":`+tc.list+`}}`))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if resp != nil {
			if closeErr := resp.Body.Close(); closeErr != nil {
				t.Errorf("closing replay response: %v", closeErr)
			}
		}
		if (err == nil) != tc.matched {
			t.Errorf("replay with last element %s returned %v, want matched %v", tc.list[len(tc.list)-2:], err, tc.matched)
		}
	}
}
