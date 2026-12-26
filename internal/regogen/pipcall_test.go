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
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/tester"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regobuiltins/regotest"
	"authz-agent/internal/regogen/refusalcases"
	"authz-agent/internal/regogen/spectables"
)

// pipCase is one Rego test of the function of the PIP subject.g: the
// response a mock of nc.http.send gives, the request the mock answers, if
// any, and the state the record of the PIP must have.
type pipCase struct {
	name string
	// want is the request the mock answers, as Rego, without its cache_key;
	// "" answers any request. Another request gets status 500, whose record
	// is ERROR.
	want     string
	response string
	state    string
	// allow, when set, is whether the rule subject.g == 'acc-7' allows:
	// "true" or "false".
	allow string
}

// runPIPCases generates the module of a rule over subject.g, declared by
// decl, projects req, and runs each case as a test of OPA's runner that
// replaces nc.http.send with its mock. It returns the outcome of each case
// by name: "pass", "fail", or the error.
func runPIPCases(t *testing.T, decl string, req Request, cases []pipCase) map[string]string {
	t.Helper()
	tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g == 'acc-7'", decl)
	m, err := Generate(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	var fn string
	for _, r := range m.Refs {
		if r.pip != nil {
			fn = "pip_" + r.Var
		}
	}
	if fn == "" {
		t.Fatalf("the module has no function of a PIP:\n%s", m.Text)
	}
	// the record comes from the mock; the projection still wants a value
	if req.Values == nil {
		req.Values = map[string]Resolved{}
	}
	req.Values[`["subj","g"]`] = resolved(t, "VALUE", `"acc-7"`)
	req.Body = Body{Operation: "read", ResourceType: "doc", Resource: req.Body.Resource, HasResource: req.Body.HasResource}
	in, err := Project(m, req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "package pip_test\n\nimport data.%s\n\ndoc := %v\n\n", DefaultOptions().Package, in.Value())
	for i, c := range cases {
		cond := ""
		if c.want != "" {
			cond = ` if object.remove(q, {"cache_key"}) == ` + c.want
			fmt.Fprintf(&b, "mock_%d(q) := {\"status_code\": 500, \"raw_body\": \"\"} if object.remove(q, {\"cache_key\"}) != %s\n\n", i, c.want)
		}
		fmt.Fprintf(&b, "mock_%d(q) := %s%s\n\n", i, c.response, cond)
		fmt.Fprintf(&b, "got_%d := s if s := %s.%s.state with input as doc with nc.http.send as mock_%d\n\n",
			i, DefaultOptions().Package, fn, i)
		fmt.Fprintf(&b, "allow_%d if %s.allow with input as doc with nc.http.send as mock_%d\n\n",
			i, DefaultOptions().Package, i)
		switch c.allow {
		case "true":
			fmt.Fprintf(&b, "test_%d if {\n\tgot_%d == %q\n\tallow_%d\n}\n\n", i, i, c.state, i)
		case "false":
			fmt.Fprintf(&b, "test_%d if {\n\tgot_%d == %q\n\tnot allow_%d\n}\n\n", i, i, c.state, i)
		default:
			fmt.Fprintf(&b, "test_%d if got_%d == %q\n\n", i, i, c.state)
		}
	}
	mods := map[string]*ast.Module{}
	for name, text := range map[string]string{"gen.rego": m.Text, "pip_test.rego": b.String()} {
		mod, err := ast.ParseModule(name, text)
		if err != nil {
			t.Fatalf("ParseModule(%s): %v\n%s", name, err, text)
		}
		mods[name] = mod
	}
	extra := []*tester.Builtin{{Decl: PIPRecordDecl, Func: pipRecordFunction()},
		{Decl: JSONPathDecl, Func: jsonPathFunction()}}
	// a test that reaches the network fails: the token is refused
	h := &regobuiltins.HTTP{Token: func() (string, error) { return "", fmt.Errorf("the test sends no request") }}
	ctx := in.Context(regobuiltins.WithCalls(h.Context(context.Background())))
	ch, err := tester.NewRunner().AddCustomBuiltins(append(regotest.Builtins(), extra...)).SetModules(mods).
		RunTests(ctx, nil)
	if err != nil {
		t.Fatalf("RunTests: %v", err)
	}
	got := map[string]string{}
	for r := range ch {
		var i int
		if _, err := fmt.Sscanf(r.Name, "test_%d", &i); err != nil {
			t.Fatalf("test %s: %v", r.Name, err)
		}
		switch {
		case r.Error != nil:
			got[cases[i].name] = "error: " + r.Error.Error()
		case r.Fail:
			got[cases[i].name] = "fail"
			// the state the record has, and the request the mock got
			rs, err := rego.New(append(Builtins(), rego.Query(fmt.Sprintf("[data.pip_test.got_%d, object.get(data.pip_test, \"allow_%d\", false), data.pip_test.doc.pq]", i, i)),
				rego.ParsedModule(mods["gen.rego"]), rego.ParsedModule(mods["pip_test.rego"]))...).Eval(ctx)
			if err == nil && len(rs) == 1 {
				got[cases[i].name] += fmt.Sprintf(": [state, allow, requests] is %v", rs[0].Expressions[0].Value)
			}
		default:
			got[cases[i].name] = "pass"
		}
	}
	return got
}

// checkPIPCases runs the cases and fails the test for each that does not
// pass, with the module of the tests.
func checkPIPCases(t *testing.T, decl string, req Request, cases []pipCase) {
	t.Helper()
	got := runPIPCases(t, decl, req, cases)
	for _, c := range cases {
		if got[c.name] != "pass" {
			t.Errorf("%s: %s, want the record of subject.g in state %s and allow %q for the response %s", c.name,
				got[c.name], c.state, c.allow, c.response)
		}
	}
}

// subjectValues gives the subject's attribute id the JSON value id.
func subjectValues(t *testing.T, id string) map[string]Resolved {
	return map[string]Resolved{`["subj","id"]`: resolved(t, "VALUE", id)}
}

// TestPIPFunction_ReadsTheResponse: the function of a GENERAL PIP reads the
// response of its call as the agent profile does. A failed call, a status
// other than 200, and a body that is not JSON, which the recorded answers
// read as a null body, are ERROR. An empty body, null, an object, and a
// string are PIP_NULL; a number and a boolean are the value; a list of
// one value other than a string is SINGLE_ODD. An empty list is PIP_EMPTY, and a
// list of strings is the value, its duplicates dropped.
func TestPIPFunction_ReadsTheResponse(t *testing.T) {
	ok := func(raw string) string {
		r := fmt.Sprintf(`{"status_code": 200, "raw_body": %q`, raw)
		if json, err := jsonvalue.Decode([]byte(raw)); err == nil {
			r += fmt.Sprintf(`, "body": %s`, jsonvalue.Encode(json))
		}
		return r + "}"
	}
	checkPIPCases(t, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"}`,
		Request{Values: map[string]Resolved{}}, []pipCase{
			{name: "a list of one string", response: ok(`["acc-7"]`), state: "VALUE", allow: "true"},
			{name: "a list of one string twice", response: ok(`["acc-7", "acc-7"]`), state: "VALUE", allow: "true"},
			{name: "a list of two strings", response: ok(`["acc-7", "acc-8"]`), state: "VALUE", allow: "false"},
			// one number written two ways is one value, where an answer of
			// that number alone, [7], is SINGLE_ODD
			{name: "a list of one number written two ways", response: ok(`[5, 5.0]`), state: "VALUE"},
			{name: "an empty list", response: ok(`[]`), state: "PIP_EMPTY"},
			{name: "a null body", response: ok(`null`), state: "PIP_NULL"},
			{name: "an object", response: ok(`{"id": "acc-7"}`), state: "PIP_NULL"},
			{name: "a string", response: ok(`"acc-7"`), state: "PIP_NULL"},
			{name: "a body that is not JSON", response: ok(`acc-7`), state: "ERROR"},
			{name: "status 200 with an empty body", response: ok(``), state: "PIP_NULL"},
			{name: "a boolean", response: ok(`true`), state: "VALUE"},
			{name: "a number", response: ok(`7`), state: "VALUE"},
			{name: "a list of one null", response: ok(`[null]`), state: "SINGLE_ODD"},
			{name: "a list of one number", response: ok(`[7]`), state: "SINGLE_ODD"},
			{name: "a list of one object", response: ok(`[{"id": "acc-7"}]`), state: "SINGLE_ODD"},
			{name: "status 503", response: `{"status_code": 503, "raw_body": "[\"acc-7\"]", "body": ["acc-7"]}`,
				state: "ERROR"},
			{name: "status 404", response: `{"status_code": 404, "raw_body": ""}`, state: "ERROR"},
			{name: "status 204 without a body", response: `{"status_code": 204, "raw_body": ""}`, state: "ERROR"},
			{name: "status 204 with a body", response: `{"status_code": 204, "raw_body": "[\"acc-7\"]", "body": ["acc-7"]}`,
				state: "ERROR"},
			{name: "status 203", response: `{"status_code": 203, "raw_body": "[\"acc-7\"]", "body": ["acc-7"]}`,
				state: "ERROR"},
			{name: "status 201", response: `{"status_code": 201, "raw_body": "[\"acc-7\"]", "body": ["acc-7"]}`,
				state: "ERROR"},
			{name: "status 302", response: `{"status_code": 302, "raw_body": "[\"acc-7\"]", "body": ["acc-7"]}`,
				state: "ERROR"},
			{name: "a timeout", response: `{"status_code": 0, "error": {"code": "timeout", "message": "m"}}`,
				state: "ERROR"},
			{name: "no token of the agent", response: `{"status_code": 0, "error": {"code": "no_token", "message": "m"}}`,
				state: "ERROR"},
		})
}

// TestPIPFunction_ReadsTheJSONPathOfTheResponse: a PIP of type JSON reads
// the value its jsonPath selects, from the root whether or not the path opens
// with $, and a null or nothing selected is PIP_NULL.
func TestPIPFunction_ReadsTheJSONPathOfTheResponse(t *testing.T) {
	resp := func(body string) string {
		return fmt.Sprintf(`{"status_code": 200, "raw_body": %q, "body": %s}`, body, body)
	}
	for _, jp := range []string{"$.a.b", "a.b"} {
		t.Run(jp, func(t *testing.T) {
			checkPIPCases(t, fmt.Sprintf(`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g",
				"type": "JSON", "jsonPath": %q}`, jp), Request{Values: map[string]Resolved{}}, []pipCase{
				{name: "a string selected", response: resp(`{"a": {"b": "acc-7"}}`), state: "VALUE", allow: "true"},
				{name: "a null selected", response: resp(`{"a": {"b": null}}`), state: "PIP_NULL"},
				{name: "nothing selected", response: resp(`{"a": {}}`), state: "PIP_NULL"},
				{name: "the path below the root's member a", response: resp(`{"x": {"a": {"b": "acc-7"}}}`),
					state: "PIP_NULL"},
			})
		})
	}
}

// TestPIPFunction_ReadsALeadingBracketAsAMember: a jsonPath that opens with
// ['key'], with or without $, reads the member key of the response.
func TestPIPFunction_ReadsALeadingBracketAsAMember(t *testing.T) {
	resp := func(body string) string {
		return fmt.Sprintf(`{"status_code": 200, "raw_body": %q, "body": %s}`, body, body)
	}
	for _, jp := range []string{`$['a']`, `['a']`, `$['a'].b`} {
		t.Run(jp, func(t *testing.T) {
			body := `{"a": "acc-7"}`
			if strings.HasSuffix(jp, ".b") {
				body = `{"a": {"b": "acc-7"}}`
			}
			checkPIPCases(t, fmt.Sprintf(`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g",
				"type": "JSON", "jsonPath": %q}`, jp), Request{Values: map[string]Resolved{}}, []pipCase{
				{name: "the member selected", response: resp(body), state: "VALUE", allow: "true"},
				{name: "no such member", response: resp(`{"b": "acc-7"}`), state: "PIP_NULL"},
			})
		})
	}
}

// The request a declaration sends. The mock answers ["acc-7"] only to the
// request each case names, so the record is VALUE only for that request.
const answer = `{"status_code": 200, "raw_body": "[\"acc-7\"]", "body": ["acc-7"]}`

// TestPIPFunction_SendsTheRequestOfTheDeclaration covers what a request of
// the declaration carries: the url with the subject's value in place of its
// placeholder, the method, the tenant and the declared headers the request
// has, and requestAttributes with each string that is one placeholder
// replaced by its value, null for an object of the resource, objects of the
// declaration included, and every other value as written.
func TestPIPFunction_SendsTheRequestOfTheDeclaration(t *testing.T) {
	req := Request{Values: subjectValues(t, `"u1"`), Tenant: "t1",
		Headers: map[string]string{"x-corr": "c1", "authorization": "Bearer caller", "tenant": "t2"},
		Body:    Body{Resource: mustDecode(t, `{"a": "r1", "b": {"x": "y"}, "c": ["z"], "n": 7}`), HasResource: true}}
	tests := []struct {
		name, decl, want string
	}{
		{
			name: "a placeholder in the url and declared headers",
			decl: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.id}",
				"headers": " X-Corr , Authorization,tenant,x-absent"}`,
			want: `{"method": "POST", "url": "http://g/u/u1", "headers": {"Tenant": "t1", "x-corr": "c1"},
				"raise_error": false, "pip": "subject.g", "body": {"requestAttributes": null}}`,
		},
		{
			name: "a header the agent sets ahead of one it forwards",
			decl: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "headers": "Authorization,X-Corr"}`,
			want: `{"method": "POST", "url": "http://g", "headers": {"Tenant": "t1", "x-corr": "c1"},
				"raise_error": false, "pip": "subject.g", "body": {"requestAttributes": null}}`,
		},
		{
			name: "placeholders in requestAttributes",
			decl: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes":
				{"id": "${subject.id}", "n": {"r": "${resource.a}"}, "in_text": "x ${subject.id}",
				 "list": ["${subject.id}"], "rt": "${resourceType}", "other": "${request.id}"}}`,
			want: `{"method": "POST", "url": "http://g", "headers": {"Tenant": "t1"}, "raise_error": false,
				"pip": "subject.g", "body": {"requestAttributes": {"id": "u1", "n": {"r": "r1"},
				"in_text": "x ${subject.id}", "list": ["${subject.id}"], "rt": "${resourceType}",
				"other": "${request.id}"}}}`,
		},
		{
			name: "a placeholder that selects an object of the resource, or the resource, is null",
			decl: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes":
				{"object": "${resource.b}", "resource": "${resource}", "list": "${resource.c}"}}`,
			want: `{"method": "POST", "url": "http://g", "headers": {"Tenant": "t1"}, "raise_error": false,
				"pip": "subject.g", "body": {"requestAttributes": {"object": null, "resource": null, "list": ["z"]}}}`,
		},
		{
			name: "a number, written or selected from the resource, goes as a number",
			decl: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes":
				{"lit": 5, "r": "${resource.n}", "l": [1.5]}}`,
			want: `{"method": "POST", "url": "http://g", "headers": {"Tenant": "t1"}, "raise_error": false,
				"pip": "subject.g", "body": {"requestAttributes": {"lit": 5, "r": 7, "l": [1.5]}}}`,
		},
		{
			name: "empty requestAttributes go as written",
			decl: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes": {}}`,
			want: `{"method": "POST", "url": "http://g", "headers": {"Tenant": "t1"}, "raise_error": false,
				"pip": "subject.g", "body": {"requestAttributes": {}}}`,
		},
		{
			// the agent puts in what the subject is, where legacy fails the tenant
			name: "subject.isM2M in requestAttributes",
			decl: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes":
				{"m": "${subject.isM2M}"}}`,
			want: `{"method": "POST", "url": "http://g", "headers": {"Tenant": "t1"}, "raise_error": false,
				"pip": "subject.g", "body": {"requestAttributes": {"m": false}}}`,
		},
		{
			name: "GET carries no body",
			decl: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "httpMethod": "get",
				"requestAttributes": {"id": "${subject.id}"}}`,
			want: `{"method": "GET", "url": "http://g", "headers": {"Tenant": "t1"}, "raise_error": false,
				"pip": "subject.g"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkPIPCases(t, tt.decl, req, []pipCase{{name: tt.name, want: tt.want, response: answer, state: "VALUE"}})
		})
	}
	t.Run("subject.isM2M of an M2M subject", func(t *testing.T) {
		checkPIPCases(t, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes":
			{"m": "${subject.isM2M}"}}`, Request{Values: map[string]Resolved{}, M2M: true}, []pipCase{{
			name: "M2M", want: `{"method": "POST", "url": "http://g", "headers": {}, "raise_error": false,
				"pip": "subject.g", "body": {"requestAttributes": {"m": true}}}`, response: answer, state: "VALUE"}})
	})
	for _, tt := range []struct{ name, state, sent string }{
		{"subject.roles without the claim in requestAttributes", "PIP_NULL", `null`},
		{"subject.roles of an empty list in requestAttributes", "EMPTY_COLL", `[]`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := Request{Values: map[string]Resolved{`["subj","roles"]`: resolved(t, tt.state, "")}}
			checkPIPCases(t, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes":
				{"r": "${subject.roles}"}}`, req, []pipCase{{name: tt.state,
				want: `{"method": "POST", "url": "http://g", "headers": {}, "raise_error": false, "pip": "subject.g",
					"body": {"requestAttributes": {"r": ` + tt.sent + `}}}`, response: answer, state: "VALUE"}})
		})
	}
	t.Run("a HEADER PIP in requestAttributes", func(t *testing.T) {
		const decl = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes":
			{"h": "${subject.hd}", "n": "${subject.hn}"}},
			{"name": "subject.hd", "pipType": "HEADER", "header": "X-H", "defaultValue": "hdef"},
			{"name": "subject.hn", "pipType": "HEADER", "header": "X-N"}`
		body := func(h, n string) string {
			return `{"method": "POST", "url": "http://g", "headers": {}, "raise_error": false, "pip": "subject.g",
				"body": {"requestAttributes": {"h": ` + h + `, "n": ` + n + `}}}`
		}
		checkPIPCases(t, decl, Request{Values: map[string]Resolved{},
			Headers: map[string]string{"x-h": "a, b", "x-n": "c"}}, []pipCase{{name: "the headers as they stand",
			want: body(`"a, b"`, `"c"`), response: answer, state: "VALUE"}})
		checkPIPCases(t, decl, Request{Values: map[string]Resolved{}, Headers: map[string]string{}}, []pipCase{{
			name: "the default, or null without one", want: body(`"hdef"`, `null`), response: answer, state: "VALUE"}})
	})
	t.Run("an empty collection and an absent value in requestAttributes", func(t *testing.T) {
		req := Request{Values: map[string]Resolved{`["subj","id"]`: resolved(t, "EMPTY_COLL", ""),
			`["subj","name"]`: resolved(t, "ABSENT", "")}}
		checkPIPCases(t, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes":
			{"id": "${subject.id}", "name": "${subject.name}"}}`, req, []pipCase{{name: "empty and absent",
			want: `{"method": "POST", "url": "http://g", "headers": {}, "raise_error": false, "pip": "subject.g",
				"body": {"requestAttributes": {"id": [], "name": null}}}`, response: answer, state: "VALUE"}})
	})
}

// The operands a module asks [Project] for are the placeholders the request
// substitutes in the decoded requestAttributes, in no defined order.
func TestModule_PlaceholdersAreThoseOfTheDecodedRequestAttributes(t *testing.T) {
	tests := []struct {
		name, attributes string
		want             []string
	}{
		{"a placeholder as written", `{"id": "${subject.id}"}`, []string{`["subj","id"]`}},
		{"a placeholder written with an escape", `{"id": "\u0024{subject.id}"}`, []string{`["subj","id"]`}},
		{"a placeholder in a nested object", `{"n": {"r": "${subject.id}"}}`, []string{`["subj","id"]`}},
		{"a placeholder after subject.isM2M", `{"a": "${subject.isM2M}", "b": "${subject.id}"}`,
			[]string{`["subj","id"]`}},
		{"a placeholder in a list", `{"l": ["${subject.id}"]}`, nil},
		{"a placeholder among other text", `{"t": "x ${subject.id}"}`, nil},
		{"a placeholder a repeated member replaces", `{"o": {"id": "${subject.id}", "id": "lit"}}`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g == 'acc-7'",
				`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes": `+tt.attributes+`}`)
			m, err := Generate(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if got := slices.Sorted(slices.Values(m.Placeholders())); !slices.Equal(got, tt.want) {
				t.Errorf("Placeholders() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestPIPFunction_ReadsATokenPlaceholderFromTheClaims: a TOKEN PIP that only
// a placeholder reads takes its value from the subject's claims: the claim,
// the default value split at commas, and [] for a claim path that selects no
// element. A default that is false, 0, "", [], or {} applies to no claim, so
// an absent claim with it sends null and a claim path that selects no element
// sends [].
func TestPIPFunction_ReadsATokenPlaceholderFromTheClaims(t *testing.T) {
	claims, ok := mustDecode(t, `{"department": "finance", "groups": []}`).(*jsonvalue.Object)
	if !ok {
		t.Fatal("the claims are not an object")
	}
	const decl = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes":
			{"v": "${subject.dept}", "x": "${subject.listed}", "d": "${subject.none}", "e": "${subject.lacking}",
			 "f": "${subject.falsy}", "z": "${subject.zero}"}},
		{"name": "subject.dept", "pipType": "TOKEN", "claim": "department"},
		{"name": "subject.listed", "pipType": "TOKEN", "claim": "absent", "defaultValue": "d1,d2"},
		{"name": "subject.none", "pipType": "TOKEN", "claim": "$..x"},
		{"name": "subject.lacking", "pipType": "TOKEN", "claim": "absent"},
		{"name": "subject.falsy", "pipType": "TOKEN", "claim": "absent", "defaultValue": false},
		{"name": "subject.zero", "pipType": "TOKEN", "claim": "$..x", "defaultValue": 0}`
	checkPIPCases(t, decl, Request{Values: map[string]Resolved{}, Claims: claims}, []pipCase{{
		name: "the claims", response: answer, state: "VALUE",
		want: `{"method": "POST", "url": "http://g", "headers": {}, "raise_error": false, "pip": "subject.g",
			"body": {"requestAttributes": {"v": "finance", "x": ["d1", "d2"], "d": [], "e": null,
				"f": null, "z": []}}}`}})
}

// TestPIPFunction_ReadsABracketPlaceholderFromTheMemberResource: a
// placeholder ${resource['x']} reads x of the member resource of the
// resource, as a condition's resource['x'] does.
func TestPIPFunction_ReadsABracketPlaceholderFromTheMemberResource(t *testing.T) {
	const decl = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes":
		{"v": "${resource['x']}"}}`
	for name, tc := range map[string]struct{ resource, want string }{
		"in the member resource": {`{"resource": {"x": "m"}, "x": "top"}`, `"m"`},
		"only at the top":        {`{"x": "top"}`, `null`},
	} {
		t.Run(name, func(t *testing.T) {
			req := Request{Values: map[string]Resolved{},
				Body: Body{Resource: mustDecode(t, tc.resource), HasResource: true}}
			checkPIPCases(t, decl, req, []pipCase{{name: name, response: answer, state: "VALUE",
				want: `{"method": "POST", "url": "http://g", "headers": {}, "raise_error": false, "pip": "subject.g",
					"body": {"requestAttributes": {"v": ` + tc.want + `}}}`}})
		})
	}
}

// TestPIPFunction_ForwardsTheIncomingTokenItNames: the Incoming-Token of
// the request goes to a PIP whose headers name it, and to no other.
func TestPIPFunction_ForwardsTheIncomingTokenItNames(t *testing.T) {
	req := Request{Values: map[string]Resolved{}, Headers: map[string]string{}, IncomingToken: "Bearer user"}
	t.Run("named", func(t *testing.T) {
		checkPIPCases(t, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "headers": "Incoming-Token"}`,
			req, []pipCase{{name: "named", response: answer, state: "VALUE",
				want: `{"method": "POST", "url": "http://g", "headers": {"incoming-token": "Bearer user"},
					"raise_error": false, "pip": "subject.g", "body": {"requestAttributes": null}}`}})
	})
	t.Run("named, none received", func(t *testing.T) {
		req := Request{Values: map[string]Resolved{}, Headers: map[string]string{}}
		checkPIPCases(t, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "headers": "Incoming-Token"}`,
			req, []pipCase{{name: "none received", response: answer, state: "VALUE",
				want: `{"method": "POST", "url": "http://g", "headers": {}, "raise_error": false,
					"pip": "subject.g", "body": {"requestAttributes": null}}`}})
	})
	t.Run("not named", func(t *testing.T) {
		checkPIPCases(t, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "headers": "x-other"}`,
			req, []pipCase{{name: "not named", response: answer, state: "VALUE",
				want: `{"method": "POST", "url": "http://g", "headers": {}, "raise_error": false,
					"pip": "subject.g", "body": {"requestAttributes": null}}`}})
	})
}

// TestPIPCall_ReadsTheAnswerInTheCodingTheAgentAsksFor: a PIP that names
// Accept-Encoding among its headers does not receive the caller's, which may
// ask for br, so a service that answers in the coding asked for answers in
// gzip, which the agent reads.
func TestPIPCall_ReadsTheAnswerInTheCodingTheAgentAsksFor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch accept := r.Header.Get("Accept-Encoding"); {
		case strings.Contains(accept, "br"):
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write(brotliStored(t, []byte(`["acc-7"]`)))
		case strings.Contains(accept, "gzip"):
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			_, _ = zw.Write([]byte(`["acc-7"]`))
			_ = zw.Close()
		default:
			_, _ = w.Write([]byte(`["acc-7"]`))
		}
	}))
	defer srv.Close()
	tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g == 'acc-7'", fmt.Sprintf(
		`{"name": "subject.g", "pipType": "GENERAL", "url": %q, "httpMethod": "GET", "headers": "Accept-Encoding"}`,
		srv.URL))
	m, err := Generate(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	var fn string
	for _, r := range m.Refs {
		if r.pip != nil {
			fn = "pip_" + r.Var
		}
	}
	in, err := Project(m, Request{Body: Body{Operation: "read", ResourceType: "doc"},
		Headers: map[string]string{"accept-encoding": "gzip, deflate, br"},
		// the record comes from the call; the projection still wants a value
		Values: map[string]Resolved{`["subj","g"]`: resolved(t, "VALUE", `"acc-7"`)}})
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	h := &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}
	ctx := in.Context(regobuiltins.WithCalls(h.Context(context.Background())))
	query := fmt.Sprintf("[data.%[1]s.%[2]s.state, data.%[1]s.allow]", DefaultOptions().Package, fn)
	rs, err := rego.New(append(Builtins(), rego.Query(query), rego.Module("gen.rego", m.Text),
		rego.ParsedInput(in.Value()))...).Eval(ctx)
	if err != nil || len(rs) != 1 {
		t.Fatalf("Eval(%s) = %v, %v", query, rs, err)
	}
	if got, want := fmt.Sprint(rs[0].Expressions[0].Value), "[VALUE true]"; got != want {
		t.Errorf("[state of subject.g, allow] = %s, want %s for the body [\"acc-7\"], which the caller's "+
			"Accept-Encoding: gzip, deflate, br would have had in br", got, want)
	}
}

// A value of ${subject.id} made of the unreserved characters of RFC 3986
// goes into the url as written, the same text percent-encoding would give.
func TestPIPFunction_PutsTheValuesOfTheURLInAsWritten(t *testing.T) {
	const (
		inPath  = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/r28s/${subject.id}/roles"}`
		inQuery = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u?id=${subject.id}"}`
	)
	tests := []struct{ name, decl, id, url string }{
		{"every unreserved character in the path", inPath, `aZ09-._~`, `http://g/r28s/aZ09-._~/roles`},
		{"every unreserved character in the query", inQuery, `aZ09-._~`, `http://g/u?id=aZ09-._~`},
		{"dots inside a segment", inPath, `a..`, `http://g/r28s/a../roles`},
		{"three dots", inPath, `...`, `http://g/r28s/.../roles`},
		{"a value after a complete escape of the url", `{"name": "subject.g", "pipType": "GENERAL",
			"url": "http://g/%41${subject.id}"}`, `2E`, `http://g/%412E`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := Request{Values: map[string]Resolved{`["subj","id"]`: {State: "VALUE", Value: tt.id}}}
			checkPIPCases(t, tt.decl, req, []pipCase{{name: tt.name, response: answer, state: "VALUE",
				want: `{"method": "POST", "url": "` + tt.url + `", "headers": {}, "raise_error": false,
					"pip": "subject.g", "body": {"requestAttributes": null}}`}})
		})
	}
}

// TestPIPFunction_FilteredAndUntypedPIPsAreGeneral: a FILTERED PIP and a
// PIP without pipType send the request of a GENERAL one and read its
// response the same way.
func TestPIPFunction_FilteredAndUntypedPIPsAreGeneral(t *testing.T) {
	const want = `{"method": "POST", "url": "http://g/u/u1", "headers": {}, "raise_error": false,
		"pip": "subject.g", "body": {"requestAttributes": null}}`
	for name, decl := range map[string]string{
		"FILTERED":   `{"name": "subject.g", "pipType": "FILTERED", "url": "http://g/u/${subject.id}"}`,
		"no pipType": `{"name": "subject.g", "url": "http://g/u/${subject.id}"}`,
	} {
		t.Run(name, func(t *testing.T) {
			checkPIPCases(t, decl, Request{Values: subjectValues(t, `"u1"`)}, []pipCase{
				{name: name, want: want, response: answer, state: "VALUE", allow: "true"},
				{name: name + ", an object", want: want, state: "PIP_NULL",
					response: `{"status_code": 200, "raw_body": "{}", "body": {}}`},
			})
		})
	}
}

// TestPIPFunction_MakesNoCall: where the agent does not call the PIP, its
// record has the state of the case. The mock answers every request with a
// value, so a record of state ERROR shows that no call was made.
func TestPIPFunction_MakesNoCall(t *testing.T) {
	const (
		general = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.id}/roles"}`
		inQuery = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u?id=${subject.id}"}`
	)
	tests := []struct {
		name, decl string
		req        Request
		state      string
	}{
		{"an anonymous request", general, Request{Values: subjectValues(t, `"u1"`), Anonymous: true}, "ABSENT"},
		{"a service account", general, Request{Values: subjectValues(t, `"u1"`),
			Claims: mustDecode(t, `{"preferred_username": "service-account-x"}`).(*jsonvalue.Object)}, "ERROR"},
		{"a token of level external", general, Request{Values: subjectValues(t, `"u1"`),
			Claims: mustDecode(t, `{"level": "External"}`).(*jsonvalue.Object)}, "ERROR"},
		{"a token of level m2m", general, Request{Values: subjectValues(t, `"u1"`),
			Claims: mustDecode(t, `{"level": "M2M"}`).(*jsonvalue.Object)}, "ERROR"},
		{"a / in the value", general, Request{Values: subjectValues(t, `"a/b"`)}, "ERROR"},
		{"a ? in the value", general, Request{Values: subjectValues(t, `"r28?x"`)}, "ERROR"},
		{"a # in the value", general, Request{Values: subjectValues(t, `"r28#x"`)}, "ERROR"},
		{"a & in the value in the query", inQuery, Request{Values: subjectValues(t, `"a&all=true"`)}, "ERROR"},
		{"a % in the value", general, Request{Values: subjectValues(t, `"a%20b"`)}, "ERROR"},
		{"a percent-encoded dot segment", general, Request{Values: subjectValues(t, `"%2E%2E"`)}, "ERROR"},
		{"a ; in the value", general, Request{Values: subjectValues(t, `"bob;x"`)}, "ERROR"},
		{"a + in the value in the query", inQuery, Request{Values: subjectValues(t, `"a+b"`)}, "ERROR"},
		{"a space in the value", general, Request{Values: subjectValues(t, `"u 1"`)}, "ERROR"},
		{"a letter outside ASCII in the value", general, Request{Values: subjectValues(t, `"é"`)}, "ERROR"},
		{"an empty value", general, Request{Values: subjectValues(t, `""`)}, "ERROR"},
		{"an empty value in the query", inQuery, Request{Values: subjectValues(t, `""`)}, "ERROR"},
		{"the value .", general, Request{Values: subjectValues(t, `"."`)}, "ERROR"},
		{"the value ..", general, Request{Values: subjectValues(t, `".."`)}, "ERROR"},
		{"an empty collection", general,
			Request{Values: map[string]Resolved{`["subj","id"]`: {State: "EMPTY_COLL"}}}, "ERROR"},
		{"an absent subject.id", general,
			Request{Values: map[string]Resolved{`["subj","id"]`: {State: "ABSENT"}}}, "ERROR"},
		{"a HEADER PIP in the url",
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/h/${subject.who}"},
			{"name": "subject.who", "pipType": "HEADER", "header": "X-Who"}`,
			Request{Values: subjectValues(t, `"u1"`), Headers: map[string]string{"x-who": "bob"}}, "ERROR"},
		{"a TOKEN PIP in the url",
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/t/${subject.dept}"},
			{"name": "subject.dept", "pipType": "TOKEN", "claim": "dept"}`,
			Request{Values: subjectValues(t, `"u1"`), Claims: mustDecode(t, `{"dept": "d1"}`).(*jsonvalue.Object)}, "ERROR"},
		{"another attribute of the subject in the url",
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/n/${subject.name}"}`,
			Request{Values: map[string]Resolved{`["subj","id"]`: {State: "VALUE", Value: "u1"},
				`["subj","name"]`: {State: "VALUE", Value: "bob"}}}, "ERROR"},
		{"a placeholder of another source in the url",
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/${tenant}"}`,
			Request{Values: subjectValues(t, `"u1"`)}, "ERROR"},
		{"a resource placeholder in the url",
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/${resource.x}"}`,
			Request{Values: subjectValues(t, `"u1"`), Body: Body{Resource: mustDecode(t, `{"x": "r1"}`), HasResource: true}},
			"ERROR"},
		{"the resource as a placeholder in the url",
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/${resource}"}`,
			Request{Values: subjectValues(t, `"u1"`), Body: Body{Resource: "r1", HasResource: true}}, "ERROR"},
		{"a placeholder in the host of the url",
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://${subject.id}/u"}`,
			Request{Values: subjectValues(t, `"g"`)}, "ERROR"},
		{"a placeholder that is the whole url",
			`{"name": "subject.g", "pipType": "GENERAL", "url": "${subject.id}"}`,
			Request{Values: subjectValues(t, `"g"`)}, "ERROR"},
		{"a url with a second #",
			`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.id}#f#g"}`,
			Request{Values: subjectValues(t, `"u1"`)}, "ERROR"},
		{"a percent sign of the url that starts no escape", `{"name": "subject.g", "pipType": "GENERAL",
			"url": "http://g/50%/${subject.id}"}`, Request{Values: subjectValues(t, `"u1"`)}, "ERROR"},
		{"no url", `{"name": "subject.g", "pipType": "GENERAL"}`, Request{Values: map[string]Resolved{}}, "PIP_NULL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkPIPCases(t, tt.decl, tt.req, []pipCase{{name: tt.name, response: answer, state: tt.state}})
		})
	}
}

// callURL names the placeholder, or the first character of the value it
// refuses, and not the value, which the caller chose; the agent's log
// carries the text.
func TestCallURL_NamesThePlaceholderOrTheCharacterItRefuses(t *testing.T) {
	for _, tc := range []struct{ name, url, id, want string }{
		{"a ? and a # in the value", "http://g/u/${subject.id}", "bob?all=true#",
			`the value of ${subject.id} holds "?", which a value in a url may not hold`},
		{"a letter outside ASCII", "http://g/u/${subject.id}", "aé", `the value of ${subject.id} holds "é", ` +
			`which a value in a url may not hold`},
		{"the value ..", "http://g/u/${subject.id}", "..", `the value of ${subject.id} is "..", which names ` +
			`another segment of the path`},
		{"another placeholder", "http://g/h/${subject.who}", "bob",
			`the url holds ${subject.who}, and only ${subject.id} gets a value in a url`},
		{"a placeholder in the host", "http://${subject.id}/u", "g",
			`the url holds ${subject.id} before its path, where no value is put`},
		{"a placeholder in the host of a url without a path", "http://${subject.id}", "g",
			`the url holds ${subject.id} before its path, where no value is put`},
		{"a placeholder in the fragment of a url without a path", "http://g#${subject.id}", "u1",
			`the url holds ${subject.id} in its fragment, where no value is put`},
		{"a placeholder in the fragment", "http://g/u#${subject.id}", "u1",
			`the url holds ${subject.id} in its fragment, where no value is put`},
		{"a percent sign before the placeholder", "http://g/u/%${subject.id}/roles", "2E",
			`the url holds a % that two hex digits do not follow before ${subject.id}`},
		{"a percent sign and a hex digit before the placeholder", "http://g/u/%2${subject.id}", "F",
			`the url holds a % that two hex digits do not follow before ${subject.id}`},
		{"a percent sign before the placeholder in the query", "http://g/u?id=%${subject.id}", "41",
			`the url holds a % that two hex digits do not follow before ${subject.id}`},
		{"a url of the scheme ftp", "ftp://g/${subject.id}", "u1",
			`the url has the scheme ftp; a call is made over http or https`},
		// a load check of the url gives its error as the reason it fails
		{"a password read as a port, which does not parse", "http://reader:s3cret/x@host/u/${subject.id}", "u1",
			"the url does not parse"},
		{"a port that does not parse, with no @", "http://g:port/u/${subject.id}", "u1",
			`the url does not parse: invalid port ":port" after host`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := callURL(tc.url, func(string) jsonvalue.Value { return tc.id })

			if err == nil || err.Error() != tc.want {
				t.Errorf("callURL(%s) with ${subject.id} = %q: %v, want %q", tc.url, tc.id, err, tc.want)
			}
		})
	}
}

// A value of subject.id that is not a string gets no call, though its text
// would pass.
func TestCallURL_TakesAStringAlone(t *testing.T) {
	const notString = "the value of ${subject.id} is not a string"
	for _, tc := range []struct {
		name string
		id   string
		want string
	}{
		{"the number 7", `7`, notString},
		{"the boolean true", `true`, notString},
		{"the string 7", `"7"`, "http://g/u/7"},
		{"the string true", `"true"`, "http://g/u/true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := callURL("http://g/u/${subject.id}", func(string) jsonvalue.Value { return mustDecode(t, tc.id) })
			if err != nil {
				got = err.Error()
			}
			if got != tc.want {
				t.Errorf("callURL with ${subject.id} = %s: %q, want %q", tc.id, got, tc.want)
			}
		})
	}
}

// A placeholder in the path or the query of a url whose fragment follows it
// gets its value: the fragment refuses only a placeholder inside it.
func TestCallURL_PutsTheValueBeforeTheFragment(t *testing.T) {
	for _, url := range []string{"http://g/u/${subject.id}#top", "http://g/u?id=${subject.id}#top"} {
		got, err := callURL(url, func(string) jsonvalue.Value { return "u1" })
		want := strings.Replace(url, "${subject.id}", "u1", 1)
		if err != nil || got != want {
			t.Errorf("callURL(%s) = %q, %v, want %q", url, got, err, want)
		}
	}
}

func TestCallURL_PutsTheValueIntoEveryPlaceholder(t *testing.T) {
	const url = "http://g/u/${subject.id}/r/${subject.id}"

	got, err := callURL(url, func(string) jsonvalue.Value { return "u1" })

	if want := "http://g/u/u1/r/u1"; err != nil || got != want {
		t.Errorf("callURL(%s) = %q, %v, want %q", url, got, err, want)
	}
}

// A url that opens with :// has no scheme and no host. callURL refuses it
// with an error.
func TestCallURL_RefusesAURLWithAnEmptySchemeAndHost(t *testing.T) {
	const url = ":///u/${subject.id}"

	got, err := callURL(url, func(string) jsonvalue.Value { return "u1" })

	if err == nil {
		t.Errorf("callURL(%s) = %q, want an error", url, got)
	}
}

// TestPIPFunction_CaseThatCannotPass is the negative control of the cases
// above: a mock that answers another request, and a state the response does
// not give, each fail.
func TestPIPFunction_CaseThatCannotPass(t *testing.T) {
	got := runPIPCases(t, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"}`,
		Request{Values: map[string]Resolved{}}, []pipCase{
			{name: "another request", want: `{"url": "http://other"}`, response: answer, state: "VALUE"},
			{name: "another state", response: answer, state: "PIP_NULL"},
		})
	for _, name := range []string{"another request", "another state"} {
		if !strings.HasPrefix(got[name], "fail") {
			t.Errorf("%s: %s, want fail", name, got[name])
		}
	}
}

func mustDecode(t *testing.T, text string) jsonvalue.Value {
	t.Helper()
	v, err := jsonvalue.Decode([]byte(text))
	if err != nil {
		t.Fatalf("jsonvalue.Decode(%s): %v", text, err)
	}
	return v
}

// BenchmarkPIPCall measures what one GENERAL PIP costs a decision whose
// call nc.http.send already answered within the decision request, against
// the same decision with nc.http.send replaced by its response, a stub
// without the cache: the difference is the price of the cache.
func BenchmarkPIPCall(b *testing.B) {
	tree := tenantWithSetAndPIPs(b, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g == 'acc-7'",
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.id}",
		  "requestAttributes": {"id": "${subject.id}", "kind": "account"}}`)
	m, err := Generate(tree, table(b), DefaultOptions())
	if err != nil {
		b.Fatal(err)
	}
	g, err := jsonvalue.Decode([]byte(`"acc-7"`))
	if err != nil {
		b.Fatal(err)
	}
	in, err := Project(m, Request{Body: Body{Operation: "read", ResourceType: "doc"}, Tenant: "t1",
		Values: map[string]Resolved{`["subj","id"]`: {State: "VALUE", Value: "u1"}, `["subj","g"]`: {State: "VALUE", Value: g}}})
	if err != nil {
		b.Fatal(err)
	}
	tr, errs := ReplayTransport(in)
	if len(errs) > 0 {
		b.Fatal(errs)
	}
	h := &regobuiltins.HTTP{Transport: tr, Token: func() (string, error) { return "own", nil }}
	ctx := in.Context(regobuiltins.WithCalls(h.Context(context.Background())))
	for _, bc := range []struct{ name, query string }{
		{"cache hit", "data." + DefaultOptions().Package + ".allow"},
		{"stub", "data." + DefaultOptions().Package + `.allow with nc.http.send as {"status_code": 200,
			"raw_body": "[\"acc-7\"]", "body": ["acc-7"]}`},
	} {
		b.Run(bc.name, func(b *testing.B) {
			pq, err := rego.New(append(Builtins(), rego.Query(bc.query), rego.Module("gen.rego", m.Text))...).
				PrepareForEval(context.Background())
			if err != nil {
				b.Fatal(err)
			}
			v := in.Value()
			// the first evaluation makes the call, the rest find it in the cache
			rs, err := pq.Eval(ctx, rego.EvalParsedInput(v))
			if err != nil || len(rs) != 1 || rs[0].Expressions[0].Value != true {
				b.Fatalf("allow = %v, %v; want true", rs, err)
			}
			for b.Loop() {
				if _, err := pq.Eval(ctx, rego.EvalParsedInput(v)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// evalPIPCondition decides the read of the resource in body by condition,
// for a tenant whose GENERAL PIP subject.g, declared with the members
// extra, the server answers with answer.
func evalPIPCondition(t *testing.T, condition, extra, answer, body string) bool {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, answer)
	}))
	defer srv.Close()
	m, pq := bulkAnswerModule(t, condition, `{"name": "subject.g", "pipType": "GENERAL", "url": "`+srv.URL+`"`+extra+`}`)
	b, err := ReadBody([]byte(body))
	if err != nil {
		t.Fatalf("ReadBody(%s): %v", body, err)
	}
	req := Request{Body: b, Values: map[string]Resolved{}}
	m.Resolve(b, req.Values)
	m.ResolveSubject(&req)
	in, err := Project(m, req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	h := &regobuiltins.HTTP{Transport: srv.Client().Transport, Token: own}
	rs, err := pq.Eval(in.Context(h.Context(regobuiltins.WithCalls(context.Background()))),
		rego.EvalParsedInput(in.Value()))
	if err != nil {
		t.Fatalf("Eval(%s): %v", condition, err)
	}
	return len(rs) == 1 && rs[0].Expressions[0].Value == true
}

// urlValueError takes each end of the ranges of unreserved characters and
// refuses the character just outside each end.
func TestURLValueError_AcceptsTheUnreservedCharactersAndNoNeighbour(t *testing.T) {
	for _, c := range []string{"A", "Z", "a", "z", "0", "9", "-", ".x", "_", "~"} {
		if err := urlValueError(c); err != nil {
			t.Errorf("urlValueError(%q) = %v, want nil", c, err)
		}
	}
	for _, c := range []string{"@", "[", "`", "{", "/", ":", ",", "}", "\x7f"} {
		if err := urlValueError(c); err == nil {
			t.Errorf("urlValueError(%q) = nil, want an error", c)
		}
	}
}

// A placeholder of requestAttributes that names a subject attribute neither
// built in nor declared as a PIP gets its value from ResolveSubject alone,
// and goes into the call as null, at the top of requestAttributes and inside
// an object they hold.
func TestResolveSubject_SendsNullForAnAttributeNothingGives(t *testing.T) {
	const decl = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes":
		{"d": "${subject.department}", "o": {"d": "${subject.department}"}}}`
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g == 'acc-7'", decl),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	req := Request{}
	m.ResolveSubject(&req)
	checkPIPCases(t, decl, req, []pipCase{{name: "an attribute nothing gives",
		want: `{"method": "POST", "url": "http://g", "headers": {}, "raise_error": false, "pip": "subject.g",
			"body": {"requestAttributes": {"d": null, "o": {"d": null}}}}`,
		response: `{"status_code": 200, "raw_body": "[\"acc-7\"]", "body": ["acc-7"]}`, state: "VALUE"}})
}

// A call that the declaration alone keeps the agent from making, for a
// requestAttributes value that is not JSON or an httpMethod that is not an
// HTTP token, is a failed source with no reason of a refused url, so the
// call is not counted under the outcome url; a url the agent refuses is.
func TestACallItsDeclarationRefusesIsNotARefusedURL(t *testing.T) {
	for _, tc := range []struct {
		name string
		decl *policyir.PIP
		why  bool
	}{
		{"an httpMethod that is not a token",
			&policyir.PIP{Name: "subject.g", Type: policyir.PIPGeneral, URL: "http://g", HTTPMethod: "GE T"}, false},
		{"a requestAttributes value that is not JSON", &policyir.PIP{Name: "subject.g", Type: policyir.PIPGeneral,
			URL: "http://g", RequestAttributes: map[string]string{"a": "{"}}, false},
		{"a url with the scheme ftp", &policyir.PIP{Name: "subject.g", Type: policyir.PIPGeneral, URL: "ftp://g"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := pipCall(&Ref{pip: tc.decl, plan: planCall(tc.decl, nil)}, &Request{Values: subjectValues(t, `"u1"`)})
			st, noCall, err := callState(q)
			if err != nil || !noCall || st != spectables.StateError {
				t.Fatalf("pipCall = %v, want a call not made with the state ERROR", q)
			}
			if got := q.Get(ast.StringTerm(queryWhy)) != nil; got != tc.why {
				t.Errorf("pipCall = %v: has a reason of a refused url %t, want %t", q, got, tc.why)
			}
		})
	}
}

// The httpMethod of a declaration is checked as declared, before its case
// is changed: a method in any case of ASCII letters is sent in upper case,
// and one with a letter outside ASCII is refused, though upper case would
// turn it into a token, as ſ (U+017F) turns poſt into POST and ı (U+0131)
// lınk into LINK.
func TestAnHTTPMethodIsCheckedBeforeItsCaseIsChanged(t *testing.T) {
	for _, tc := range []struct {
		method, want, refused string
	}{
		{"post", "POST", ""},
		{"Get", "GET", ""},
		{"", "POST", ""},
		{"poſt", "", `the httpMethod "poſt" is not an HTTP method`},
		{"lınk", "", `the httpMethod "lınk" is not an HTTP method`},
	} {
		t.Run(tc.method, func(t *testing.T) {
			p := planCall(&policyir.PIP{Name: "subject.g", Type: policyir.PIPGeneral, URL: "http://g", HTTPMethod: tc.method}, nil)
			switch {
			case p.refused != tc.refused:
				t.Errorf("planCall(httpMethod %q) refused = %q, want %q", tc.method, p.refused, tc.refused)
			case tc.refused == "" && p.method != tc.want:
				t.Errorf("planCall(httpMethod %q) method = %q, want %q", tc.method, p.method, tc.want)
			}
		})
	}
}

// A requestAttributes placeholder whose PIP gives no value, an isolated
// declaration or a TOKEN PIP with a blank claim, goes into the body as null,
// and the call is made; a TOKEN PIP whose claim the token holds puts its value
// in.
func TestARequestAttributeWithoutAValueGoesInAsNull(t *testing.T) {
	decl := &policyir.PIP{Name: "subject.g", Type: policyir.PIPGeneral, URL: "http://g",
		RequestAttributes: map[string]string{"a": `"${subject.x}"`}}
	claims, ok := mustDecode(t, `{"sub": "u1", "c": "v"}`).(*jsonvalue.Object)
	if !ok {
		t.Fatal("the claims are not an object")
	}
	for _, tc := range []struct {
		name string
		x    *policyir.PIP
		want string
	}{
		{"an isolated declaration", &policyir.PIP{Name: "subject.x", Isolated: "declared twice"}, `null`},
		{"a TOKEN PIP with a blank claim", &policyir.PIP{Name: "subject.x", Type: policyir.PIPToken, Claim: "  "}, `null`},
		{"a TOKEN PIP whose claim the token holds", &policyir.PIP{Name: "subject.x", Type: policyir.PIPToken, Claim: "c"},
			`"v"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pips := func(name string) (*policyir.PIP, bool) { return tc.x, name == "subject.x" }
			q := pipCall(&Ref{pip: decl, plan: planCall(decl, pips)}, &Request{Values: subjectValues(t, `"u1"`), Claims: claims})
			if _, noCall, _ := callState(q); noCall {
				t.Fatalf("pipCall = %v, want a call", q)
			}
			got := q.Get(ast.StringTerm("body")).Get(ast.StringTerm("requestAttributes")).Get(ast.StringTerm("a"))
			if got == nil || got.String() != tc.want {
				t.Errorf("requestAttributes.a of %v = %v, want %s", q, got, tc.want)
			}
		})
	}
}

// The placeholders of requestAttributes are resolved for a request only where
// a call of the PIP sends them: a POST to a url the agent takes. A GET, a
// declaration with no url, and a POST to a url the agent refuses register
// none; the url's ${subject.id} counts in each case that has a url.
func TestAPIPRegistersTheBodyPlaceholdersOnlyWhereItsCallSendsThem(t *testing.T) {
	perms := specKey("subj", "permissions")
	id := specKey("subj", "id")
	for _, tc := range []struct {
		name, url, method string
		want              []string
	}{
		{"a POST", "http://f/${subject.id}", "POST", []string{id, perms}},
		{"a GET", "http://f/${subject.id}", "GET", []string{id}},
		{"no url", "", "POST", nil},
		{"a POST to a url the agent refuses", "ftp://f/${subject.id}", "POST", []string{id}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decl := &policyir.PIP{Name: "subject.f", Type: policyir.PIPGeneral, URL: tc.url, HTTPMethod: tc.method,
				RequestAttributes: map[string]string{"perms": `"${subject.permissions}"`}}
			lookup := func(string) (*policyir.PIP, bool) { return nil, false }
			got := pipPlaceholders(decl, planCall(decl, lookup), lookup)
			if !slices.Equal(got, tc.want) {
				t.Errorf("pipPlaceholders = %q, want %q", got, tc.want)
			}
		})
	}
}

// A call that sends no body substitutes none of its requestAttributes and
// does not depend on the item of a bulk request: a GET that names
// ${resource.items} carries no body and reads no item, where a POST with the
// same attributes carries them and reads the item.
func TestACallThatSendsNoBodyReadsNoneOfItsAttributes(t *testing.T) {
	for _, tc := range []struct {
		method    string
		body      bool
		readsItem bool
	}{
		{"GET", false, false},
		{"POST", true, true},
	} {
		t.Run(tc.method, func(t *testing.T) {
			decl := &policyir.PIP{Name: "subject.f", Type: policyir.PIPGeneral, URL: "http://f", HTTPMethod: tc.method,
				RequestAttributes: map[string]string{"items": `"${resource.items}"`}}
			plan := planCall(decl, func(string) (*policyir.PIP, bool) { return nil, false })
			if got := pipReadsItem(plan); got != tc.readsItem {
				t.Errorf("pipReadsItem = %t, want %t", got, tc.readsItem)
			}
			if got := len(plan.body) > 0; got != tc.body {
				t.Errorf("plan.body = %v, want some %t", plan.body, tc.body)
			}
			q := pipCall(&Ref{pip: decl, plan: plan}, &Request{Values: subjectValues(t, `"u1"`)})
			if got := q.Value.(ast.Object).Get(ast.StringTerm("body")) != nil; got != tc.body {
				t.Errorf("q = %v, want a body %t", q, tc.body)
			}
		})
	}
}

func TestPIPPlan_KeepsThePathsOfTheRequestAndReply(t *testing.T) {
	tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g == 'x'", `{"name":"subject.g","pipType":"GENERAL","url":"http://g","type":"JSON","jsonPath":"$.value","requestAttributes":{"a":"${resource.items}"}}`)
	m, err := Generate(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	decl, _ := tree.PIP("subject.g")
	plan := m.plans[decl]
	if plan == nil || plan.sources["resource.items"].path == nil || plan.reply == nil {
		t.Fatalf("missing path in plan %+v", plan)
	}
	in := &Input{module: m}
	path, err := replyPath(rego.BuiltinContext{Context: in.Context(t.Context())}, ".value")
	if err != nil || path != plan.reply {
		t.Errorf("replyPath = %p, %v, want the loaded path %p", path, err, plan.reply)
	}
}

func TestPIPCall_SharesTheEncodedBodyAndSendsItsExactBytes(t *testing.T) {
	bodies := make(chan string, 3)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		bodies <- string(raw)
		_, _ = io.WriteString(w, `["ok"]`)
	}))
	t.Cleanup(srv.Close)
	const element = `{"z":null,"b":1.00e+2,"a":"<>&\n\u2028"}`
	const encoded = `{"a":"\u003c\u003e\u0026\n\u2028","b":1.00e+2,"z":null}`
	req := Request{Body: Body{HasResource: true, Resource: mustDecode(t, `{"items":[`+strings.Repeat(element+",", 1024)+`false]}`)}}
	makeCall := func(name string) *ast.Term {
		decl := &policyir.PIP{Name: name, Type: policyir.PIPGeneral, URL: srv.URL, RequestAttributes: map[string]string{"x": `"${resource.items}"`}}
		return pipCall(&Ref{pip: decl, plan: planCall(decl, nil)}, &req)
	}
	first := makeCall("subject.a")
	second := makeCall("subject.b")
	a, b := first.Get(strTerm("_pip_body")), second.Get(strTerm("_pip_body"))
	if a == nil || a != b {
		t.Error("equal large bodies were not kept as one encoded term")
	}
	h := &regobuiltins.HTTP{Token: own}
	ctx := regobuiltins.WithCalls(h.Context(t.Context()))
	for _, q := range []*ast.Term{first, makeCall("subject.a"), second} {
		if _, err := regobuiltins.Send(ctx, q); err != nil {
			t.Fatal(err)
		}
		if n := len(regobuiltins.CallKey(ctx, q)); n > 64 {
			t.Errorf("key of a large request holds %d bytes", n)
		}
	}
	if len(bodies) != 2 {
		t.Fatalf("sent %d requests, want one per PIP", len(bodies))
	}
	want := `{"requestAttributes":{"x":[` + strings.Repeat(encoded+",", 1024) + `false]}}`
	for range 2 {
		if got := <-bodies; got != want {
			t.Errorf("body (%d bytes) starts with %.120q, want (%d bytes) %.120q", len(got), got, len(want), want)
		}
	}
}

// A HEADER PIP that a placeholder reads takes its value from its header, so
// the request resolves no operand for it. The placeholders after it in
// requestAttributes are still resolved.
func TestAPIPPlaceholderAfterOneThatReadsAHeaderPIPIsResolved(t *testing.T) {
	decl := &policyir.PIP{Name: "subject.g", Type: policyir.PIPGeneral, URL: "http://g",
		RequestAttributes: map[string]string{"a": `"${subject.h}"`, "b": `"${subject.id}"`}}
	pips := func(name string) (*policyir.PIP, bool) {
		return &policyir.PIP{Name: "subject.h", Type: policyir.PIPHeader, Header: "X-H"}, name == "subject.h"
	}

	got := pipPlaceholders(decl, planCall(decl, pips), pips)

	if want := []string{specKey("subj", "id")}; !slices.Equal(got, want) {
		t.Errorf("pipPlaceholders = %q, want %q", got, want)
	}
}

// The declared headers name every header the agent sets itself, and the
// caller sends each of them.
func TestPIPFunction_DoesNotForwardTheHeadersTheAgentSets(t *testing.T) {
	req := Request{Values: map[string]Resolved{}, Tenant: "t1", Headers: map[string]string{
		"authorization": "Bearer caller", "tenant": "t2", "x-request-id": "r1", "accept-encoding": "br", "te": "trailers"}}

	checkPIPCases(t, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g",
		"headers": "Authorization,Tenant,X-Request-Id,Accept-Encoding,TE"}`, req, []pipCase{{
		name: "the caller's headers", response: answer, state: "VALUE",
		want: `{"method": "POST", "url": "http://g", "headers": {"Tenant": "t1"}, "raise_error": false,
			"pip": "subject.g", "body": {"requestAttributes": null}}`}})
}

// An httpMethod may use every character of an HTTP token. The
// accepted method holds both ends of each range of letters and digits and every
// other token character; a refused one holds a character next to a range.
func TestAnHTTPMethodTakesEveryTokenCharacter(t *testing.T) {
	for _, tc := range []struct {
		method  string
		refused bool
	}{
		{"AZaz09!#$%&'*+-.^_`|~", false},
		{"M/", true},
		{"M:", true},
		{"M@", true},
		{"M[", true},
		{"M{", true},
	} {
		t.Run(tc.method, func(t *testing.T) {
			p := planCall(&policyir.PIP{Name: "subject.g", Type: policyir.PIPGeneral, URL: "http://g",
				HTTPMethod: tc.method}, nil)

			if got := p.refused != ""; got != tc.refused {
				t.Errorf("planCall(httpMethod %q) refused = %q, want refused %t", tc.method, p.refused, tc.refused)
			}
		})
	}
}

// Where a limit refuses a value that requestAttributes read, the agent makes
// no call, however large the body is, and the reason names the first
// placeholder with a refused value.
func TestAPIPWithARefusedRequestAttributeMakesNoCall(t *testing.T) {
	longText := `"` + strings.Repeat("v", maxTextBytes+1) + `"`
	const textLimit = "its defaultValue holds a string, a member key, or a number of more than 65536 bytes"
	pips := func(name string) (*policyir.PIP, bool) {
		if name != "subject.a" {
			return nil, false
		}
		return &policyir.PIP{Name: name, Type: policyir.PIPToken, Claim: "absent", DefaultValue: longText}, true
	}
	const apart = `{"a": "\"${subject.a}\"", "b": "\"${resource..secret}\""}`
	for _, tc := range []struct{ name, attributes, padding string }{
		{"a small body", apart, "p"},
		{"a body over 1024 bytes", apart, strings.Repeat("p", 2000)},
		{"two placeholders of one nested object",
			`{"a": "{\"x\": \"${subject.a}\", \"y\": \"${resource..secret}\"}"}`, "p"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs := map[string]string{}
			if err := json.Unmarshal([]byte(tc.attributes), &attrs); err != nil {
				t.Fatal(err)
			}
			attrs["pad"] = `"` + tc.padding + `"`
			decl := &policyir.PIP{Name: "subject.g", Type: policyir.PIPGeneral, URL: "http://g",
				RequestAttributes: attrs}
			req := &Request{Values: subjectValues(t, `"u1"`),
				Body: Body{Resource: mustDecode(t, refusalcases.Resource), HasResource: true}}

			q := pipCall(&Ref{pip: decl, plan: planCall(decl, pips)}, req)

			checkRefusedCall(t, q, refusedDefault, "${subject.a} in requestAttributes: "+textLimit)
		})
	}
}

// The resource path stops at the work limit of jsonPath, so the agent makes
// no call.
func TestAPIPWithAResourcePathOverTheWorkLimitMakesNoCall(t *testing.T) {
	decl := &policyir.PIP{Name: "subject.g", Type: policyir.PIPGeneral, URL: "http://g",
		RequestAttributes: map[string]string{"a": `"${resource..secret}"`}}
	req := &Request{Values: subjectValues(t, `"u1"`),
		Body: Body{Resource: mustDecode(t, refusalcases.Resource), HasResource: true}}

	q := pipCall(&Ref{pip: decl, plan: planCall(decl, nil)}, req)

	checkRefusedCall(t, q, refusedWork,
		"${resource..secret} in requestAttributes: its jsonPath selection stopped at the work limit")
}

// checkRefusedCall fails the test unless q is a call the agent does not make
// for its requestAttributes, with the kind and the reason.
func checkRefusedCall(t *testing.T, q *ast.Term, kind refusalKind, why string) {
	t.Helper()
	member := func(name string) string {
		term := q.Get(ast.StringTerm(name))
		if term == nil {
			return ""
		}
		text, _ := term.Value.(ast.String)
		return string(text)
	}
	got := [3]string{member(queryState), member(queryBody), member(queryWhy)}
	if want := [3]string{string(spectables.StateError), string(kind), why}; got != want {
		t.Errorf("pipCall: state, kind, and reason = %q, want %q", got, want)
	}
}

// ${resource} puts a resource that is a list into the body.
func TestAPIPSendsAResourceThatIsAList(t *testing.T) {
	req := Request{Values: map[string]Resolved{},
		Body: Body{Resource: mustDecode(t, `["r1", "r2"]`), HasResource: true}}

	checkPIPCases(t, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g",
		"requestAttributes": {"r": "${resource}"}}`, req, []pipCase{{name: "a list", response: answer, state: "VALUE",
		want: `{"method": "POST", "url": "http://g", "headers": {}, "raise_error": false, "pip": "subject.g",
			"body": {"requestAttributes": {"r": ["r1", "r2"]}}}`}})
}

// A jsonPath that can select several places of the body, such as $.a[*], gives
// no value, as one that selects nothing does.
func TestPIPFunction_ReadsAJSONPathOfSeveralPlacesAsNull(t *testing.T) {
	checkPIPCases(t, `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "type": "JSON",
		"jsonPath": "$.a[*]"}`, Request{Values: map[string]Resolved{}}, []pipCase{{name: "several places",
		response: `{"status_code": 200, "raw_body": "{\"a\": [\"acc-7\", \"acc-8\"]}", "body": {"a": ["acc-7", "acc-8"]}}`,
		state:    "PIP_NULL"}})
}

// Without a base url, the call that appends the subject to it is not made, and
// no url is reported as refused.
func TestASubjectCallWithoutABaseURLIsNotARefusedURL(t *testing.T) {
	q := subjectCall(&Request{Values: subjectValues(t, `"u1"`)}, "pip", "", "/a/", "")

	st, noCall, err := callState(q)
	if err != nil || !noCall || st != spectables.StateError || q.Get(ast.StringTerm(queryWhy)) != nil {
		t.Errorf("subjectCall = %v, want the state ERROR alone", q)
	}
}
