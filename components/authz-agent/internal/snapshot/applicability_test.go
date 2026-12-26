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

package snapshot

import (
	"errors"
	"fmt"
	"net/http"

	"reflect"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/badrequest"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen"
)

func TestAnInapplicableSetDoesNotReadThePermissionScope(t *testing.T) {
	srv, calls := countingServer(t, "/api/v1/permission-scope/user/u1/policies",
		`{"permissionScope":[{"policies":[{"scopeItems":[{"key":"domain","values":[{"id":"y"}]}]}]}]}`)
	r := New(Config{HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	pips := `{"tenantId":"a","name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","url":"` + srv.URL + `"}`
	user := strings.NewReplacer("s-a", "userSet", "'doc'", "'user'").Replace(set("a", "true"))
	req := readDoc(t, "a", "y", 2)
	for i := range req.Entries {
		req.Entries[i].Type = regogen.NewKey("user")
	}
	read := func() []any {
		single := req
		single.Entries = req.Entries[:1]
		f, err := r.Filter(t.Context(), FilterRequest{Subject: req.Subject, ResourceType: "user"})
		if err != nil {
			t.Fatal(err)
		}
		return []any{decide(t, r, single), decide(t, r, req), f}
	}
	load(t, r, pips, user)
	want := read()
	for _, target := range []string{"operation IS SUBSET 'write','remove'", "operation == resourceType", "'a' == 'b'", "'doc' == resourceType", "resourceType != 'user'", "false", "resourceType == ''", "resourceType == 'doc'"} {
		load(t, r, pips, user, strings.Replace(scopeSet("a"), "resourceType == 'doc'", target, 1))
		before := len(calls())
		if got := read(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: check, bulk, filter = %+v, want %+v", target, got, want)
		}
		if got := len(calls()) - before; got != 0 {
			t.Errorf("%s: %d scope calls, want none", target, got)
		}
	}
	before := len(calls())
	req.Entries[1].Type = regogen.NewKey("doc")
	if got := decide(t, r, req); !got[0].Allowed || !got[1].Allowed {
		t.Errorf("mixed bulk = %+v, want both allowed", got)
	}
	if got := calls()[before:]; len(got) != 1 {
		t.Errorf("calls including mixed bulk = %v, want one", got)
	}
}

func TestAnInvalidLastItemStopsTheWholeBulkBeforeTheFirstPIPCall(t *testing.T) {
	for _, workers := range []int{1, 4} {
		for _, path := range []string{"resource.a", "resource.a[0]"} {
			t.Run(fmt.Sprintf("%d workers/%s", workers, path), func(t *testing.T) {
				srv, calls := pipServer(t, http.StatusOK, `["x"]`)
				r := New(Config{BulkWorkers: workers, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
				load(t, r, generalPIP(srv.URL, ""), set("a", "subject.g == 'x' OR "+path+" == 'x'"))
				req := readDoc(t, "a", "y", 20)
				good := req.Entries[19]
				v := "\"" + strings.Repeat("x", 65537) + "\""
				if path == "resource.a[0]" {
					v = "[" + v + "]"
				}
				req.Entries[19].Resource = mustObject(t, `{"a":`+v+`}`)
				got, err := r.Decide(t.Context(), req)
				var bad *badrequest.Error
				if got != nil || !errors.As(err, &bad) {
					t.Fatalf("Decide returned %d results and %v, want no results and a bad request", len(got), err)
				}
				if n := calls.Load(); n != 0 {
					t.Fatalf("made %d calls before checking the last item", n)
				}
				req.Entries[19] = good
				if ok := decide(t, r, req); len(ok) != 20 || !ok[19].Allowed || calls.Load() != 1 {
					t.Fatalf("valid request returned %v after %d calls", ok, calls.Load())
				}
			})
		}
	}
}

func TestAnIndexFailureInReadLeavesWriteAllowed(t *testing.T) {
	r := New(Config{BulkWorkers: 4}, tab(t), quiet{})
	pips := `{"tenantId":"a","name":"subject.t","pipType":"TOKEN","claim":"t","defaultValue":"0e0,0e1,0e2,0e3,0e4,0e5,0e6,0e7,0e8,0e9,0e10,0e11,0e12,0e13,0e14,0e15"}`
	first := strings.Replace(set("a", "subject.t IS NOT EMPTY"), "operation == 'read'", "true", 1)
	second := strings.NewReplacer("s-a", "other", `"p"`, `"p2"`, `"r"`, `"r2"`).Replace(set("a", "subject.t IS SUBSET resource.a"))
	load(t, r, pips, first, second)
	for _, ops := range [][]string{{"write"}, {"read"}, {"write", "write"}, {"read", "write"}, {"write", "read"}} {
		req := readDoc(t, "a", "x", len(ops))
		for i, op := range ops {
			req.Entries[i].Ops = []*regogen.Key{regogen.NewKey(op)}
			req.Entries[i].Resource = mustObject(t, `{"a":["x"]}`)
		}
		for i, got := range decide(t, r, req) {
			want := Result{Allowed: true}
			if ops[i] == "read" {
				want = Result{Reason: "PIP resolution failed: subject.t"}
			}
			if got != want {
				t.Errorf("%v item %d = %+v, want %+v", ops, i, got, want)
			}
		}
		req.Claims = mustObject(t, `{"sub":"u1","t":["x"]}`).(*jsonvalue.Object)
		for i, got := range decide(t, r, req) {
			if !got.Allowed {
				t.Errorf("explicit claim %v item %d = %+v, want permit", ops, i, got)
			}
		}
	}
}

func TestAnInvalidLastItemStopsTheBulkBeforeReadingScope(t *testing.T) {
	srv, calls := countingServer(t, "/api/v1/permission-scope/user/u1/policies", `{"permissionScope":[]}`)
	r := New(Config{HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	pips := `{"tenantId":"a","name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","url":"` + srv.URL + `"}`
	load(t, r, pips, scopeSet("a"), strings.Replace(set("a", "resource.b == 'x'"), "s-a", "plain", 1))
	req := readDoc(t, "a", "x", 20)
	req.Entries[19].Resource = mustObject(t, `{"b":"`+strings.Repeat("x", 65537)+`"}`)
	got, err := r.Decide(t.Context(), req)
	var bad *badrequest.Error
	if got != nil || !errors.As(err, &bad) {
		t.Fatalf("Decide = %v, %v, want no decisions and a bad request", got, err)
	}
	if n := len(calls()); n != 0 {
		t.Errorf("scope calls before rejection = %d, want 0", n)
	}
}

func TestBulkSharesTheSourceButOnlyReadNeedsItsIndex(t *testing.T) {
	const values = `["0e0","0e1","0e2","0e3","0e4","0e5","0e6","0e7","0e8","0e9","0e10","0e11","0e12","0e13","0e14","0e15"]`
	srv, calls := pipServer(t, http.StatusOK, values)
	for _, tc := range []struct {
		name, write, pip string
		calls            int32
	}{
		{"subject.permissions", "subject.permissions CONTAINS '0e1'", `{"tenantId":"a","name":"subject.permissions","pipType":"MAPPING","customMapping":{"subject.roles":{"R":` + values + `}}}`, 0},
		{"subject.g", "subject.g CONTAINS '0e1'", generalPIP(srv.URL, ""), 1},
		{"subject.g", "resource.a IS SUBSET subject.g", generalPIP(srv.URL, ""), 1},
		{"subject.g", "subject.g IS NOT SUBSET '0e1'", generalPIP(srv.URL, ""), 1},
	} {
		r := New(Config{BulkWorkers: 4, HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
		write := strings.Replace(set("a", tc.write), "operation == 'read'", "operation == 'write'", 1)
		read := strings.NewReplacer("s-a", "other", `"p"`, `"p2"`, `"r"`, `"r2"`).Replace(set("a", tc.name+" IS SUBSET resource.a"))
		load(t, r, tc.pip, write, read)
		for _, ops := range [][]string{{"write", "read"}, {"read", "write"}} {
			req := readDoc(t, "a", "x", len(ops))
			for i, op := range ops {
				req.Entries[i].Ops = []*regogen.Key{regogen.NewKey(op)}
				req.Entries[i].Resource = mustObject(t, `{"a":["0e1"]}`)
			}
			before := calls.Load()
			for i, got := range decide(t, r, req) {
				want := Result{Allowed: true}
				if ops[i] == "read" {
					want = Result{Reason: ReasonUnknown + ": " + tc.name}
				}
				if got != want {
					t.Errorf("write %q, %v item %d = %+v, want %+v", tc.write, ops, i, got, want)
				}
			}
			if n := calls.Load() - before; n != tc.calls {
				t.Errorf("write %q, %v calls = %d, want %d", tc.write, ops, n, tc.calls)
			}
		}
	}
}

func TestFilterChecksTheOperationBeforeReadingScope(t *testing.T) {
	srv, calls := countingServer(t, "/api/v1/permission-scope/user/u1/policies", `{"permissionScope":[]}`)
	r := New(Config{HTTP: &regobuiltins.HTTP{Token: func() (string, error) { return "own", nil }}}, tab(t), quiet{})
	pips := `{"tenantId":"a","name":"subject.permissionScope","pipType":"PERMISSION_SCOPE","url":"` + srv.URL + `"}`
	load(t, r, pips, scopeSet("a"), strings.Replace(set("a", "true"), "s-a", "other", 1))
	op := strings.Repeat("x", 65537)
	req := FilterRequest{Subject: readDoc(t, "a", "x", 1).Subject, ResourceType: "doc", Operation: &op}
	_, err := r.Filter(t.Context(), req)
	var bad *badrequest.Error
	if !errors.As(err, &bad) {
		t.Fatalf("Filter error = %v, want a bad request", err)
	}
	if n := len(calls()); n != 0 {
		t.Errorf("scope calls before rejection = %d, want 0", n)
	}
	op = "read"
	if _, err := r.Filter(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	if n := len(calls()); n != 1 {
		t.Errorf("scope calls after valid filter = %d, want 1", n)
	}
}

// deniesAnUnknownTarget holds a set that denies every request for a document,
// and one that denies where its target holds, a target over a PIP that the
// tenant does not declare.
var deniesAnUnknownTarget = []string{set("a", "false"),
	strings.NewReplacer("s-a", "s-u", "resourceType == 'doc'", "subject.missing == 'x'").Replace(set("a", "false"))}

func TestABulkRequestDecidesAnOperationThatASetWithADynamicTargetDoesNotHold(t *testing.T) {
	srv, _ := pipServer(t, http.StatusOK, `["x"]`)
	r := pipRegistry(t)
	load(t, r, generalPIP(srv.URL, ""), append(slices.Clone(deniesAnUnknownTarget),
		strings.NewReplacer("s-a", "s-w", "resourceType == 'doc'", "subject.g CONTAINS 'x'", "DENY_UNLESS_PERMIT", "DENY_OVERRIDES",
			"operation == 'read'", "operation == 'write'").Replace(set("a", "true")))...)
	read, write := bulkElement{`"doc"`, `"read"`, "{}"}, bulkElement{`"doc"`, `"write"`, "{}"}
	allowed := map[bulkElement]bool{read: false, write: true}
	for _, elements := range [][]bulkElement{{read}, {write}, {read, write}, {write, read}} {
		for _, form := range bulkForms {
			req := form.parse(t, elements)
			req.Subject = readDoc(t, "a", "x", 1).Subject
			for i, got := range decide(t, r, req) {
				if got.Allowed != allowed[elements[i]] {
					t.Errorf("%s of %v: element %d = %+v, want allowed %t", form.name, elements, i, got, allowed[elements[i]])
				}
			}
		}
	}
}

func TestSubjectDeniedIsDecidedBesideASetForAnotherOperation(t *testing.T) {
	ask := strings.NewReplacer("s-a", "s-q", "operation == 'read'", "operation == 'ask'").
		Replace(set("a", "subject denied 'read' on resource"))
	other := func(operation, algorithm string) string {
		return strings.NewReplacer("s-a", "s-w", "resourceType == 'doc'", "subject.missing2 == 'y'", "DENY_UNLESS_PERMIT", algorithm,
			"operation == 'read'", "operation == '"+operation+"'").Replace(set("a", "true"))
	}
	for _, tc := range []struct {
		name, set string
		allowed   bool
		filter    string
	}{
		{"a rule for write under DENY_OVERRIDES", other("write", "DENY_OVERRIDES"), true, regogen.FilterAllow},
		{"a rule for read under DENY_OVERRIDES", other("read", "DENY_OVERRIDES"), false, regogen.FilterDeny},
		{"a rule for write under DENY_UNLESS_PERMIT", other("write", "DENY_UNLESS_PERMIT"), false, regogen.FilterDeny},
	} {
		for _, sets := range [][]string{
			append(slices.Clone(deniesAnUnknownTarget), ask, tc.set),
			append([]string{tc.set, ask}, deniesAnUnknownTarget...),
		} {
			r := pipRegistry(t)
			load(t, r, "", sets...)
			req := readDoc(t, "a", "x", 1)
			req.Entries[0].Ops[0] = regogen.NewKey("ask")
			if got := decide(t, r, req)[0]; got.Allowed != tc.allowed {
				t.Errorf("%s: Decide(ask) = %+v, want allowed %t", tc.name, got, tc.allowed)
			}
			op := "ask"
			f, err := r.Filter(t.Context(), FilterRequest{Subject: req.Subject, ResourceType: "doc", Operation: &op})
			if err != nil || f.Result != tc.filter {
				t.Errorf("%s: Filter(ask) = %+v, %v, want %s", tc.name, f, err, tc.filter)
			}
		}
	}
}
