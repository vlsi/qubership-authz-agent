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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/badrequest"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
)

// nestedElements is a JSON list of n objects {"k": [i, i]}, each of which
// counts four elements: itself in the list, its member, and the member's two
// numbers. The strings of extra follow the objects in the list.
func nestedElements(n int, extra ...string) string {
	elems := make([]string, 0, n+len(extra))
	for i := range n {
		elems = append(elems, fmt.Sprintf(`{"k": [%d, %d]}`, i, i))
	}
	for _, e := range extra {
		elems = append(elems, fmt.Sprintf("%q", e))
	}
	return "[" + strings.Join(elems, ",") + "]"
}

// A value the request carries fails the request with a 400 where it holds
// more than 10000 elements counted at every level, though no list or object
// in it holds more than 2501. A value of 10000 such elements is compared.
func TestARequestWithAValueOfTooManyElementsFails(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "PERMIT_UNLESS_DENY", "DENY", "resource.b == resource.c"), table(t),
		DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	project := func(b string) (*Input, error) {
		t.Helper()
		body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"c": "z", "b": ` + b + `}}`))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		req := Request{Body: body, Values: map[string]Resolved{}}
		m.Resolve(body, req.Values)
		return Project(m, req)
	}
	t.Run("10000 elements", func(t *testing.T) {
		in, err := project(nestedElements(2500))
		if err != nil {
			t.Fatalf("Project: %v, want no error", err)
		}
		if got := evalInput(t, m, in, "allow"); got != true {
			t.Errorf("allow = %v, want true: resource.b differs from resource.c", got)
		}
	})
	t.Run("10001 elements", func(t *testing.T) {
		_, err := project(nestedElements(2500, "x"))
		if !errors.Is(err, errTooManyElements) {
			t.Fatalf("Project: err = %v, want errTooManyElements", err)
		}
		var br *badrequest.Error
		if !errors.As(err, &br) {
			t.Fatalf("Project: err = %#v, want a *badrequest.Error", err)
		}
		if want := "the value of resource.b " + errTooManyElements.Error(); br.Message != want {
			t.Errorf("message = %q, want %q", br.Message, want)
		}
	})
}

// A value at a jsonPath of the resource that holds more than 10000 elements
// fails the request before evaluation, though the comparison reads no index
// of it, whether the path is the whole condition or follows an alternative of
// an OR that holds. A value of 10000 elements is compared.
func TestARequestWithAPathOfTooManyElementsFails(t *testing.T) {
	for _, tc := range []struct {
		condition string
		// allow is the answer at 10000 elements, where resource.x is "1"
		allow bool
	}{
		{"resource.a[0] == 'z'", true},
		{"resource.x == '1' OR resource.a[0] == 'z'", false},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			m, err := Generate(tenantWithSet(t, "PERMIT_UNLESS_DENY", "DENY", tc.condition), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			project := func(a string) (*Input, error) {
				t.Helper()
				body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"x": "1", "a": [` +
					a + `]}}`))
				if err != nil {
					t.Fatalf("ReadBody: %v", err)
				}
				req := Request{Body: body, Values: map[string]Resolved{}}
				m.Resolve(body, req.Values)
				return Project(m, req)
			}
			in, err := project(nestedElements(2500))
			if err != nil {
				t.Fatalf("Project at 10000 elements: %v, want no error", err)
			}
			if got := evalInput(t, m, in, "allow"); got != tc.allow {
				t.Errorf("allow at 10000 elements = %v, want %v", got, tc.allow)
			}
			_, err = project(nestedElements(2500, "x"))
			if !errors.Is(err, errTooManyElements) {
				t.Fatalf("Project at 10001 elements: err = %v, want errTooManyElements", err)
			}
			var br *badrequest.Error
			if !errors.As(err, &br) {
				t.Errorf("Project at 10001 elements: err = %#v, want a *badrequest.Error", err)
			}
		})
	}
}

// A pass of the permission scope whose value holds more than 10000 elements
// reads as a permission scope that failed, named among the failed sources.
// A pass of 10000 elements is compared.
func TestAScopePassOfTooManyElementsReadsAsAFailedScope(t *testing.T) {
	const domain = `["subj","permissionScope.domain"]`
	m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", "resource.a CONTAINS ANY subject.permissionScope.domain"),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	project := func(pass string) *Input {
		t.Helper()
		scope := Scope{Passes: []map[string]Resolved{{domain: resolved(t, "VALUE", pass)}}}
		in, err := Project(m, Request{Body: Body{Operation: "read", ResourceType: "doc"}, Scope: &scope,
			Values: map[string]Resolved{keyA: resolved(t, "VALUE", `["z"]`)}})
		if err != nil {
			t.Fatalf("Project: %v", err)
		}
		return in
	}
	in := project(nestedElements(2499, "z", "y", "x", "w"))
	if in.ScopeFailed {
		t.Errorf("ScopeFailed with a pass of 10000 elements = true, want false")
	}
	if got := evalInput(t, m, in, "allow"); got != true {
		t.Errorf("allow with a pass of 10000 elements that holds z = %v, want true", got)
	}
	in = project(nestedElements(2499, "z", "y", "x", "w", "v"))
	if !in.ScopeFailed {
		t.Errorf("ScopeFailed with a pass of 10001 elements = false, want true")
	}
	if got := in.FailedSources(); !slices.Contains(got, ScopePIP) {
		t.Errorf("FailedSources() = %q, want it to name %s", got, ScopePIP)
	}
}

// An answer of a GENERAL PIP of more than 10000 elements reads as a PIP that
// failed rather than failing the request, as an answer too big to look up
// does. An answer of 10000 elements is compared.
func TestAPIPAnswerOfTooManyElementsReadsAsAFailedPIP(t *testing.T) {
	tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a CONTAINS ANY subject.g",
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"}`)
	opt := DefaultOptions()
	opt.Decision = true
	m, err := Generate(tree, table(t), opt)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	decision := func(g Resolved) any {
		return evalRule(t, m, Request{Body: Body{Operation: "read", ResourceType: "doc"},
			Values: map[string]Resolved{keyA: resolved(t, "VALUE", `["z"]`), `["subj","g"]`: g}}, "decision")
	}
	failed := decision(resolved(t, "ERROR", ""))
	if got := decision(resolved(t, "VALUE", nestedElements(2499, "z", "y", "x", "w"))); got != "permit" {
		t.Errorf("decision with an answer of 10000 elements that holds z = %v, want permit", got)
	}
	if got := decision(resolved(t, "VALUE", nestedElements(2499, "z", "y", "x", "w", "v"))); got != failed {
		t.Errorf("decision with an answer of 10001 elements = %v, want %v as with a failed PIP", got, failed)
	}
}

// A value the request carries fails the request with a 400 where a string, a
// member key, or a number in it, at any level, is longer than 64 KiB. A value
// whose texts are 64 KiB long is compared.
func TestARequestWithAValueOfATooLongTextFails(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "PERMIT_UNLESS_DENY", "DENY", "resource.b == resource.c"), table(t),
		DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	project := func(b string) (*Input, error) {
		t.Helper()
		body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"c": "z", "b": ` + b + `}}`))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		req := Request{Body: body, Values: map[string]Resolved{}}
		m.Resolve(body, req.Values)
		return Project(m, req)
	}
	long := func(n int) string { return strings.Repeat("y", n) }
	digits := func(n int) string { return "1" + strings.Repeat("0", n-1) }
	for _, tc := range []struct {
		name string
		// value returns resource.b with its longest text n bytes long
		value func(n int) string
	}{
		{"a string", func(n int) string { return `"` + long(n) + `"` }},
		{"a string in a list in an object", func(n int) string { return `{"k": ["x", "` + long(n) + `"]}` }},
		{"a member key", func(n int) string { return `[{"` + long(n) + `": 1}]` }},
		{"a number", func(n int) string { return `[` + digits(n) + `]` }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, err := project(tc.value(64 << 10))
			if err != nil {
				t.Fatalf("Project at 65536 bytes: %v, want no error", err)
			}
			if got := evalInput(t, m, in, "allow"); got != true {
				t.Errorf("allow at 65536 bytes = %v, want true: resource.b differs from resource.c", got)
			}
			_, err = project(tc.value(64<<10 + 1))
			if !errors.Is(err, errTextTooLong) {
				t.Fatalf("Project at 65537 bytes: err = %v, want errTextTooLong", err)
			}
			var br *badrequest.Error
			if !errors.As(err, &br) {
				t.Fatalf("Project at 65537 bytes: err = %#v, want a *badrequest.Error", err)
			}
			if want := "the value of resource.b " + errTextTooLong.Error(); br.Message != want {
				t.Errorf("message = %q, want %q", br.Message, want)
			}
		})
	}
}

// A string longer than 64 KiB at a jsonPath of the resource fails the request
// before evaluation, though the comparison reads no index of it.
func TestARequestWithAPathOfATooLongTextFails(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "PERMIT_UNLESS_DENY", "DENY", "resource.x == '1' OR resource.a[0] == 'z'"),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	project := func(n int) (*Input, error) {
		t.Helper()
		body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"x": "1", "a": ["` +
			strings.Repeat("y", n) + `"]}}`))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		req := Request{Body: body, Values: map[string]Resolved{}}
		m.Resolve(body, req.Values)
		return Project(m, req)
	}
	in, err := project(64 << 10)
	if err != nil {
		t.Fatalf("Project at 65536 bytes: %v, want no error", err)
	}
	if got := evalInput(t, m, in, "allow"); got != false {
		t.Errorf("allow at 65536 bytes = %v, want false: resource.x is 1", got)
	}
	_, err = project(64<<10 + 1)
	if !errors.Is(err, errTextTooLong) {
		t.Fatalf("Project at 65537 bytes: err = %v, want errTextTooLong", err)
	}
}

// An answer of a GENERAL PIP with a string longer than 64 KiB reads as a PIP
// that failed rather than failing the request. An answer whose strings are
// 64 KiB long is compared.
func TestAPIPAnswerOfATooLongTextReadsAsAFailedPIP(t *testing.T) {
	tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a CONTAINS ANY subject.g",
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"}`)
	opt := DefaultOptions()
	opt.Decision = true
	m, err := Generate(tree, table(t), opt)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	decision := func(g Resolved) any {
		return evalRule(t, m, Request{Body: Body{Operation: "read", ResourceType: "doc"},
			Values: map[string]Resolved{keyA: resolved(t, "VALUE", `["z"]`), `["subj","g"]`: g}}, "decision")
	}
	answer := func(n int) Resolved { return resolved(t, "VALUE", `["z", "`+strings.Repeat("y", n)+`"]`) }
	failed := decision(resolved(t, "ERROR", ""))
	if got := decision(answer(64 << 10)); got != "permit" {
		t.Errorf("decision with an answer of a 65536-byte string that holds z = %v, want permit", got)
	}
	if got := decision(answer(64<<10 + 1)); got != failed {
		t.Errorf("decision with an answer of a 65537-byte string = %v, want %v as with a failed PIP", got, failed)
	}
}

func TestOverLimitsCountsEveryLevel(t *testing.T) {
	for _, tc := range []struct {
		name, value           string
		elements, text, total int
		want                  overLimit
	}{
		{"scalar", `"x"`, 0, 1, 1, withinLimits},
		{"list at the limit", `[1, 2]`, 2, 1, 9, withinLimits},
		{"list over the limit", `[1, 2, 3]`, 2, 1, 9, overElements},
		{"object members", `{"a": 1, "b": 2, "c": 3}`, 2, 1, 9, overElements},
		{"nested list", `[[1, 2]]`, 2, 1, 9, overElements},
		{"list in an object", `{"a": [1, 2]}`, 2, 1, 9, overElements},
		{"object in a list", `[{"a": 1}]`, 2, 1, 9, withinLimits},
		{"object in a list over", `[{"a": 1, "b": 2}]`, 2, 1, 9, overElements},
		{"string at the limit", `"xy"`, 2, 2, 9, withinLimits},
		{"string over the limit", `"xyz"`, 2, 2, 9, overText},
		{"nested string over the limit", `[{"a": ["xyz"]}]`, 4, 2, 9, overText},
		{"key over the limit", `{"abc": 1}`, 2, 2, 9, overText},
		{"number over the limit", `[123]`, 2, 2, 9, overText},
		{"bool and null", `[true, null]`, 2, 2, 0, withinLimits},
		{"texts at the total", `["ab", "cd"]`, 2, 2, 4, withinLimits},
		{"texts over the total", `["ab", "cd", "e"]`, 3, 2, 4, overTotal},
		{"keys and numbers count to the total", `{"ab": 12, "c": 3}`, 2, 2, 5, overTotal},
		{"nested texts count to the total", `[{"a": ["bc"]}, "d"]`, 4, 2, 3, overTotal},
		{"a text over its limit before the total", `["abc"]`, 1, 2, 1, overText},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := valueLimits{elements: tc.elements, text: tc.text, total: tc.total}
			if got := overLimits(resolved(t, "VALUE", tc.value).Value, l); got != tc.want {
				t.Errorf("overLimits(%s, %+v) = %v, want %v", tc.value, l, got, tc.want)
			}
		})
	}
}

// textList is a JSON list that starts with the string first and continues
// with distinct strings of at most 64 KiB, so that its strings take total
// bytes in all.
func textList(first string, total int) string {
	elems := []string{fmt.Sprintf("%q", first)}
	left := total - len(first)
	for i := 0; left > 0; i++ {
		n := min(left, 64<<10)
		elems = append(elems, `"`+fmt.Sprintf("%05d", i)[:min(n, 5)]+strings.Repeat("y", max(n-5, 0))+`"`)
		left -= n
	}
	return "[" + strings.Join(elems, ",") + "]"
}

// A value the request carries fails the request with a 400 where its strings,
// member keys, and numbers take more than 1 MiB in all, though each is within
// 64 KiB. A value of 1 MiB of strings is compared.
func TestARequestWithAValueOfTooMuchTextFails(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "PERMIT_UNLESS_DENY", "DENY", "resource.b == resource.c"), table(t),
		DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	project := func(b string) (*Input, error) {
		t.Helper()
		body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"c": "z", "b": ` + b + `}}`))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		req := Request{Body: body, Values: map[string]Resolved{}}
		m.Resolve(body, req.Values)
		return Project(m, req)
	}
	in, err := project(textList("x", 1<<20))
	if err != nil {
		t.Fatalf("Project at 1 MiB of strings: %v, want no error", err)
	}
	if got := evalInput(t, m, in, "allow"); got != true {
		t.Errorf("allow at 1 MiB of strings = %v, want true: resource.b differs from resource.c", got)
	}
	_, err = project(textList("x", 1<<20+1))
	if !errors.Is(err, errTooMuchText) {
		t.Fatalf("Project at 1 MiB and 1 byte of strings: err = %v, want errTooMuchText", err)
	}
	var br *badrequest.Error
	if !errors.As(err, &br) {
		t.Fatalf("Project: err = %#v, want a *badrequest.Error", err)
	}
	if want := "the value of resource.b holds more than 1 MiB (1048576 bytes)"; !strings.HasPrefix(br.Message, want) {
		t.Errorf("message = %q, want %q", br.Message, want)
	}
}

// A value at a jsonPath of the resource whose strings take more than 1 MiB
// in all fails the request before evaluation, though the comparison reads no
// index of it and an alternative of an OR ahead of it holds.
func TestARequestWithAPathOfTooMuchTextFails(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "PERMIT_UNLESS_DENY", "DENY", "resource.x == '1' OR resource.a[0] == 'z'"),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	project := func(total int) (*Input, error) {
		t.Helper()
		body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"x": "1", "a": [` +
			textList("z", total) + `]}}`))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		req := Request{Body: body, Values: map[string]Resolved{}}
		m.Resolve(body, req.Values)
		return Project(m, req)
	}
	in, err := project(1 << 20)
	if err != nil {
		t.Fatalf("Project at 1 MiB of strings: %v, want no error", err)
	}
	if got := evalInput(t, m, in, "allow"); got != false {
		t.Errorf("allow at 1 MiB of strings = %v, want false: resource.x is 1", got)
	}
	_, err = project(1<<20 + 1)
	if !errors.Is(err, errTooMuchText) {
		t.Fatalf("Project at 1 MiB and 1 byte of strings: err = %v, want errTooMuchText", err)
	}
}

// An answer of a GENERAL PIP whose strings take more than 1 MiB in all reads
// as a PIP that failed. An answer of 1 MiB of strings is compared.
func TestAPIPAnswerOfTooMuchTextReadsAsAFailedPIP(t *testing.T) {
	tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a CONTAINS ANY subject.g",
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"}`)
	opt := DefaultOptions()
	opt.Decision = true
	m, err := Generate(tree, table(t), opt)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	decision := func(g Resolved) any {
		return evalRule(t, m, Request{Body: Body{Operation: "read", ResourceType: "doc"},
			Values: map[string]Resolved{keyA: resolved(t, "VALUE", `["z"]`), `["subj","g"]`: g}}, "decision")
	}
	failed := decision(resolved(t, "ERROR", ""))
	if got := decision(asPIPList(resolved(t, "VALUE", textList("z", 1<<20)))); got != "permit" {
		t.Errorf("decision with an answer of 1 MiB of strings that holds z = %v, want permit", got)
	}
	if got := decision(asPIPList(resolved(t, "VALUE", textList("z", 1<<20+1)))); got != failed {
		t.Errorf("decision with an answer of 1 MiB and 1 byte of strings = %v, want %v as with a failed PIP",
			got, failed)
	}
}

// The roles of a request that a simplified policy reads fail the request with
// a 400 over the limits, as the record of subject.roles does in a condition:
// more than 10000 roles, a role of more than 64 KiB, or roles of more than
// 1 MiB in all. A module whose policies read no role leaves the roles alone.
func TestRolesOverTheLimitsFailARequestThatASimplifiedPolicyReads(t *testing.T) {
	simplified := `{"policySets": [{"policySetId": "s", "name": "s", "status": "ACTIVE", "type": "SIMPLIFIED",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"policies": [{"policyId": "p", "target": "operation == 'read'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "t1", "rules": [{"ruleId": "r", "target": "subject.roles CONTAINS ANY 'reader'",
				"effect": "ALLOW", "tenantId": "t1"}]}]}]}`
	exp, err := policyir.FromRegular([]byte(simplified), []byte(`{"pips": []}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	reads, err := Generate(exp.Trees["t1"], table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	ignores, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.c == 'z'"), table(t),
		DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	many := make([]string, 10000)
	for i := range many {
		many[i] = fmt.Sprintf("r%d", i)
	}
	many[0] = "reader"
	long := strings.Repeat("y", 64<<10)
	// rolesOf returns reader followed by roles of at most 64 KiB each, whose
	// bytes come to total
	rolesOf := func(total int) []string {
		var roles []string
		if err := json.Unmarshal([]byte(textList("reader", total)), &roles); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		return roles
	}
	checkUnused := func(t *testing.T, roles []string) {
		t.Helper()
		body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"c": "z"}}`))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		other := Request{Body: body, Roles: roles, Values: map[string]Resolved{}}
		ignores.Resolve(body, other.Values)
		if _, err := Project(ignores, other); err != nil {
			t.Errorf("Project of a module that reads no role: %v, want no error", err)
		}
	}
	for _, tc := range []struct {
		name  string
		roles []string
	}{
		{"10000 roles", many},
		{"a role of 65536 bytes", []string{"reader", long}},
		{"roles of 1 MiB in all", rolesOf(1 << 20)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Roles: tc.roles,
				Values: map[string]Resolved{}}
			in, err := Project(reads, req)
			if err != nil {
				t.Fatalf("Project: %v, want no error", err)
			}
			if got := evalInput(t, reads, in, "allow"); got != true {
				t.Errorf("allow = %v, want true: the roles hold reader", got)
			}
			checkUnused(t, tc.roles)
		})
	}
	for _, tc := range []struct {
		name  string
		roles []string
		want  error
	}{
		{"10001 roles", append(slices.Clone(many), "x"), errTooManyElements},
		{"a role of 65537 bytes", []string{"reader", long + "y"}, errTextTooLong},
		{"roles of 1 MiB and 1 byte in all", rolesOf(1<<20 + 1), errTooMuchText},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Roles: tc.roles,
				Values: map[string]Resolved{}}
			_, err := Project(reads, req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Project: err = %v, want %v", err, tc.want)
			}
			var br *badrequest.Error
			if !errors.As(err, &br) || !strings.HasPrefix(br.Message, "the value of subject.roles holds ") {
				t.Errorf("Project: err = %#v, want a *badrequest.Error about subject.roles", err)
			}
			checkUnused(t, tc.roles)
		})
	}
}

// A number of more than 64 KiB is not the repeat of a shorter spelling of
// the same value, for either way of dropping repeats, so a list keeps it in
// either order and its record is refused, nor are two long numbers of
// different values one element. A spelling of 64 KiB is still the repeat of
// a shorter one.
func TestALongNumberIsNotTheRepeatOfAShortSpelling(t *testing.T) {
	long := jsonvalue.Number("1." + strings.Repeat("0", 64<<10-1))
	for _, l := range [][]jsonvalue.Value{{jsonvalue.Number("1"), long}, {long, jsonvalue.Number("1")}} {
		if got := dedupe(l); len(got) != 2 {
			t.Errorf("dedupe([%.6s…, %.6s…]) kept %d elements, want 2", l[0], l[1], len(got))
		}
	}
	if pyKey(jsonvalue.Number("1")) == pyKey(long) {
		t.Errorf("pyKey(1) = pyKey(1.000…), want them to differ for a number of more than 65536 bytes")
	}
	other := jsonvalue.Number("2." + strings.Repeat("0", 64<<10-1))
	if got := dedupe([]jsonvalue.Value{long, other}); len(got) != 2 {
		t.Errorf("dedupe of two long numbers of different values kept %d elements, want 2", len(got))
	}
	if pyKey(long) == pyKey(other) {
		t.Errorf("pyKey(1.000…) = pyKey(2.000…), want them to differ")
	}
	atLimit := jsonvalue.Number("1." + strings.Repeat("0", 64<<10-2))
	for _, short := range [][]jsonvalue.Value{
		{jsonvalue.Number("1"), jsonvalue.Number("1.0")},
		{jsonvalue.Number("1"), atLimit},
	} {
		if got := dedupe(short); len(got) != 1 {
			t.Errorf("dedupe([%.6s…, %.6s… of %d bytes]) kept %d elements, want 1", short[0], short[1],
				len(short[1].(jsonvalue.Number)), len(got))
		}
		if pyKey(short[0]) != pyKey(short[1]) {
			t.Errorf("pyKey(%.6s…) != pyKey(%.6s… of %d bytes), want one key", short[0], short[1],
				len(short[1].(jsonvalue.Number)))
		}
	}
}

// A GENERAL PIP answer or an entitlements answer that holds a number of more
// than 64 KiB reads as a failed source whether or not a shorter spelling of
// the same number comes first. Compared, the answer would allow, since the
// resource holds 1.
func TestASourceWithALongSpellingOfANumberFailsInEitherOrder(t *testing.T) {
	long := "1." + strings.Repeat("0", 64<<10-1)
	for _, order := range []string{"1, " + long, long + ", 1"} {
		t.Run("GENERAL "+order[:6], func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("[" + order + "]"))
			}))
			t.Cleanup(srv.Close)
			if allowedWithSource(t, "resource.a CONTAINS ANY subject.g",
				`{"name": "subject.g", "pipType": "GENERAL", "url": "`+srv.URL+`"}`, "") {
				t.Errorf("allow over an answer [%.6s…] = true, want false as with a failed PIP", order)
			}
		})
		t.Run("entitlements "+order[:6], func(t *testing.T) {
			ids := strings.ReplaceAll(`{"resourceId": `+order+`}`, ", ", `}, {"resourceId": `)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"entitlements": [{"resourceType": "order", "references": [{"name": "owner",
					"resources": [` + ids + `]}]}]}`))
			}))
			t.Cleanup(srv.Close)
			if allowedWithSource(t, "resource.a CONTAINS ANY subject.entitledResources.of('order').as('owner')", "",
				srv.URL) {
				t.Errorf("allow over resource IDs [%.6s…] = true, want false as with a failed call", order)
			}
		})
	}
}

// allowedWithSource evaluates allow for a resource whose a is [1], under a
// rule of the condition given, the PIPs given, and the entitlements service at
// ent.
func allowedWithSource(t *testing.T, condition, pips, ent string) bool {
	t.Helper()
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", condition, pips), table(t),
		DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	req := Request{Entitlements: ent, Body: Body{Operation: "read", ResourceType: "doc", HasResource: true,
		Resource: mustDecode(t, `{"a": [1]}`)}, Values: map[string]Resolved{keySubjID: resolved(t, "VALUE", `"u1"`)}}
	m.Resolve(req.Body, req.Values)
	m.ResolveSubject(&req)
	in, err := Project(m, req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	pq, err := rego.New(append([]func(*rego.Rego){rego.Query("data." + DefaultOptions().Package + ".allow"),
		rego.Module("gen.rego", m.Text)}, Builtins()...)...).PrepareForEval(context.Background())
	if err != nil {
		t.Fatalf("PrepareForEval: %v", err)
	}
	h := &regobuiltins.HTTP{Token: own}
	rs, err := pq.Eval(in.Context(h.Context(regobuiltins.WithCalls(context.Background()))),
		rego.EvalParsedInput(in.Value()))
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	return len(rs) == 1 && rs[0].Expressions[0].Value == true
}

// Only a value supplied by the caller can fail the request with a 400.
// TestARefusedDefaultDoesNotRefuseTheRequest covers the fallback.
func TestATokenOrHeaderValueOfATooLongTextFails(t *testing.T) {
	long := strings.Repeat("y", 64<<10+1)
	for _, tc := range []struct {
		name, pip, claims string
		headers           map[string]string
	}{
		{"a token claim", `{"name": "subject.v", "pipType": "TOKEN", "claim": "c"}`, `{"c": "` + long + `"}`, nil},
		{"a header", `{"name": "subject.v", "pipType": "HEADER", "header": "X-H"}`, `{}`,
			map[string]string{"x-h": long}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.v == 'x'", tc.pip),
				table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Values: map[string]Resolved{},
				Claims: mustDecode(t, tc.claims).(*jsonvalue.Object), Headers: tc.headers}
			m.ResolveSubject(&req)
			_, err = Project(m, req)
			if !errors.Is(err, errTextTooLong) {
				t.Fatalf("Project: err = %v, want errTextTooLong", err)
			}
			var br *badrequest.Error
			if !errors.As(err, &br) {
				t.Errorf("Project: err = %#v, want a *badrequest.Error", err)
			}
		})
	}
}

// A pass of the permission scope with a string of more than 64 KiB reads as a
// permission scope that failed.
func TestAScopePassOfATooLongTextReadsAsAFailedScope(t *testing.T) {
	const domain = `["subj","permissionScope.domain"]`
	m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", "resource.a CONTAINS ANY subject.permissionScope.domain"),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	for _, tc := range []struct {
		n      int
		failed bool
	}{{64 << 10, false}, {64<<10 + 1, true}} {
		scope := Scope{Passes: []map[string]Resolved{{domain: resolved(t, "VALUE",
			`["z", "`+strings.Repeat("y", tc.n)+`"]`)}}}
		in, err := Project(m, Request{Body: Body{Operation: "read", ResourceType: "doc"}, Scope: &scope,
			Values: map[string]Resolved{keyA: resolved(t, "VALUE", `["z"]`)}})
		if err != nil {
			t.Fatalf("Project: %v", err)
		}
		if in.ScopeFailed != tc.failed {
			t.Errorf("ScopeFailed with a string of %d bytes = %v, want %v", tc.n, in.ScopeFailed, tc.failed)
		}
	}
}
