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
	"reflect"
	"slices"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

const keyR = `["subj","r"]`

// resolveSubject generates the module of a set whose condition reads
// subject.r, declared by pip, and resolves the subject of a request with
// claims and headers.
func resolveSubject(t *testing.T, pip, claims string, headers map[string]string) (Resolved, []string) {
	t.Helper()
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.r == 'x'", pip),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	req := Request{Headers: headers}
	if claims != "" {
		req.Claims = mustDecode(t, claims).(*jsonvalue.Object)
	}
	unread := m.ResolveSubject(&req)
	return req.Values[keyR], unread
}

func TestResolveSubject_ReadsAHeaderPIP(t *testing.T) {
	for _, tc := range []struct {
		name, pip string
		headers   map[string]string
		want      Resolved
	}{
		{"one item", `{"name": "subject.r", "pipType": "HEADER", "header": "X-R"}`,
			map[string]string{"x-r": " a\t"}, resolved(t, "VALUE", `"a"`)},
		{"items split at commas, repeats dropped", `{"name": "subject.r", "pipType": "HEADER", "header": "X-R"}`,
			map[string]string{"x-r": "a, b ,a,"}, Resolved{State: "VALUE", Value: []jsonvalue.Value{"a", "b"}, PIPList: true}},
		{"a byte above ASCII as one Latin-1 character", `{"name": "subject.r", "pipType": "HEADER", "header": "X-R"}`,
			map[string]string{"x-r": "\xe9"}, resolved(t, "VALUE", `"é"`)},
		{"an empty header takes the default", `{"name": "subject.r", "pipType": "HEADER", "header": "X-R", "defaultValue": "d"}`,
			map[string]string{"x-r": "  "}, resolved(t, "VALUE", `"d"`)},
		{"no header and no default", `{"name": "subject.r", "pipType": "HEADER", "header": "X-R"}`,
			map[string]string{}, Resolved{State: "PIP_EMPTY"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := resolveSubject(t, tc.pip, "", tc.headers)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("value of subject.r = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestResolveSubject_ReadsATokenPIP(t *testing.T) {
	for _, tc := range []struct {
		name, pip, claims string
		want              Resolved
	}{
		{"a claim by name", `{"name": "subject.r", "pipType": "TOKEN", "claim": "region"}`,
			`{"region": "eu"}`, resolved(t, "VALUE", `"eu"`)},
		{"a claim by a path from $", `{"name": "subject.r", "pipType": "TOKEN", "claim": "$.a.b"}`,
			`{"a": {"b": 1}}`, resolved(t, "VALUE", `1`)},
		{"a root bracket read as a key", `{"name": "subject.r", "pipType": "TOKEN", "claim": "['a.b']"}`,
			`{"a.b": "k"}`, resolved(t, "VALUE", `"k"`)},
		{"a list claim, repeats dropped", `{"name": "subject.r", "pipType": "TOKEN", "claim": "l"}`,
			`{"l": ["x", "x"]}`, resolved(t, "VALUE", `"x"`)},
		{"a missing claim takes the default split at commas", `{"name": "subject.r", "pipType": "TOKEN", "claim": "c", "defaultValue": "x, y"}`,
			`{}`, asPIPList(resolved(t, "VALUE", `["x", "y"]`))},
		{"a list claim of two values", `{"name": "subject.r", "pipType": "TOKEN", "claim": "l"}`,
			`{"l": ["x", "y"]}`, asPIPList(resolved(t, "VALUE", `["x", "y"]`))},
		{"a claim that repeats one list", `{"name": "subject.r", "pipType": "TOKEN", "claim": "l"}`,
			`{"l": [["x", "y"], ["x", "y"]]}`, resolved(t, "VALUE", `["x", "y"]`)},
		{"a missing claim without a default", `{"name": "subject.r", "pipType": "TOKEN", "claim": "c"}`,
			`{}`, Resolved{State: "PIP_EMPTY"}},
		{"a missing claim with a default of false", `{"name": "subject.r", "pipType": "TOKEN", "claim": "c", "defaultValue": false}`,
			`{}`, Resolved{State: "PIP_EMPTY"}},
		{"a missing claim with a default of 0", `{"name": "subject.r", "pipType": "TOKEN", "claim": "c", "defaultValue": 0}`,
			`{}`, Resolved{State: "PIP_EMPTY"}},
		{"a missing claim with a default of 0.0", `{"name": "subject.r", "pipType": "TOKEN", "claim": "c", "defaultValue": 0.0}`,
			`{}`, Resolved{State: "PIP_EMPTY"}},
		{"a missing claim with an empty string default", `{"name": "subject.r", "pipType": "TOKEN", "claim": "c", "defaultValue": ""}`,
			`{}`, Resolved{State: "PIP_EMPTY"}},
		{"a missing claim with an empty list default", `{"name": "subject.r", "pipType": "TOKEN", "claim": "c", "defaultValue": []}`,
			`{}`, Resolved{State: "PIP_EMPTY"}},
		{"a missing claim with an empty object default", `{"name": "subject.r", "pipType": "TOKEN", "claim": "c", "defaultValue": {}}`,
			`{}`, Resolved{State: "PIP_EMPTY"}},
		{"a missing claim takes a default of true as its text", `{"name": "subject.r", "pipType": "TOKEN", "claim": "c", "defaultValue": true}`,
			`{}`, resolved(t, "VALUE", `"True"`)},
		{"a missing claim takes a default of 5 as its text", `{"name": "subject.r", "pipType": "TOKEN", "claim": "c", "defaultValue": 5}`,
			`{}`, resolved(t, "VALUE", `"5"`)},
		{"a blank claim", `{"name": "subject.r", "pipType": "TOKEN", "claim": " "}`,
			`{}`, Resolved{State: "ERROR"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, unread := resolveSubject(t, tc.pip, tc.claims, nil)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("value of subject.r = %+v, want %+v", got, tc.want)
			}
			if len(unread) != 0 {
				t.Errorf("unread = %v, want none", unread)
			}
		})
	}
}

// A MAPPING PIP read by its own name is ABSENT, and a GENERAL PIP is left to
// the module, which calls it.
func TestResolveSubject_ReadsAMappingPIPByNameAsAbsent(t *testing.T) {
	got, unread := resolveSubject(t, `{"name": "subject.r", "pipType": "MAPPING", "productMapping": {"x": ["R"]}}`, `{}`, nil)
	if want := (Resolved{State: "ABSENT"}); got != want || len(unread) != 0 {
		t.Errorf("MAPPING: value %+v, unread %v; want %+v, none", got, unread, want)
	}

	got, unread = resolveSubject(t, `{"name": "subject.r", "pipType": "GENERAL", "url": "http://pip/r"}`, `{}`, nil)
	if got != (Resolved{}) || len(unread) != 0 {
		t.Errorf("GENERAL: value %+v, unread %v; want no value and none unread", got, unread)
	}
}

// subject.entitledResources is left to the module where the request names
// the entitlements service, and is ERROR, named for the reason of a denial,
// where it does not.
func TestResolveSubject_LeavesEntitlementsToTheModuleWithAService(t *testing.T) {
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW",
		"subject.entitledResources.of('order').as('owner') CONTAINS resource.id", ""), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	key := ""
	for _, r := range m.Refs {
		if r.ent != nil {
			key = r.Key
		}
	}
	if key == "" {
		t.Fatalf("the module has no entitlements operand: %+v", m.Refs)
	}

	with := Request{Entitlements: "http://ent"}
	if unread := m.ResolveSubject(&with); len(unread) != 0 || with.Values[key] != (Resolved{}) {
		t.Errorf("with a service: value %+v, unread %v; want no value and none unread", with.Values[key], unread)
	}
	var without Request
	unread := m.ResolveSubject(&without)
	if want := (Resolved{State: "ERROR"}); without.Values[key] != want ||
		!slices.Equal(unread, []string{"subject.entitledResources"}) {
		t.Errorf("without a service: value %+v, unread %v; want %+v, [subject.entitledResources]", without.Values[key],
			unread, want)
	}
}

// A request reads the claim of a TOKEN PIP through the cached compiled path:
// a second call of claimPath for one claim returns the same path as the
// first call, whether or not the first call compiled it, with the claim
// written with its $ or without it.
func TestClaimPathReusesTheCachedPath(t *testing.T) {
	for _, claim := range []string{"realm_access.roles", "$.realm_access.roles", "groups[?(@ =~ /adm.*/i)]"} {
		t.Run(claim, func(t *testing.T) {
			decl := &policyir.PIP{Name: "subject.t", Type: policyir.PIPToken, Claim: claim}
			first, err := claimPath(decl)
			if err != nil || first == nil {
				t.Fatalf("claimPath(%q) = %v, %v; want a path", claim, first, err)
			}
			if again, _ := claimPath(decl); again != first {
				t.Errorf("claimPath(%q) compiled the claim again: %p, then %p", claim, first, again)
			}
		})
	}
}
