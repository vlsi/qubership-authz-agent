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
	"fmt"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
)

const (
	emptyRoles   = `{"sub": "u1", "realm_access": {"roles": []}}`
	missingRoles = `{"sub": "u1"}`
	nullRoles    = `{"sub": "u1", "realm_access": {"roles": null}}`
	roleX        = `{"sub": "u1", "realm_access": {"roles": ["X"]}}`
)

func TestAnEmptyRoleListComparesAsAnEmptyList(t *testing.T) {
	for _, tc := range []struct {
		name, set                   string
		empty, missing, null, withX bool
		// needsRoles is set for an operator that is unknown without a list of
		// roles, so the denial has the reason of an unknown value.
		needsRoles bool
	}{
		{"DENY NOT CONTAINS", denyWhere("subject.roles NOT CONTAINS 'X'"), false, false, false, true, false},
		{"DENY NOT CONTAINS ANY", denyWhere("subject.roles NOT CONTAINS ANY 'X', 'Y'"), false, false, false, true, false},
		{"DENY IS NOT EMPTY", denyWhere("subject.roles IS NOT EMPTY"), true, false, false, false, true},
		{"DENY IS EMPTY", denyWhere("subject.roles IS EMPTY"), false, false, false, true, true},
		{"ALLOW IS EMPTY", set("a", "subject.roles IS EMPTY"), true, false, false, false, true},
		{"ALLOW IS NULL", set("a", "subject.roles IS NULL"), true, true, true, false, false},
		{"ALLOW CONTAINS", set("a", "subject.roles CONTAINS 'X'"), false, false, false, true, false},
	} {
		r := New(Config{}, tab(t), quiet{})
		load(t, r, "", tc.set)
		withoutRoles := ReasonDenied
		if tc.needsRoles {
			withoutRoles = ReasonUnknown
		}
		for _, sub := range []struct {
			name, claims string
			want         bool
			reason       string
		}{
			{"an empty list", emptyRoles, tc.empty, ReasonDenied},
			{"no claim", missingRoles, tc.missing, withoutRoles},
			{"null", nullRoles, tc.null, withoutRoles},
			{"the role X", roleX, tc.withX, ReasonDenied},
		} {
			t.Run(tc.name+"/"+sub.name, func(t *testing.T) {
				for _, items := range []int{1, 2} {
					req := readDoc(t, "a", "x", items)
					req.Claims, req.Bulk = mustObject(t, sub.claims).(*jsonvalue.Object), items > 1
					got, err := r.Decide(t.Context(), req)
					if err != nil {
						t.Errorf("Decide(bulk=%t): %v", req.Bulk, err)
					}
					if len(got) != items {
						t.Errorf("Decide(bulk=%t) gave %d results, want %d", req.Bulk, len(got), items)
					}
					for i, d := range got {
						if d.Allowed != sub.want {
							t.Errorf("Decide(bulk=%t) of item %d: allowed = %t, reason %q, want %t", req.Bulk, i,
								d.Allowed, d.Reason, sub.want)
						}
						if !d.Allowed && !strings.HasPrefix(d.Reason, sub.reason) {
							t.Errorf("Decide(bulk=%t) of item %d: reason = %q, want the prefix %q", req.Bulk, i,
								d.Reason, sub.reason)
						}
					}
				}
				want := map[bool]string{true: "ALLOW", false: "DENY"}[sub.want]
				if got := calculationResultOf(t, r, sub.claims, "doc"); got != want {
					t.Errorf("Filter(doc, read) = %s, want %s", got, want)
				}
			})
		}
	}
}

func TestACallSendsAnEmptyRoleListAsAnEmptyList(t *testing.T) {
	for _, tc := range []struct{ name, claims, want string }{
		{"an empty list", emptyRoles, `{"requestAttributes":{"r":[]}}`},
		{"no claim", missingRoles, `{"requestAttributes":{"r":null}}`},
		{"null", nullRoles, `{"requestAttributes":{"r":null}}`},
		{"the role X", roleX, `{"requestAttributes":{"r":["X"]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, lastBody := bodyServer(t)
			r := pipRegistry(t)
			load(t, r, fmt.Sprintf(`{"tenantId": "a", "name": "subject.g", "pipType": "GENERAL", "url": %q,
				"requestAttributes": {"r": "${subject.roles}"}}`, srv.URL), set("a", "subject.g CONTAINS 'x'"))
			req := readDoc(t, "a", "x", 1)
			req.Claims = mustObject(t, tc.claims).(*jsonvalue.Object)
			if got := decide(t, r, req); !got[0].Allowed {
				t.Errorf("Decide = %+v, want allowed by the answer of the PIP", got[0])
			}
			if got := lastBody(); got != tc.want {
				t.Errorf("body of the call = %s, want %s", got, tc.want)
			}
		})
	}
}
