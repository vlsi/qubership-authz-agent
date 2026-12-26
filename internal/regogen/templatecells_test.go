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
	"errors"
	"slices"
	"strings"
	"testing"
)

// Generate expands every class the domain of an operand's kind holds, so a
// cell of the tables that names a value rule without a template takes the
// whole tenant out of service whatever the request. Every pair of operands
// of a different kind, under every collection and equality operator, must
// generate: a comparison may be refused for its form, but never for a
// missing template.
func TestEveryCellOfACollectionOrEqualityOperatorHasATemplate(t *testing.T) {
	t.Parallel()
	const pips = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
		{"name": "subject.t", "pipType": "TOKEN", "claim": "t"},
		{"name": "subject.h", "pipType": "HEADER", "header": "X-H"},
		{"name": "subject.m", "pipType": "MAPPING", "subjectKey": "subject.name", "mapping": {}}`
	refs := []string{
		"subject.id", "subject.name", "subject.roles", "subject.scopes", "subject.permissions",
		"subject.g", "subject.t", "subject.h", "resource.a", "resource",
		"subject.entitledResources.of('doc').as('r')",
	}
	literals := []string{"'x'", "5", "true", "null", "'x', 'y'", "5, 'x'"}
	ops := []string{"==", "!=", "IN", "NOT IN", "CONTAINS", "NOT CONTAINS", "CONTAINS ANY", "NOT CONTAINS ANY",
		"IS SUBSET", "IS NOT SUBSET"}
	tab := table(t)
	for _, op := range ops {
		for _, l := range append(refs, literals...) {
			for _, r := range append(refs, literals...) {
				if slices.Contains(literals, l) && (slices.Contains(literals, r) || strings.Contains(l, ",")) {
					// two literals compare at load, and a literal list
					// stands on the right only
					continue
				}
				cond := l + " " + op + " " + r
				_, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", cond, pips), tab,
					DefaultOptions())
				var rej *RejectedError
				if err != nil && !errors.As(err, &rej) {
					t.Errorf("%s: Generate: %v", cond, err)
				}
				if rej == nil {
					continue
				}
				for _, x := range rej.Rejections {
					if x.Form == FormGenerator {
						t.Errorf("%s: %s", cond, x.Text)
					}
				}
			}
		}
	}
}

// A null holds no element and equals none, so under every operator that
// compares elements a null on the right of a GENERAL list contains nothing;
// a null element of the list on the left fails the comparison first.
func TestAGeneralListComparedWithANullOnTheRight(t *testing.T) {
	for _, tc := range []struct {
		op, g string
		want  bool
	}{
		{"CONTAINS ANY", `[true]`, false},
		{"NOT CONTAINS ANY", `[true]`, true},
		{"NOT CONTAINS ANY", `[null]`, false},
		{"CONTAINS", `[true]`, false},
		{"NOT CONTAINS", `[true]`, true},
	} {
		t.Run(tc.op+" over "+tc.g, func(t *testing.T) {
			tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g "+tc.op+" subject.id", generalPIPs)
			values := map[string]Resolved{`["subj","g"]`: resolved(t, "SINGLE_ODD", tc.g),
				`["subj","id"]`: resolved(t, "VALUE", `null`)}
			if got := decideValues(t, tree, DefaultOptions(), values); got != tc.want {
				t.Errorf("allow(subject.g = %s %s subject.id = null) = %v, want %v", tc.g, tc.op, got, tc.want)
			}
		})
	}
}
