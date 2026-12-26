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
	"testing"

	"authz-agent/internal/regogen/spectables"
)

// noValueLegacy is what the parity goldens record for a source without a
// value. golden names the case file under the goldens of the parity suite
// and the case. A row without one names in rule the ADR rule its form
// follows, or says that neither a golden nor a rule decides it and the form
// is the one the agent wrote before the table.
var noValueLegacy = []struct {
	src      nvSource
	consumer nvConsumer
	states   []spectables.State
	want     nvForm
	golden   string
	rule     string
}{
	// a service account whose token has no client_id: check/filter answers
	// DENY to owner==${subject.id}
	{nvSubjectScalar, inFilter, []spectables.State{spectables.StateNull}, formFail,
		"round72/callers-service-id.json c72-service-id-filter filter-as-m2m", ""},
	{nvSubjectScalar, inFilter, []spectables.State{spectables.StateAbsent, spectables.StateEmptyColl,
		spectables.StatePIPEmpty, spectables.StatePIPNull}, formFail, "", "ADR-0099 R6"},
	{nvSubjectRoles, inFilter, []spectables.State{spectables.StateNull, spectables.StateAbsent,
		spectables.StateEmptyColl, spectables.StatePIPEmpty, spectables.StatePIPNull}, formEmpty, "", "ADR-0099 R13"},
	{nvSubjectScopes, inFilter, []spectables.State{spectables.StateNull, spectables.StateAbsent,
		spectables.StateEmptyColl, spectables.StatePIPEmpty, spectables.StatePIPNull}, formEmpty, "", "ADR-0099 R13"},
	{nvHeader, inFilter, []spectables.State{spectables.StateNull, spectables.StateAbsent,
		spectables.StateEmptyColl, spectables.StatePIPEmpty, spectables.StatePIPNull}, formEmpty, "", "ADR-0099 R13"},
	{nvToken, inFilter, []spectables.State{spectables.StateNull, spectables.StateAbsent,
		spectables.StateEmptyColl, spectables.StatePIPEmpty, spectables.StatePIPNull}, formEmpty, "", "ADR-0099 R13"},
	{nvToken, inFilter, []spectables.State{spectables.StateError}, formFail, "", "ADR-0099 R6"},
	{nvPermissions, inFilter, []spectables.State{spectables.StateNull, spectables.StateEmptyColl,
		spectables.StatePIPEmpty, spectables.StatePIPNull}, formEmpty, "", "ADR-0099 R13"},
	// no MAPPING PIP
	{nvPermissions, inFilter, []spectables.State{spectables.StateAbsent}, formFail, "", "ADR-0099 R6"},
	{nvScopeKey, inFilter, []spectables.State{spectables.StateEmptyColl}, formEmpty, "", "ADR-0099 R13"},
	{nvScopeKey, inFilter, []spectables.State{spectables.StateAbsent, spectables.StateError,
		spectables.StateScopeOutside}, formFail, "", "ADR-0099 R6"},
	// a body of null keeps the placeholder
	{nvRemote, inFilter, []spectables.State{spectables.StatePIPNull}, formKeep,
		"interpreter/substitution.json substitution-general-null filter", ""},
	// a body of [] is the empty form
	{nvRemote, inFilter, []spectables.State{spectables.StatePIPEmpty}, formEmpty,
		"interpreter/substitution.json substitution-general-empty-list filter", ""},
	// a call that answers 500
	{nvRemote, inFilter, []spectables.State{spectables.StateError}, formFail,
		"interpreter/substitution.json substitution-general-failed filter", ""},
	{nvRemote, inFilter, []spectables.State{spectables.StateSingleOdd}, formValue, "", "ADR-0099 R13"},
	// an anonymous request, for which no remote PIP is called
	{nvRemote, inFilter, []spectables.State{spectables.StateAbsent}, formFail, "", "ADR-0099 R6"},
	{nvUndeclared, inFilter, []spectables.State{spectables.StateAbsent}, formFail, "", "ADR-0099 R6"},
	// a token without sub: the PIP is not called
	{nvSubjectScalar, inURL, []spectables.State{spectables.StateNull}, formFail,
		"round75/gaps-url.json g75-url-sub-absent general-a-n", ""},
	{nvSubjectScalar, inURL, []spectables.State{spectables.StateAbsent, spectables.StateEmptyColl},
		formFail, "", "ADR-0098 R16"},
	{nvSubjectScalar, inPath, []spectables.State{spectables.StateNull, spectables.StateAbsent},
		formFail, "", "ADR-0098 R18"},
	// a user without the claim realm_access.roles, PIP_NULL, sends "r": null
	{nvSubjectRoles, inBody, []spectables.State{spectables.StateAbsent, spectables.StatePIPNull}, formNull,
		"round36/gaps-candidates.json r36gaps-ra-no-roles read-a-n", ""},
	{nvSubjectRoles, inBody, []spectables.State{spectables.StateEmptyColl}, formEmpty, "",
		"no golden; ADR-0098, Definitions, Subject without roles: the roles of the claim [] are an empty list"},
	{nvSubjectRoles, inBody, []spectables.State{spectables.StateEmptySel}, formEmpty, "", "no golden and no ADR rule: the form the agent wrote before"},
	// a named claim the token lacks sends "e": null
	{nvToken, inBody, []spectables.State{spectables.StatePIPEmpty}, formNull,
		"round35/gaps-request-attributes.json r35gaps-request-attribute-empty-token read-a-n", ""},
	// a descendant claim path that selects nothing sends "d": []
	{nvToken, inBody, []spectables.State{spectables.StateEmptySel}, formEmpty,
		"round36/gaps-carriers.json r36gaps-ra-descendant-claim-selects-nothing", ""},
	{nvToken, inBody, []spectables.State{spectables.StateEmptyColl}, formEmpty, "", "no golden and no ADR rule: the form the agent wrote before"},
	{nvSubjectOther, inBody, []spectables.State{spectables.StateAbsent, spectables.StateNull}, formNull, "",
		"no golden and no ADR rule: the form the agent wrote before"},
	{nvSubjectScalar, inBody, []spectables.State{spectables.StateNull, spectables.StateAbsent}, formNull, "",
		"no golden and no ADR rule: the form the agent wrote before"},
	{nvResource, inBody, []spectables.State{spectables.StateAbsent, spectables.StateIndexOOB}, formNull, "",
		"no golden and no ADR rule: the form the agent wrote before"},
	{nvSubjectScalar, inBody, []spectables.State{spectables.StateEmptyColl, spectables.StateEmptySel}, formEmpty,
		"", "no golden and no ADR rule: the form the agent wrote before"},
	{nvSubjectScopes, inBody, []spectables.State{spectables.StateEmptyColl, spectables.StateEmptySel}, formEmpty,
		"", "no golden and no ADR rule: the form the agent wrote before"},
	{nvSubjectOther, inBody, []spectables.State{spectables.StateEmptyColl, spectables.StateEmptySel}, formEmpty,
		"", "no golden and no ADR rule: the form the agent wrote before"},
	{nvPermissions, inBody, []spectables.State{spectables.StateEmptyColl, spectables.StateEmptySel}, formEmpty,
		"", "no golden and no ADR rule: the form the agent wrote before"},
	{nvResource, inBody, []spectables.State{spectables.StateEmptyColl, spectables.StateEmptySel}, formEmpty,
		"", "no golden and no ADR rule: the form the agent wrote before"},
}

var (
	nvSourceNames = []string{"subject scalar", "subject.roles", "subject.scopes", "subject attribute",
		"subject.permissions", "permissionScope key", "HEADER", "TOKEN", "remote PIP", "undeclared", "resource"}
	nvConsumerNames = []string{"filter", "url", "body", "path"}
	nvFormNames     = []string{"value", "fail", "empty", "keep", "null"}
)

func (s nvSource) String() string   { return nvSourceNames[s] }
func (c nvConsumer) String() string { return nvConsumerNames[c] }
func (f nvForm) String() string     { return nvFormNames[f] }

// noValue gives each source, state, and consumer of noValueLegacy its form,
// and every cell of noValueTable is one of those rows, so a cell added to the
// table without a golden or a stated basis fails the test.
func TestNoValueAgreesWithLegacy(t *testing.T) {
	covered := map[nvKey]bool{}
	for _, row := range noValueLegacy {
		if (row.golden == "") == (row.rule == "") {
			t.Errorf("a row of source %s, consumer %s names golden %q and rule %q; it names exactly one",
				row.src, row.consumer, row.golden, row.rule)
		}
		for _, st := range row.states {
			covered[nvKey{row.src, st, row.consumer}] = true
			if got := noValue(row.src, st, row.consumer); got != row.want {
				t.Errorf("noValue(%s, %s, %s) = %s, want %s (%s%s)", row.src, st, row.consumer, got, row.want,
					row.golden, row.rule)
			}
		}
	}
	for k := range noValueTable {
		if !covered[k] {
			t.Errorf("noValueTable has cell (%s, %s, %s) that no row of noValueLegacy names", k.src, k.state,
				k.consumer)
		}
	}
}
