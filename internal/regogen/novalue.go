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
	"strings"

	"authz-agent/internal/regogen/spectables"
)

// nvSource is the kind of source a placeholder or a subject operand reads,
// as [noValue] tells them apart.
type nvSource int

const (
	nvSubjectScalar nvSource = iota // subject.id, subject.name, subject.type
	nvSubjectRoles                  // subject.roles
	nvSubjectScopes                 // subject.scopes
	nvSubjectOther                  // any other subject attribute, read from the subject
	nvPermissions                   // subject.permissions, which the mapping tables give
	nvScopeKey                      // subject.permissionScope.<key> in one pass of an iterate
	nvHeader                        // a HEADER PIP
	nvToken                         // a TOKEN PIP
	nvRemote                        // a GENERAL or FILTERED PIP
	nvUndeclared                    // a placeholder that names no source the tenant has
	nvResource                      // resource or resource.<path>
	nvResourceType                  // resourceType, which every request carries
)

// nvConsumer is the place a value is put.
type nvConsumer int

const (
	inFilter nvConsumer = iota // the text of a filter predicate or a customPredicate parameter
	inURL                      // ${subject.id} in the url of a PIP call
	inBody                     // a placeholder in the requestAttributes of a PIP call
	inPath                     // subject.id as a segment of the scope or entitlements call's path
)

// nvForm is what a source becomes where it is put.
type nvForm int

const (
	formValue nvForm = iota // the state holds a value, which the consumer writes
	formFail                // filter: DENY; url, path: no call, and the source fails
	formEmpty               // filter: the empty form legacy writes; body: []
	formKeep                // filter: the placeholder as written
	formNull                // body: null
)

// nvKey is one cell of the table of noValue.
type nvKey struct {
	src      nvSource
	state    spectables.State
	consumer nvConsumer
}

// noValueDefault is what a state without a value becomes in each consumer
// where noValueTable has no row for it. In a filter it fails the answer
// (ADR-0099 R6). In the url of a PIP the agent makes no call and the PIP
// fails (ADR-0098 R16). In the path of the scope or the entitlements call,
// which takes subject.id, the agent makes no call either, and the source
// fails (ADR-0098 R18). In requestAttributes it is null, the value the
// legacy service sends for a placeholder it reads no value for.
var noValueDefault = map[nvConsumer]nvForm{
	inFilter: formFail,
	inURL:    formFail,
	inBody:   formNull,
	inPath:   formFail,
}

// noValueTable lists the cells that differ from noValueDefault: the forms
// legacy writes for a source without a value (ADR-0099 R13), and the state
// SINGLE_ODD of a remote PIP, which holds a value.
var noValueTable = func() map[nvKey]nvForm {
	t := map[nvKey]nvForm{}
	set := func(c nvConsumer, f nvForm, states []spectables.State, srcs ...nvSource) {
		for _, src := range srcs {
			for _, st := range states {
				t[nvKey{src, st, c}] = f
			}
		}
	}
	none := []spectables.State{spectables.StateNull, spectables.StateAbsent, spectables.StateEmptyColl,
		spectables.StatePIPEmpty, spectables.StatePIPNull}
	// No roles, no scopes, no header, and no claim are the empty form of a
	// list in every dialect.
	set(inFilter, formEmpty, none, nvSubjectRoles, nvSubjectScopes, nvHeader, nvToken)
	// Without a MAPPING PIP the source is ABSENT, which the tenant lacks, and
	// fails the filter; a mapping that gives no permission is the empty form.
	set(inFilter, formEmpty, []spectables.State{spectables.StateNull, spectables.StateEmptyColl,
		spectables.StatePIPEmpty, spectables.StatePIPNull}, nvPermissions)
	// A key whose grant lists no value; a key the grant lacks is ABSENT and
	// fails the filter.
	set(inFilter, formEmpty, []spectables.State{spectables.StateEmptyColl}, nvScopeKey)
	// A remote PIP without a url, or whose answer is null, keeps the
	// placeholder; an answer of an empty list is the empty form. For an
	// anonymous request the agent calls no remote PIP, so the PIP is ABSENT
	// and fails the filter (ADR-0099 R6).
	set(inFilter, formKeep, []spectables.State{spectables.StatePIPNull}, nvRemote)
	set(inFilter, formEmpty, []spectables.State{spectables.StatePIPEmpty}, nvRemote)
	set(inFilter, formValue, []spectables.State{spectables.StateSingleOdd}, nvRemote)
	// An empty collection or selection goes into a call as [].
	set(inBody, formEmpty, []spectables.State{spectables.StateEmptyColl, spectables.StateEmptySel},
		nvSubjectScalar, nvSubjectRoles, nvSubjectScopes, nvSubjectOther, nvPermissions, nvToken, nvResource)
	return t
}()

// noValue returns what a source src in state st becomes where consumer puts
// it. VALUE is always formValue. It is the one place that decides this: a
// consumer writes a value only where noValue gives formValue, and otherwise
// writes the form it gives.
func noValue(src nvSource, st spectables.State, consumer nvConsumer) nvForm {
	if st == spectables.StateValue {
		return formValue
	}
	if f, ok := noValueTable[nvKey{src, st, consumer}]; ok {
		return f
	}
	return noValueDefault[consumer]
}

// subjectSource returns the source a subject placeholder expr reads where
// the subject gives its value, not a PIP the tenant declares.
func subjectSource(expr string) nvSource {
	switch strings.TrimPrefix(expr, "subject.") {
	case "id", "name", "type":
		return nvSubjectScalar
	case "roles":
		return nvSubjectRoles
	case "scopes":
		return nvSubjectScopes
	case "permissions":
		return nvPermissions
	}
	return nvSubjectOther
}
