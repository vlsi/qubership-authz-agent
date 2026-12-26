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
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// The record of a list or an object carries the folded text a string
// compares it by (TextKey), its legacyvalue.StructureText; a fraction keeps
// its point. The record of an empty list has no key, and TextKey is
// computed for it.
func TestRecordReadsTheTextKey(t *testing.T) {
	for _, tc := range []struct{ value, tk string }{
		{`["Ab", "c"]`, `[ab, c]`},
		{`[]`, `[]`},
		{`["x", ["Y"], "Z"]`, `[x, ["y"], z]`},
		{`[1.0, "A"]`, `[1.0, a]`},
		{`["05", 5]`, `[05, 5]`},
		{`[null, "A"]`, `[null, a]`},
		{`"Q"`, ``},
	} {
		t.Run(tc.value, func(t *testing.T) {
			v, err := jsonvalue.Decode([]byte(tc.value))
			if err != nil {
				t.Fatalf("jsonvalue.Decode(%s): %v", tc.value, err)
			}
			rec := record((&Ref{}).whole(), Resolved{State: spectables.StateValue, Value: v})
			tk := ""
			if rec.TextKey != nil {
				tk = *rec.TextKey
			}
			if tk != tc.tk {
				t.Errorf("record(%s).TextKey = %q, want %q", tc.value, tk, tc.tk)
			}
		})
	}
}

// The shape of a nested list adds a fixed length per level of nesting: a
// list nested 16 deep around the string `"` is 16 times "[" and "]" around
// the leaf s1:", 36 bytes in all. Quoting the token of a nested
// list again at each level doubled its backslashes per level, and the same
// value gave a token of 98364 bytes.
func TestAShapeGrowsByAFixedLengthPerLevelOfNesting(t *testing.T) {
	value := `[[[[[[[[[[[[[[[["\""]]]]]]]]]]]]]]]]`
	if shape := exactOf(decode(t, value), inputNumberValue); len(shape) != 36 {
		t.Errorf("exactOf(%s) is %d bytes, want 36: %.80q", value, len(shape), shape)
	}
}

// "5.0" equals 5 and 5 equals "5.00", while "5.0" and "5.00" differ. Two lists
// or two objects are equal exactly: with case, and a number only with a number
// (ADR-0083 R2 to R6).
func TestTwoListsOfOneElementMeetOnlyWhereTheElementsAreEqual(t *testing.T) {
	for _, tc := range []struct {
		name, a, b string
		want       bool
	}{
		{"a string with a quote and a comma against two strings", `["a\",\"b"]`, `["a", "b"]`, false},
		{"a string that spells a list shape against the list", `["[t:\"a\"]"]`, `[["a"]]`, false},
		{"two lists against one list of both", `[["a"], ["b"]]`, `[["a", "b"]]`, false},
		{"lists in another order", `["a", "b"]`, `["b", "a"]`, false},
		{"strings in another case", `[["A"]]`, `[["a"]]`, false},
		{"one string", `[["a"]]`, `[["a"]]`, true},
		{"numbers of one value in two spellings", `[[1]]`, `[[1.0]]`, true},
		{"a number and a string of its value", `[[1]]`, `[["1"]]`, false},
		{"a string of a value and a number", `[["5.0"]]`, `[[5]]`, false},
		{"two strings of one value", `[["5.0"]]`, `[["5.00"]]`, false},
		{"a boolean and its text", `[true]`, `["true"]`, false},
		{"a boolean and a number", `[true]`, `[1]`, false},
		{"null and null", `[null]`, `[null]`, true},
		{"null and its text", `[null]`, `["null"]`, false},
		{"member names in another case", `{"K": 1}`, `{"k": 1}`, false},
		{"members in another order", `{"a": 1, "b": "x"}`, `{"b": "x", "a": 1.0}`, true},
		{"a member string in another case", `{"a": "x"}`, `{"a": "X"}`, false},
		{"a string and a number of its value", "\"5.0\"", `5`, true},
		{"two scalar strings of one value", "\"5.0\"", "\"5.00\"", false},
		{"a string in another case", "\"a\"", "\"A\"", true},
		{"a boolean and its text in another case", `true`, "\"TRUE\"", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := newList(decode(t, "["+tc.a+"]")), newList(decode(t, "["+tc.b+"]"))
			if got := compareKinds[compareAny](&lists{}, a, b); got != tc.want {
				t.Errorf("CONTAINS ANY of [%s] and [%s] = %v, want %v", tc.a, tc.b, got, tc.want)
			}
		})
	}
}

func decode(t *testing.T, value string) jsonvalue.Value {
	t.Helper()
	v, err := jsonvalue.Decode([]byte(value))
	if err != nil {
		t.Fatalf("jsonvalue.Decode(%s): %v", value, err)
	}
	return v
}

// A record holds a field that is costly to build, the keys, the text, or the
// deeps of a list, exactly where the module reads that field. The record that
// holds every field holds whatever the value gives. CONTAINS reads the keys
// alone, as do the policies of a subject's permissions, and == with a string
// reads the text. The value is a list of strings, an empty list, or a
// one-element GENERAL list of an object, whose record has no text.
func TestARecordHoldsTheFieldsTheModuleReads(t *testing.T) {
	for _, tc := range []struct{ condition, state, value string }{
		{"subject.permissions CONTAINS 'p1'", "VALUE", `["p1", "p2"]`},
		{"subject.permissions == 'p1'", "VALUE", `["p1", "p2"]`},
		{"subject.permissions == resource.b", "VALUE", `["p1", "p2"]`},
		{"subject.permissions CONTAINS ANY resource.b", "VALUE", `["p1", "p2"]`},
		{"subject.permissions IS EMPTY", "VALUE", `["p1", "p2"]`},
		{"subject.permissions == resource.b", "VALUE", `[]`},
		{"subject.permissions CONTAINS ANY resource.b", "VALUE", `[]`},
		{"subject.g CONTAINS 'p1'", "SINGLE_ODD", `[{"a": 1}]`},
		{"subject.g CONTAINS ANY resource.b", "SINGLE_ODD", `[{"a": 1}]`},
		{"subject.g == 'x'", "SINGLE_ODD", `[{"a": 1}]`},
	} {
		t.Run(tc.condition+" "+tc.value, func(t *testing.T) {
			condition := tc.condition
			id, key, pips := "subject.permissions", `["subj","permissions"]`, ""
			if tc.state == "SINGLE_ODD" {
				id, key, pips = "subject.g", `["subj","g"]`, generalPIPs
			}
			values := map[string]Resolved{key: resolved(t, tc.state, tc.value),
				`["res",".b"]`: resolved(t, "VALUE", `["p2"]`)}
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", condition, pips), table(t),
				DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			in, err := Project(m, Request{Body: Body{Operation: "read", ResourceType: "doc"}, Values: values})
			if err != nil {
				t.Fatalf("Project: %v", err)
			}
			rec, ok := in.Records[id]
			if !ok {
				t.Fatalf("the input holds no record of %s", id)
			}
			whole := record((&Ref{}).whole(), values[key])
			i := slices.IndexFunc(m.Refs, func(r Read) bool { return r.ID == id })
			if i < 0 {
				t.Fatalf("the module has no reference %s", id)
			}
			// a copy, so that reading the expressions marks no field
			r := *m.Refs[i].Ref
			s := &side{ref: &r}
			for f, has := range map[string][2]bool{fieldElementKeys: {rec.ElementKeys != nil, whole.ElementKeys != nil},
				fieldTextKey: {rec.TextKey != nil, whole.TextKey != nil}, fieldList: {rec.List != nil, whole.List != nil}} {
				reads := strings.Contains(m.Text, s.field(f))
				if has[0] != (reads && has[1]) {
					t.Errorf("the module reads %s of %s: %v, the record of every field holds it: %v, "+
						"the record holds it: %v", f, id, reads, has[1], has[0])
				}
			}
		})
	}
}

// The input carries a field of a record where the text of the module reads
// it, and the subject groups read the others from the record in Go: with
// groups, CONTAINS of the subject's permissions moves into a group, and the
// input keeps the keys of the permissions out while the record holds them.
func TestTheInputCarriesTheFieldsTheTextReads(t *testing.T) {
	const id, key = "subject.permissions", `["subj","permissions"]`
	req := Request{Body: Body{Operation: "read", ResourceType: "doc"},
		Values: map[string]Resolved{key: resolved(t, "VALUE", `["p1", "p2"]`)}}
	for _, groups := range []bool{false, true} {
		opt := DefaultOptions()
		opt.Groups = groups
		m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.permissions CONTAINS 'p1'",
			""), table(t), opt)
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		in := mustProject(t, m, req)
		if in.Records[id].ElementKeys == nil {
			t.Errorf("groups %v: the record of %s holds no keys", groups, id)
		}
		ks := in.Value().(ast.Object).Get(ast.StringTerm(fieldElementKeys)).Value.(ast.Object).Get(ast.StringTerm(id))
		reads := strings.Contains(m.Text, "input."+fieldElementKeys+refIndex(id))
		if (ks != nil) != reads {
			t.Errorf("groups %v: the text reads input.element_keys of %s: %v, the input carries it: %v", groups, id, reads,
				ks != nil)
		}
		if reads == groups {
			t.Errorf("groups %v: the text reads input.element_keys of %s: %v", groups, id, reads)
		}
	}
}

func TestAnExpressionReadsTheFieldsItRefersTo(t *testing.T) {
	for i, f := range recordFields {
		for _, tc := range []struct {
			text string
			want []fieldReads
		}{
			{"input." + f + refIndex("x") + " == 1", []fieldReads{{"x", 1 << i}}},
			{"p." + f + refIndex("a.b<") + "[_] == input.state.x",
				[]fieldReads{{"a.b<", 1 << i}, {"x", fieldBit(fieldState)}}},
			{`startswith(input.key.x, "input.` + f + `.x p.` + f + `")`, []fieldReads{{"x", fieldBit(fieldKey)}}},
			{"data." + f + ".x == q." + f + ".x", nil},
		} {
			got := (&gen{}).readsOf(tc.text).fields
			slices.SortFunc(got, func(a, b fieldReads) int { return strings.Compare(a.ref, b.ref) })
			if !slices.Equal(got, tc.want) {
				t.Errorf("the fields that %s reads: %v, want %v", tc.text, got, tc.want)
			}
		}
	}
}

// A reference reads a source where the tenant's mapping tables or a service
// the module calls give its value, and the request carries every other
// value, the null operand's included, which reads the member null of the
// resource. That decides whether a value too big to compare is the caller's
// error or the source's failure.
func TestAReferenceReadsASourceWhereNoRequestCarriesItsValue(t *testing.T) {
	const cond = "resource.a == null OR resource.a == resource.b OR resource.a == subject.id OR " +
		"resource.a == subject.t OR resource.a CONTAINS ANY subject.permissions OR resource.a == subject.g OR " +
		"resource.a CONTAINS ANY subject.entitledResources.of('doc').as('owner')"
	pips := `{"name": "subject.t", "pipType": "TOKEN", "claim": "dept"},
		{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"}, ` + mapping(`null`, `{"subject.roles": {"R": ["p"]}}`)
	m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", cond, pips), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	want := map[string]bool{"null": false, "resource.a": false, "resource.b": false, "subject.id": false,
		"subject.t": false, "subject.permissions": true, "subject.g": true,
		"subject.entitledResources.of('doc').as('owner')": true}
	got := map[string]bool{}
	for _, r := range m.Refs {
		if _, ok := want[r.ID]; ok {
			got[r.ID] = fromSource(r.Ref)
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("fromSource by reference ID = %v, want %v", got, want)
	}
}

// Project refuses a request that lacks what the module reads rather than
// reading the gap as a decision: an iterating module given no permission
// scope, a pass of the scope without the value an iterate compares, and a
// request without the subject's value that the url of a GENERAL PIP reads.
// The same request with the value projects.
func TestProjectRefusesARequestThatLacksWhatTheModuleReads(t *testing.T) {
	iterating, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT",
		"subject.permissionScope.domain CONTAINS resource.domain"), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	calling, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.g == resource.a",
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.id}"}`), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	const domain = `["subj","permissionScope.domain"]`
	request := func(m *Module, scope *Scope, subject map[string]Resolved) Request {
		b, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"domain": "d", "a": "x"}}`))
		if err != nil {
			t.Fatalf("ReadBody: %v", err)
		}
		req := Request{Body: b, Scope: scope, Values: maps.Clone(subject)}
		if req.Values == nil {
			req.Values = map[string]Resolved{}
		}
		m.Resolve(b, req.Values)
		return req
	}
	id := map[string]Resolved{keySubjID: resolved(t, "VALUE", `"u1"`)}
	for _, tc := range []struct {
		name string
		m    *Module
		req  Request
		want string
	}{
		{"an iterating module without a scope", iterating, request(iterating, nil, nil),
			"no permission scope for the iterate of the module"},
		{"a pass without the value the iterate compares", iterating,
			request(iterating, &Scope{Passes: []map[string]Resolved{{domain: resolved(t, "VALUE", `["d"]`)}, {}}}, nil),
			"in pass 1"},
		{"a PIP url without the subject's id", calling, request(calling, nil, nil),
			"no resolved value of " + keySubjID + ", which the request of a PIP reads"},
		{"an iterating module with every pass", iterating,
			request(iterating, &Scope{Passes: []map[string]Resolved{{domain: resolved(t, "VALUE", `["d"]`)}}}, nil), ""},
		{"a PIP url with the subject's id", calling, request(calling, nil, id), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Project(tc.m, tc.req)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("Project: %v, want no error", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("Project: %v, want an error that contains %q", err, tc.want)
			}
		})
	}
}

// The strings all spell 0, so one value equals each of them. From a token claim
// the list over the limit fails the request with errIndexTooBig, and from a
// GENERAL PIP it reads as the PIP failed, which a DENY rule turns into unknown.
func TestASharedListOfSixteenSpellingsFailsOnlyOnTheLeftOfIsSubset(t *testing.T) {
	spellings := func(n int) Resolved {
		elems := make([]string, n)
		for i := range elems {
			elems[i] = fmt.Sprintf(`"0e%d"`, i)
		}
		return resolved(t, "VALUE", "["+strings.Join(elems, ", ")+"]")
	}
	const pips = `{"name": "subject.t", "pipType": "TOKEN", "claim": "t"},
		{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"}`
	opt := DefaultOptions()
	opt.Decision = true
	for _, op := range []string{"==", "IS SUBSET"} {
		for _, n := range []int{maxLookup - 1, maxLookup} {
			tooBig := n == maxLookup && op == "IS SUBSET"
			t.Run(fmt.Sprintf("%s of %d spellings", op, n), func(t *testing.T) {
				claim, err := Generate(tenantWithSetAndPIPs(t, "PERMIT_UNLESS_DENY", "DENY", "subject.t "+op+" resource.a", pips),
					table(t), opt)
				if err != nil {
					t.Fatalf("Generate: %v", err)
				}
				req := Request{Body: Body{Operation: "read", ResourceType: "doc"},
					Values: map[string]Resolved{`["subj","t"]`: spellings(n), keyA: resolved(t, "VALUE", `[["z"]]`)}}
				if _, err := Project(claim, req); errors.Is(err, errIndexTooBig) != tooBig {
					t.Errorf("Project with subject.t of %d spellings: err = %v, want errIndexTooBig %v", n, err, tooBig)
				}
				pip, err := Generate(tenantWithSetAndPIPs(t, "PERMIT_UNLESS_DENY", "DENY", "subject.g "+op+" resource.a", pips),
					table(t), opt)
				if err != nil {
					t.Fatalf("Generate: %v", err)
				}
				want := "permit"
				if tooBig {
					want = "unknown"
				}
				req.Values = map[string]Resolved{`["subj","g"]`: spellings(n), keyA: resolved(t, "VALUE", `[["z"]]`)}
				if got := evalRule(t, pip, req, "decision"); got != want {
					t.Errorf("decision with subject.g of %d spellings = %v, want %s", n, got, want)
				}
			})
		}
	}
}

// The 400 of a value too big to look up names the spellings that made it so,
// each once, the first maxNamedElements of them cut to maxElementText bytes,
// then "and N more" for the other spellings, and leaves the other elements of
// the value out: spellings of one number, lists that spell one structure
// text, a long spelling, and repeats of one spelling ahead of the others.
func TestTheErrorOfAValueTooBigToLookUpNamesItsEqualElements(t *testing.T) {
	list := func(format string, n int, more ...string) string {
		elems := slices.Clone(more)
		for i := range n {
			elems = append(elems, fmt.Sprintf(format, i))
		}
		return "[" + strings.Join(elems, ", ") + "]"
	}
	long := "0." + strings.Repeat("0", 40) + "e%d"
	for _, tc := range []struct {
		name, cond, value, want string
	}{
		{"spellings of one number", "subject.t IS SUBSET resource.a", list(`"0e%d"`, maxLookup, `"z"`, `["0e0"]`),
			`the value of subject.t, whose elements "0e0", "0e1", "0e2", "0e3", and 12 more compare equal to one value: `},
		{"lists that spell one text", "subject.t IS SUBSET resource.a", jsonvalue.Encode(append(structureTextPartitions(), "z")),
			`the value of subject.t, whose elements ["a","b","c","d","e"], ["a, b","c","d","e"], ["a","b, c","d","e"], ["a, b, c","d","e"], and 12 more compare equal to one value: `},
		{"a long spelling", "subject.t IS SUBSET resource.a", list(`"`+long+`"`, maxLookup),
			`the value of subject.t, whose elements "0.00000000000000000…00000000000000000e0", "0.00000000000000000…00000000000000000e1", `},
		{"spellings of as many bytes as one is listed with", "subject.t IS SUBSET resource.a",
			list(`"0.0000000000000000000000000000000000e%d"`, maxLookup),
			`the value of subject.t, whose elements "0.0000000000000000000000000000000000e0", "0.0000000000000000000000000000000000e1", `},
		{"repeats of one spelling first", "subject.t IS SUBSET resource.a", list(`"0e%d"`, maxLookup, `"0"`, `"0"`, `"0"`, `"0"`, `"0"`),
			`the value of subject.t, whose elements "0", "0e0", "0e1", "0e2", and 13 more compare equal to one value: `},
		{"repeats of one number first", "subject.t IS SUBSET resource.a", list(`"0e%d"`, maxLookup, `0`, `0`, `0`, `0`, `0`),
			`the value of subject.t, whose elements 0, "0e0", "0e1", "0e2", and 13 more compare equal to one value: `},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Generate(tenantWithSetAndPIPs(t, "PERMIT_UNLESS_DENY", "DENY", tc.cond,
				`{"name": "subject.t", "pipType": "TOKEN", "claim": "t"}`), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			req := Request{Body: Body{Operation: "read", ResourceType: "doc"},
				Values: map[string]Resolved{`["subj","t"]`: resolved(t, "VALUE", tc.value), keyA: resolved(t, "VALUE", `[["z"]]`)}}
			_, err = Project(m, req)
			if !errors.Is(err, errIndexTooBig) || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("Project with subject.t = %s:\nerr  = %v\nwant = %s…", tc.value, err, tc.want)
			}
		})
	}
}

// A GENERAL answer of two or more values is a list of several PIP values
// whatever its elements are: an operator that reads one value ends the rule
// (false on both rails) for a list with a null, a list, or an object element
// as for one of strings, while the collection operators read the elements.
// The outcomes are the specification's for each operand pair.
func TestAGeneralListOfSeveralValuesIsAPIPListWhateverItsElements(t *testing.T) {
	const g = `["subj","g"]`
	for _, tc := range []struct {
		condition, g, a, want string
	}{
		{"subject.g == resource.a", `[null, "a"]`, `[null, "a"]`, "F"},
		{"subject.g == resource.a", `[[1], "x"]`, `[[1], "x"]`, "F"},
		{"subject.g == resource.a", `[{"k": 1}, "x"]`, `[{"k": 1}, "x"]`, "F"},
		{"subject.g == resource.a", `["a", "z"]`, `["a", "z"]`, "F"},
		{"subject.g != resource.a", `[[1], "x"]`, `["y", "z"]`, "F"},
		{"subject.g != resource.a", `[null, "a"]`, `["y", "z"]`, "F"},
		{"subject.g IN resource.a", `[null, "a"]`, `["a", "b"]`, "F"},
		{"subject.g IN resource.a", `[[1], "x"]`, `["x"]`, "F"},
		{"subject.g CONTAINS 'a'", `[null, "a"]`, `""`, "U"},
		{"subject.g CONTAINS 'x'", `[[1], "x"]`, `""`, "T"},
		{"subject.g CONTAINS ANY resource.a", `[null, "a"]`, `["a"]`, "U"},
		{"subject.g IS SUBSET resource.a", `[null, "a"]`, `["a"]`, "F"},
		{"subject.g IS EMPTY", `[null, "a"]`, `""`, "F"},
		{"resource.a IN subject.g", `[null, "a"]`, `"a"`, "U"},
		{"resource.a IN subject.g", `[null, "a"]`, `"b"`, "U"},
		{"resource.a IN subject.g", `["a", "z"]`, `"a"`, "T"},
		{"resource.a CONTAINS ANY subject.g", `[null, "a"]`, `["a"]`, "T"},
		{"resource.a CONTAINS ANY subject.g", `[null, "a"]`, `["b"]`, "F"},
	} {
		t.Run(tc.condition+" with "+tc.g+" and "+tc.a, func(t *testing.T) {
			values := map[string]Resolved{g: asPIPList(resolved(t, "VALUE", tc.g)), keyA: resolved(t, "VALUE", tc.a)}
			if got := leafOutcomeWithPIPs(t, tc.condition, generalPIPs, DefaultOptions(), values); got != tc.want {
				t.Errorf("%s with subject.g = %s and resource.a = %s is %s, want %s", tc.condition, tc.g, tc.a, got,
					tc.want)
			}
		})
	}
}

// A GENERAL list that an answer repeating one list gives ([["x"], ["x"]] is
// the list ["x"]) holds that list's elements, none, one, or a repeat
// included. == and CONTAINS with the PIP on the right compare a list of at
// most one value by its element, a list or an object included, and a longer
// list ends the rule. The outcomes are the specification's.
func TestAGeneralListOfOneValueIsComparedOnTheRightOfEqAndContains(t *testing.T) {
	const g = `["subj","g"]`
	for _, tc := range []struct {
		condition, g, a, want string
	}{
		{"resource.a CONTAINS subject.g", `["y"]`, `"y"`, "T"},
		{"resource.a CONTAINS subject.g", `["z"]`, `"y"`, "F"},
		{"resource.a CONTAINS subject.g", `["y", "z"]`, `"y"`, "F"},
		{"resource.a CONTAINS subject.g", `[["abc"]]`, `"[abc]"`, "T"},
		{"resource.a CONTAINS subject.g", `[{"k": "v"}]`, `"{k=v}"`, "T"},
		{"resource.a CONTAINS subject.g", `[["abc"]]`, `[["abc"]]`, "T"},
		{"resource.a CONTAINS subject.g", `["5"]`, `5`, "T"},
		{"resource.a == subject.g", `["x"]`, `["x"]`, "T"},
		{"resource.a == subject.g", `[["x"]]`, `[["x"]]`, "T"},
		{"resource.a == subject.g", `["x", "y"]`, `["x", "y"]`, "F"},
		{"subject.g IS EMPTY", `[]`, `""`, "T"},
		{"resource.a CONTAINS subject.g", `[]`, `"y"`, "F"},
		{"resource.a == subject.g", `[]`, `[]`, "T"},
		{"'x' IN subject.g", `[]`, `""`, "F"},
		{"subject.g == 'x'", `["x", "x"]`, `""`, "F"},
		{"subject.g CONTAINS 'x'", `["x", "x"]`, `""`, "T"},
	} {
		t.Run(tc.condition+" with "+tc.g+" and "+tc.a, func(t *testing.T) {
			values := map[string]Resolved{g: resolved(t, "VALUE", tc.g), keyA: resolved(t, "VALUE", tc.a)}
			if got := leafOutcomeWithPIPs(t, tc.condition, generalPIPs, DefaultOptions(), values); got != tc.want {
				t.Errorf("%s with subject.g = %s and resource.a = %s is %s, want %s", tc.condition, tc.g, tc.a, got,
					tc.want)
			}
		})
	}
}

// A GENERAL answer that repeats null, such as [null, null], is null in state
// VALUE, apart from a null body (PIP_NULL). The outcomes are the
// specification's.
func TestAGeneralAnswerOfRepeatedNullIsANullValue(t *testing.T) {
	const g = `["subj","g"]`
	for _, tc := range []struct{ condition, want string }{
		{"subject.g IS NOT NULL", "T"},
		{"'x' IN subject.g", "F"},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			values := map[string]Resolved{g: resolved(t, "VALUE", `null`), keyA: resolved(t, "VALUE", `""`)}
			if got := leafOutcomeWithPIPs(t, tc.condition, generalPIPs, DefaultOptions(), values); got != tc.want {
				t.Errorf("%s with subject.g = null in state VALUE is %s, want %s", tc.condition, got, tc.want)
			}
		})
	}
}

// CONTAINS ANY between two GENERAL answers of several values compares the
// values where both hold a null element, and ends where only the left one
// does. The outcomes are the specification's.
func TestContainsAnyOfTwoGeneralListsEndsOnANullOnTheLeftAlone(t *testing.T) {
	const g, h = `["subj","g"]`, `["subj","h"]`
	for _, tc := range []struct{ g, h, want string }{
		{`[null, "a"]`, `[null, "a"]`, "T"},
		{`[null, "a"]`, `[null, "b"]`, "F"},
		{`[null, "a"]`, `["a", "b"]`, "U"},
		{`[null, "a"]`, `["b", "c"]`, "U"},
		{`["a", "z"]`, `[null, "a"]`, "T"},
		{`["a", "z"]`, `[null, "b"]`, "F"},
	} {
		t.Run(tc.g+" and "+tc.h, func(t *testing.T) {
			values := map[string]Resolved{g: asPIPList(resolved(t, "VALUE", tc.g)), h: asPIPList(resolved(t, "VALUE", tc.h))}
			got := leafOutcomeWithPIPs(t, "subject.g CONTAINS ANY subject.h", generalPIPs, DefaultOptions(), values)
			if got != tc.want {
				t.Errorf("subject.g = %s CONTAINS ANY subject.h = %s is %s, want %s", tc.g, tc.h, got, tc.want)
			}
		})
	}
}

// A collection operator over a GENERAL or a HEADER answer has a template, so
// a tenant that compares such an answer is not refused.
func TestGenerateAcceptsACollectionOperatorOverAPIPList(t *testing.T) {
	const headerPIPs = `{"name": "subject.hd", "pipType": "HEADER", "header": "x-hd"}`
	for _, tc := range []struct{ condition, pips string }{
		{"subject.g CONTAINS 'a'", generalPIPs},
		{"subject.g NOT CONTAINS 'a'", generalPIPs},
		{"resource.a IN subject.g", generalPIPs},
		{"resource.a NOT IN subject.g", generalPIPs},
		{"subject.g CONTAINS ANY resource.a", generalPIPs},
		{"subject.g NOT CONTAINS ANY resource.a", generalPIPs},
		{"subject.g CONTAINS ANY subject.h", generalPIPs},
		{"resource.a CONTAINS ANY subject.g", generalPIPs},
		{"subject.g IS SUBSET resource.a", generalPIPs},
		{"resource.a IS SUBSET subject.g", generalPIPs},
		{"subject.hd CONTAINS 'a'", headerPIPs},
		{"resource.a IN subject.hd", headerPIPs},
		{"subject.hd CONTAINS ANY resource.a", headerPIPs},
		{"resource.a CONTAINS ANY subject.hd", headerPIPs},
		{"subject.hd IS SUBSET resource.a", headerPIPs},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			if _, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", tc.condition, tc.pips), table(t),
				DefaultOptions()); err != nil {
				t.Errorf("Generate(%s): %v", tc.condition, err)
			}
		})
	}
}

// A list or an object on the left of IN matches a string element of the
// right by its structure text, and no element that is itself a list or an
// object, whatever its text: a GENERAL list of several values, a SINGLE_ODD
// body, and a resource list alike. A string on the left still matches a list
// element by that element's text. The outcomes are the specification's.
func TestAListOrObjectIsInAListByItsStringElementsAlone(t *testing.T) {
	const a, b, g = `["res",".a"]`, `["res",".b"]`, `["subj","g"]`
	for _, tc := range []struct {
		cond, a, right, state string
		pipList               bool
		want                  string
	}{
		{"resource.a IN subject.g", `["abc"]`, `[["abc"], "x"]`, "VALUE", true, "F"},
		{"resource.a NOT IN subject.g", `["abc"]`, `[["abc"], "x"]`, "VALUE", true, "T"},
		{"resource.a IN subject.g", `{"k": "v"}`, `[{"k": "v"}, "x"]`, "VALUE", true, "F"},
		{"resource.a NOT IN subject.g", `{"k": "v"}`, `[{"k": "v"}, "x"]`, "VALUE", true, "T"},
		{"resource.a IN subject.g", `["abc", "x"]`, `[["abc", "x"], "y"]`, "VALUE", true, "F"},
		{"resource.a IN subject.g", `["abc"]`, `["[abc]", "x"]`, "VALUE", true, "T"},
		{"resource.a NOT IN subject.g", `["abc"]`, `["[abc]", "x"]`, "VALUE", true, "F"},
		{"resource.a IN subject.g", `["abc"]`, `["[abc]", ["abc"]]`, "VALUE", true, "T"},
		{"resource.a IN subject.g", `{"k": "v"}`, `["{k=v}", "x"]`, "VALUE", true, "T"},
		{"resource.a IN subject.g", `"[abc]"`, `[["abc"], "x"]`, "VALUE", true, "T"},
		{"resource.a IN subject.g", `{"k": "v"}`, `[{"k": "v"}]`, "SINGLE_ODD", false, "F"},
		{"resource.a NOT IN subject.g", `{"k": "v"}`, `[{"k": "v"}]`, "SINGLE_ODD", false, "T"},
		{"resource.a IN resource.b", `["abc"]`, `[["abc"], "x"]`, "VALUE", false, "F"},
		{"resource.a NOT IN resource.b", `["abc"]`, `[["abc"], "x"]`, "VALUE", false, "T"},
		{"resource.a IN resource.b", `{"k": "v"}`, `[{"k": "v"}, "x"]`, "VALUE", false, "F"},
		{"resource.a IN resource.b", `["abc"]`, `["[abc]", "x"]`, "VALUE", false, "T"},
		{"resource.a IN resource.b", `["abc"]`, `"[abc]"`, "VALUE", false, "T"},
		{"resource.a NOT IN resource.b", `["abc"]`, `"[abc]"`, "VALUE", false, "F"},
		{"resource.a IN resource.b", `["abc"]`, `"[xyz]"`, "VALUE", false, "F"},
	} {
		t.Run(tc.cond+" "+tc.a+" "+tc.state+" "+tc.right, func(t *testing.T) {
			right := resolved(t, tc.state, tc.right)
			if tc.pipList {
				right = asPIPList(right)
			}
			key := g
			if strings.HasSuffix(tc.cond, "resource.b") {
				key = b
			}
			values := map[string]Resolved{a: resolved(t, "VALUE", tc.a), key: right}
			got := leafOutcomeWithPIPs(t, tc.cond, generalPIPs, DefaultOptions(), values)
			if got != tc.want {
				t.Errorf("%s with resource.a = %s and the right %s %s is %s, want %s", tc.cond, tc.a, tc.state, tc.right,
					got, tc.want)
			}
		})
	}
}

// CONTAINS ANY compares the elements of a GENERAL list of several values,
// where either side may hold a list or an object: against another such list,
// and against an object read as a list of one. Two scalar elements are equal
// ignoring case and a number equals the string that reads as it; two
// structure elements are equal exactly, a member name and a string with case
// and a number only with a number of the same value; a string element equals
// a structure by its text ignoring case. An object is a subset of such a list
// that holds a string equal to its text. The outcomes are ADR-0083's (R4 to
// R8).
func TestContainsAnyComparesTheElementsOfAGeneralList(t *testing.T) {
	const a, g, h = `["res",".a"]`, `["subj","g"]`, `["subj","h"]`
	for _, tc := range []struct{ cond, left, right, want string }{
		{"subject.g CONTAINS ANY subject.h", `[{"K": "v"}, "x"]`, `[{"k": "v"}, "y"]`, "F"},
		{"subject.g NOT CONTAINS ANY subject.h", `[{"K": "v"}, "x"]`, `[{"k": "v"}, "y"]`, "T"},
		{"subject.g CONTAINS ANY subject.h", `[{"k": "V"}, "x"]`, `[{"k": "v"}, "y"]`, "F"},
		{"subject.g CONTAINS ANY subject.h", `[{"k": "v"}, "x"]`, `[{"k": "v"}, "y"]`, "T"},
		{"subject.g CONTAINS ANY subject.h", `[[5], "x"]`, `[["5.0"], "y"]`, "F"},
		{"subject.g NOT CONTAINS ANY subject.h", `[[5], "x"]`, `[["5.0"], "y"]`, "T"},
		{"subject.g CONTAINS ANY subject.h", `[[5], "x"]`, `[[5.0], "y"]`, "T"},
		{"subject.g CONTAINS ANY subject.h", `[{"k": [1]}, "x"]`, `[{"k": ["1.0"]}, "y"]`, "F"},
		{"subject.g CONTAINS ANY subject.h", `[{"k": [1]}, "x"]`, `[{"k": [1.0]}, "y"]`, "T"},
		{"subject.g CONTAINS ANY subject.h", `[["a"], "x"]`, `["[a]", "y"]`, "T"},
		{"subject.g CONTAINS ANY subject.h", `["a", "b"]`, `["A", "c"]`, "T"},
		{"subject.g CONTAINS ANY subject.h", `["5", "b"]`, `[5, "c"]`, "T"},
		{"subject.g CONTAINS ANY subject.h", `["a", "b"]`, `["c", "d"]`, "F"},
		{"resource.a CONTAINS ANY subject.g", `{"k": "v"}`, `[{"k": "v"}, "y"]`, "T"},
		{"resource.a CONTAINS ANY subject.g", `{"k": "v"}`, `[{"k": "V"}, "x"]`, "F"},
		{"resource.a CONTAINS ANY subject.g", `{"k": "v"}`, `[{"K": "v"}, "x"]`, "F"},
		{"resource.a CONTAINS ANY subject.g", `{"k": "v"}`, `["{k=v}", "x"]`, "T"},
		{"resource.a NOT CONTAINS ANY subject.g", `{"k": "v"}`, `["{k=v}", "x"]`, "F"},
		{"resource.a IS SUBSET subject.g", `{"k": "v"}`, `["{k=v}", "x"]`, "T"},
		{"resource.a IS NOT SUBSET subject.g", `{"k": "v"}`, `["{k=v}", "x"]`, "F"},
		{"resource.a IS SUBSET subject.g", `{"k": "v"}`, `["a", "x"]`, "F"},
	} {
		t.Run(tc.cond+" "+tc.left+" "+tc.right, func(t *testing.T) {
			var values map[string]Resolved
			if strings.HasPrefix(tc.cond, "subject.g") {
				values = map[string]Resolved{g: asPIPList(resolved(t, "VALUE", tc.left)),
					h: asPIPList(resolved(t, "VALUE", tc.right))}
			} else {
				values = map[string]Resolved{a: resolved(t, "VALUE", tc.left),
					g: asPIPList(resolved(t, "VALUE", tc.right))}
			}
			got := leafOutcomeWithPIPs(t, tc.cond, generalPIPs, DefaultOptions(), values)
			if got != tc.want {
				t.Errorf("%s with %s on the left and %s on the right is %s, want %s", tc.cond, tc.left, tc.right, got,
					tc.want)
			}
		})
	}
}

// A GENERAL list of several values meets a resource list or a literal: a
// null on both sides lets the values decide CONTAINS ANY, a null on one side
// alone ends it, and a list or an object element compares with a string by
// its structure text. The outcomes are the specification's.
func TestAGeneralListMeetsAResourceListOrALiteral(t *testing.T) {
	const a, g = `["res",".a"]`, `["subj","g"]`
	for _, tc := range []struct{ cond, g, a, want string }{
		{"resource.a CONTAINS ANY subject.g", `[null, "a"]`, `[null, "a"]`, "T"},
		{"resource.a CONTAINS ANY subject.g", `[null, "b"]`, `[null, "a"]`, "F"},
		{"resource.a NOT CONTAINS ANY subject.g", `[null, "b"]`, `[null, "a"]`, "T"},
		{"resource.a CONTAINS ANY subject.g", `["a", "b"]`, `[null, "a"]`, "U"},
		{"subject.g CONTAINS ANY resource.a", `[null, "a"]`, `[null, "a"]`, "T"},
		{"subject.g CONTAINS ANY resource.a", `[null, "a"]`, `[null, "b"]`, "F"},
		{"subject.g CONTAINS ANY resource.a", `[{"K": "v"}, "x"]`, `["{k=v}"]`, "T"},
		{"subject.g CONTAINS ANY resource.a", `[[5], "x"]`, `["[5.0]"]`, "F"},
		{"subject.g CONTAINS ANY resource.a", `[["A"], "x"]`, `["[a]"]`, "T"},
		{"subject.g IS SUBSET resource.a", `[{"K": "v"}, "x"]`, `["{k=v}", "x"]`, "T"},
		{"subject.g CONTAINS '[5]'", `[[5], "x"]`, "", "T"},
		{"subject.g CONTAINS '[a]'", `[["A"], "x"]`, "", "T"},
	} {
		t.Run(tc.cond+" "+tc.g+" "+tc.a, func(t *testing.T) {
			values := map[string]Resolved{g: asPIPList(resolved(t, "VALUE", tc.g))}
			if tc.a != "" {
				values[a] = resolved(t, "VALUE", tc.a)
			}
			got := leafOutcomeWithPIPs(t, tc.cond, generalPIPs, DefaultOptions(), values)
			if got != tc.want {
				t.Errorf("%s with subject.g = %s and resource.a = %s is %s, want %s", tc.cond, tc.g, tc.a, got, tc.want)
			}
		})
	}
}

// A one-element GENERAL list of null (SINGLE_ODD) on the left is a failed
// value, although the GENERAL list on the right holds a null too (ADR-0083
// R11).
func TestAnOddNullOnTheLeftOfContainsAnyIsUnknownBesideAListWithANull(t *testing.T) {
	const g, h = `["subj","g"]`, `["subj","h"]`
	for _, tc := range []struct{ cond, want string }{
		{"subject.h CONTAINS ANY subject.g", "U"},
		{"subject.h NOT CONTAINS ANY subject.g", "U"},
	} {
		t.Run(tc.cond, func(t *testing.T) {
			values := map[string]Resolved{h: resolved(t, "SINGLE_ODD", `[null]`),
				g: asPIPList(resolved(t, "VALUE", `[null, "a"]`))}
			got := leafOutcomeWithPIPs(t, tc.cond, generalPIPs, DefaultOptions(), values)
			if got != tc.want {
				t.Errorf("%s with subject.h = SINGLE_ODD [null] and subject.g = [null, \"a\"] is %s, want %s", tc.cond,
					got, tc.want)
			}
		})
	}
}

// A GENERAL answer of several values with a null element ends CONTAINS ANY
// against a one-element GENERAL body read as a list (SINGLE_ODD) that holds no
// null, and compares the values against one that does. The outcomes are the
// specification's.
func TestContainsAnyOfAGeneralListAndAnOddBodyEndsOnANullOnTheLeftAlone(t *testing.T) {
	const g, h = `["subj","g"]`, `["subj","h"]`
	for _, tc := range []struct{ g, h, want string }{
		{`[null, "a"]`, `[true]`, "U"},
		{`[null, "a"]`, `[null]`, "F"},
		{`["true", "z"]`, `[true]`, "T"},
		{`["a", "z"]`, `[true]`, "F"},
	} {
		t.Run(tc.g+" and "+tc.h, func(t *testing.T) {
			values := map[string]Resolved{g: asPIPList(resolved(t, "VALUE", tc.g)), h: resolved(t, "SINGLE_ODD", tc.h)}
			got := leafOutcomeWithPIPs(t, "subject.g CONTAINS ANY subject.h", generalPIPs, DefaultOptions(), values)
			if got != tc.want {
				t.Errorf("subject.g = %s CONTAINS ANY subject.h = SINGLE_ODD %s is %s, want %s", tc.g, tc.h, got, tc.want)
			}
		})
	}
}

// A value of the request body whose class lies outside the domain of its kind
// fails the request, as a state outside it does: the rails of a leaf over the
// body cover its domain alone. A whole resource that is JSON null lies in the
// domain of kind resource.
func TestAClassOutsideTheDomainOfABodyOperandFailsTheRequest(t *testing.T) {
	list := func(items ...string) []jsonvalue.Value {
		out := make([]jsonvalue.Value, len(items))
		for i, s := range items {
			out[i] = s
		}
		return out
	}
	for _, tc := range []struct {
		name, condition, key string
		v                    Resolved
		wantErr              string
	}{
		{"resource.a null in state VALUE", "resource.a == 'x'", keyA, Resolved{State: spectables.StateValue},
			"the value of resource.a is of class null, outside the domain of kind res:path"},
		{"resource.a a pip_list", "resource.a CONTAINS 'x'", keyA,
			Resolved{State: spectables.StateValue, Value: list("y", "z"), PIPList: true},
			"the value of resource.a is of class pip_list, outside the domain of kind res:path"},
		{"resource.a a list", "resource.a CONTAINS 'x'", keyA, Resolved{State: spectables.StateValue, Value: list("y", "z")},
			""},
		{"resource.a a string", "resource.a == 'x'", keyA, Resolved{State: spectables.StateValue, Value: "x"}, ""},
		{"the whole resource null", "resource == 'x'", `["res",""]`, Resolved{State: spectables.StateValue}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", tc.condition), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if !slices.ContainsFunc(m.Refs, func(r Read) bool { return r.Key == tc.key }) {
				t.Fatalf("the module of %s has no reference %s", tc.condition, tc.key)
			}
			req := Request{Body: Body{Operation: "read", ResourceType: "doc", HasResource: true},
				Values: map[string]Resolved{tc.key: tc.v}}
			_, err = Project(m, req)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("Project of %s: %v, want no error", tc.name, err)
			case tc.wantErr != "" && (!errors.Is(err, errOutsideDomain) || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("Project of %s: error %v, want one that wraps errOutsideDomain and contains %q",
					tc.name, err, tc.wantErr)
			}
		})
	}
}

// A comparison of two literals is answered from records that literalRecord
// builds. For these values, the fields compared here are the ones a reference to
// the same value reads.
func TestALiteralRecordHoldsWhatAReferenceToItsValueReads(t *testing.T) {
	for _, tc := range []struct {
		name    string
		operand policyir.Operand
	}{
		{"a string of two segments", policyir.String{Value: "a/b"}},
		{"an empty string", policyir.String{Value: ""}},
		{"a string that reads as a number", policyir.String{Value: "05"}},
		{"a number", policyir.Number{Text: "5"}},
		{"a boolean", policyir.Bool{Value: true}},
		{"a list of strings", policyir.List{Items: []policyir.Literal{policyir.String{Value: "A"}, policyir.String{Value: "b"}}}},
		{"a list of numbers", policyir.List{Items: []policyir.Literal{policyir.Number{Text: "1"}, policyir.Number{Text: "2"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := literal(tc.operand)
			if err != nil {
				t.Fatalf("literal(%v): %v", tc.operand, err)
			}
			read := record((&Ref{}).whole(), Resolved{State: spectables.StateValue, Value: l.value})

			got := literalRecord(l)

			for field, v := range map[string][2]any{
				"State":       {got.State, read.State},
				"Class":       {got.Class, read.Class},
				"Key":         {got.Key, read.Key},
				"ValueKey":    {got.ValueKey, read.ValueKey},
				"MatchKey":    {got.MatchKey, read.MatchKey},
				"ElementKeys": {got.ElementKeys, read.ElementKeys},
				"Length":      {got.Length, read.Length},
				"Text":        {got.Text, read.Text},
				"Segments":    {got.Segments, read.Segments},
				"Number":      {got.Number, read.Number},
			} {
				if literalField, referenceField := fmt.Sprintf("%v", deref(v[0])), fmt.Sprintf("%v", deref(v[1])); literalField != referenceField {
					t.Errorf("literalRecord(%v).%s = %s, want %s, as a reference reads it", tc.operand, field, literalField, referenceField)
				}
			}
		})
	}
}

// deref returns what the pointer v points to, "none" for a nil one, and v
// itself where it is no pointer.
func deref(v any) any {
	r := reflect.ValueOf(v)
	if r.Kind() != reflect.Pointer {
		return v
	}
	if r.IsNil() {
		return "none"
	}
	return r.Elem().Interface()
}

// A value over a limit reads as the failure of the source that gave it, and
// the reason of the denial names that source: a PIP by its name, the
// entitlements service, or subject.permissions.
func TestAValueTooBigFailsTheSourceThatGaveIt(t *testing.T) {
	big := resolved(t, "VALUE", `"`+strings.Repeat("v", maxTextBytes+1)+`"`)
	for _, tc := range []struct {
		name string
		ref  Ref
		want string
	}{
		{"a GENERAL PIP", Ref{ID: "r0", pip: &policyir.PIP{Name: "subject.g"}}, "subject.g"},
		{"the entitlements service", Ref{ID: "r0", ent: &policyir.Entitled{}}, entitlementsPIP},
		{"the mapping tables", Ref{ID: "subject.permissions", Kind: spectables.KindSubjPermissions}, "subject.permissions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := &Input{refused: &refusals{}}

			rec, err := in.projectRecord(tc.ref.whole(), big)

			if err != nil || rec.State != string(spectables.StateError) {
				t.Fatalf("projectRecord(%s) = state %s, error %v; want state ERROR and no error", tc.name, rec.State, err)
			}
			if got := in.FailedSources(); !slices.Equal(got, []string{tc.want}) {
				t.Errorf("FailedSources() = %q, want %q", got, []string{tc.want})
			}
		})
	}
}

// The roles of a request, which a simplified policy reads as strings, are
// held to the limits of the list that a condition reads them as.
func TestTheRolesOfARequestAreHeldToTheLimitsOfTheirList(t *testing.T) {
	role := strings.Repeat("r", recordLimits.text)
	full := slices.Repeat([]string{role}, recordLimits.total/recordLimits.text)
	for _, tc := range []struct {
		name  string
		roles []string
		want  overLimit
	}{
		{"no role", nil, withinLimits},
		{"as many roles as the limit", slices.Repeat([]string{"r"}, recordLimits.elements), withinLimits},
		{"one role over the limit", slices.Repeat([]string{"r"}, recordLimits.elements+1), overElements},
		{"a role of as many bytes as the limit", []string{role}, withinLimits},
		{"a role one byte over the limit", []string{role + "r"}, overText},
		{"as many bytes in all as the limit", full, withinLimits},
		{"one byte in all over the limit", append(slices.Clone(full), "r"), overTotal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			list := make([]jsonvalue.Value, len(tc.roles))
			for i, r := range tc.roles {
				list[i] = r
			}

			got, asList := overRoleLimits(tc.roles), overLimits(list, recordLimits)

			if got != tc.want || asList != tc.want {
				t.Errorf("overRoleLimits = %v, overLimits of the list = %v, want both %v", got, asList, tc.want)
			}
		})
	}
}

// A pass of the permission scope that lacks a value an iterate reads, or
// holds one in a state outside its domain, fails the projection, also where
// the other value of the pass is read.
func TestProjectFailsOnAPassWithOneBadValueOfTwo(t *testing.T) {
	m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT",
		"subject.permissionScope.domain CONTAINS resource.domain AND subject.permissionScope.region CONTAINS resource.region"),
		table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"domain": "d", "region": "r"}}`))
	if err != nil {
		t.Fatalf("ReadBody: %v", err)
	}
	keys := []string{`["subj","permissionScope.domain"]`, `["subj","permissionScope.region"]`}
	for i, bad := range keys {
		good := keys[1-i]
		for _, tc := range []struct {
			name string
			pass map[string]Resolved
			want error
			says string
		}{
			{"no value of " + bad, map[string]Resolved{good: resolved(t, "VALUE", `["d"]`)}, nil, "no resolved value of " + bad},
			{"a state outside the domain of " + bad, map[string]Resolved{good: resolved(t, "VALUE", `["d"]`),
				bad: {State: "NO_SUCH_STATE"}}, errOutsideDomain, "is in state NO_SUCH_STATE"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := Request{Body: body, Values: map[string]Resolved{}, Scope: &Scope{Passes: []map[string]Resolved{tc.pass}}}
				m.Resolve(body, req.Values)

				_, err := Project(m, req)

				if err == nil || !strings.Contains(err.Error(), tc.says) || !strings.Contains(err.Error(), "in pass 0") ||
					tc.want != nil && !errors.Is(err, tc.want) {
					t.Errorf("Project: %v, want an error of pass 0 that says %q and wraps %v", err, tc.says, tc.want)
				}
			})
		}
	}
}

// A request that carries its permission scope is projected over that scope,
// and LoadScope, which supplies a missing one, is not called.
func TestProjectLoadsNoScopeWhereTheRequestCarriesOne(t *testing.T) {
	m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT",
		"subject.permissionScope.domain CONTAINS resource.domain"), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	body, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": {"domain": "d"}}`))
	if err != nil {
		t.Fatalf("ReadBody: %v", err)
	}
	loads := 0
	req := Request{Body: body, Values: map[string]Resolved{}, Scope: &Scope{},
		LoadScope: func() *Scope { loads++; return &Scope{Failed: true} }}
	m.Resolve(body, req.Values)

	in, err := Project(m, req)

	if err != nil || loads != 0 || in.ScopeFailed {
		t.Errorf("Project = error %v, %d calls of LoadScope; want no error, no call, and a scope that did not fail", err, loads)
	}
}
