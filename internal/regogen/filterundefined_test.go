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
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

// ruleOfAnIterate names the only place of nodesThatDeny that reads a pass of
// the permission scope.
const ruleOfAnIterate = "the condition of a rule of an iterate"

// nodesThatDeny are the places of the condition c of a node whose DENY the
// answer depends on.
var nodesThatDeny = []struct {
	name  string
	build func(c string) string
}{
	{"the target of the set", func(c string) string { return inappDenies(c, "true", "true", "true") }},
	{"the target of the policy", func(c string) string { return inappDenies("true", c, "true", "true") }},
	{"the target of the rule", func(c string) string { return inappDenies("true", "true", c, "true") }},
	{"the condition of the rule", func(c string) string { return inappDenies("true", "true", "true", c) }},
	{"the target of the set above", func(c string) string {
		return inappNested(inappSet("s3", c, inappDO), inappDenies("true", "true", "true", "true"))
	}},
	{"the target of an iterate", func(c string) string { return inappIterate(inappDenies(c, "true", "true", "true")) }},
	{ruleOfAnIterate, func(c string) string { return inappIterate(inappDenies("true", "true", "true", c)) }},
}

func inappDenies(set, policy, rule, condition string) string {
	return inappSet("s2", set, inappDO, inappPolicy("p2", policy, inappPUD, inappRule("r2", rule, condition, "DENY")))
}

// allowsBeside is a set that allows every request, beside the set of a node
// that may deny it.
func allowsBeside(denies string) []string {
	return []string{inappNested(inappSet("s1", "true", inappDO, inappPolicy("p1", "true", inappPUD)), denies)}
}

// A source has no value where the built-in function that reads it fails, since
// the agent asks OPA for no error of one. The test leaves the function out by
// writing another name for it into the module.
func TestANodeThatDeniesOverASourceWithoutAValueDeniesTheFilter(t *testing.T) {
	for _, place := range nodesThatDeny {
		for _, tc := range []struct{ condition, want string }{
			{"resourceType == 'doc' AND subject.g == 'x'", FilterDeny},
			{"resourceType == 'doc' AND subject.g == subject.h", FilterDeny},
			{"resourceType == 'doc' AND subject.g IS SUBSET subject.h OR operation == 'pay'", FilterDeny},
			{"resourceType == 'zzz' AND subject.g == 'x'", FilterAllow},
		} {
			checkFilterWithout(t, PIPRecordDecl, place.name, place.build(tc.condition), tc.condition, "", tc.want)
		}
	}
}

// comparisonsOfLists are conditions that nc.list.compare decides over the
// answers of two PIPs or, where scope is set, over a pass of the permission
// scope, each in its true and its false form.
var comparisonsOfLists = []struct {
	condition, answer string
	scope             bool
}{
	{"subject.g IS SUBSET subject.h", `["x", "y"]`, false},
	{"subject.g IS NOT SUBSET subject.h", `["x", "y"]`, false},
	{"subject.g CONTAINS ANY subject.h", `["x", "y"]`, false},
	{"subject.g NOT CONTAINS ANY subject.h", `["x", "y"]`, false},
	{"subject.g MATCH x*", `["x"]`, false},
	{"subject.g NOT MATCH x*", `["x"]`, false},
	{"subject.roles == subject.permissionScope.k", `["x"]`, true},
	{"subject.roles != subject.permissionScope.k", `["x"]`, true},
}

func TestANodeThatDeniesOverAComparisonOfListsWithoutAValueDeniesTheFilter(t *testing.T) {
	t.Parallel()
	for _, place := range nodesThatDeny {
		for _, c := range comparisonsOfLists {
			if c.scope && place.name != ruleOfAnIterate {
				continue
			}
			for _, tc := range []struct{ condition, want string }{
				{"resourceType == 'doc' AND " + c.condition, FilterDeny},
				{"resourceType == 'zzz' AND " + c.condition, FilterAllow},
			} {
				checkFilterWithout(t, ListCompareDecl, place.name, place.build(tc.condition), tc.condition, c.answer, tc.want)
			}
		}
	}
}

func TestARuleThatDeniesRowsByAComparisonOfListsWithoutAValueDeniesTheFilter(t *testing.T) {
	const place = "the condition of the rule"
	for _, condition := range []string{
		"resource.b == 'x1' AND subject.roles IS SUBSET 'a', 'b'",
		"resource.b == 'x1' AND subject.roles IS NOT SUBSET 'a', 'b'",
		"resource.b == 'x1' AND subject.g IS SUBSET subject.h",
	} {
		checkFilterWithout(t, ListCompareDecl, place, inappDenies("true", "true", "true", condition), condition,
			`["x", "y"]`, FilterDeny)
	}
}

func TestACheckOverAComparisonOfListsWithoutAValueAllowsNothing(t *testing.T) {
	t.Parallel()
	check := func(place string, sets []string, condition, answer string, want bool) {
		t.Helper()
		m := inappLoad(t, sets)
		var calls int
		m.setAllow(withoutFunction(t, m.check.Text, "data."+agentOptions().Package+".allow", ListCompareDecl, &calls))
		r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{"a": ["r1", "r2"], "b": "x1"}`)}, answer: answer}
		if got := m.answer(t, inappCheck, r).answers[0]; (got == "allow") != want {
			t.Errorf("%s in %s: check = %s, want allow = %t", condition, place, got, want)
		}
		if called := calls > 0; called == want {
			t.Errorf("%s in %s: check calls the comparison: %t, want %t", condition, place, called, !want)
		}
	}
	comparisons := slices.Clone(comparisonsOfLists)
	for _, condition := range []string{
		"resource.a IS SUBSET subject.roles", "resource.a IS NOT SUBSET subject.roles",
		"resource.a CONTAINS ANY subject.roles", "resource.a NOT CONTAINS ANY subject.roles",
		"resource.a == subject.roles", "resource.a != subject.roles",
		"resource.b MATCH x*", "resource.b NOT MATCH x*",
		"operation IS SUBSET 'read', 'pay'", "operation MATCH r*",
	} {
		c := comparisonsOfLists[0]
		c.condition = condition
		comparisons = append(comparisons, c)
	}
	for _, c := range comparisons {
		for _, place := range nodesThatDeny {
			if c.scope && place.name != ruleOfAnIterate {
				continue
			}
			ours, other := "resourceType == 'doc' AND "+c.condition, "resourceType == 'zzz' AND "+c.condition
			check(place.name, allowsBeside(place.build(ours)), ours, c.answer, false)
			check(place.name, allowsBeside(place.build(other)), other, c.answer, true)
		}
		allows := inappAllow("s1", "true", c.condition)
		if c.scope {
			allows = inappIterate(allows)
		}
		check("a rule that allows", []string{allows}, c.condition, c.answer, false)
	}
}

// checkFilterWithout checks the answer of check/filter where the built-in
// function decl has no value and the node at place denies on condition.
func checkFilterWithout(t *testing.T, decl *ast.Builtin, place, set, condition, answer, want string) {
	t.Helper()
	m := inappLoad(t, allowsBeside(set))
	var calls int
	m.setStatus(withoutFunction(t, m.filterModule(t).Text, FilterQuery(DefaultOptions().Package), decl, &calls))
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{}`)}, answer: answer}
	if got := m.answer(t, inappFilter, r).answers[0]; !strings.HasPrefix(got, "{Result:"+want+" ") {
		t.Errorf("%s in %s: check/filter = %s, want %s", condition, place, got, want)
	}
	if want == FilterDeny && calls == 0 {
		t.Errorf("%s in %s: check/filter does not call %s", condition, place, decl.Name)
	}
}

// withoutFunction prepares query over the module text with a function without
// a value in place of the built-in function decl, and counts its calls.
func withoutFunction(t *testing.T, module, query string, decl *ast.Builtin, calls *int) rego.PreparedEvalQuery {
	t.Helper()
	text := strings.ReplaceAll(module, decl.Name+"(", "test.none(")
	if text == module {
		t.Fatalf("the module does not call %s:\n%s", decl.Name, module)
	}
	impl := func(rego.BuiltinContext, []*ast.Term) (*ast.Term, error) {
		*calls++
		return nil, nil
	}
	none := rego.FunctionDyn(&rego.Function{Name: "test.none", Decl: decl.Decl}, impl)
	q, err := rego.New(append([]func(*rego.Rego){rego.Query(query), rego.Module("gen.rego", text), none}, Builtins()...)...).
		PrepareForEval(t.Context())
	if err != nil {
		t.Fatalf("PrepareForEval: %v", err)
	}
	return q
}
