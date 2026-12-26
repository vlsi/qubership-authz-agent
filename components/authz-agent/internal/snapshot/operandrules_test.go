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
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regogen"
)

// operand is an operand of the comparisons whose outcomes ADR-0083 and
// ADR-0098 settle before the values are compared.
type operand struct {
	text string
	// missing is set for a resource attribute whose path finds nothing
	// (ADR-0083 R14) and for a remote PIP of an anonymous subject (ADR-0098
	// R27).
	missing bool
	// scope is set for a key of the permission scope, which the comparisons
	// read outside an iterate (ADR-0098 R21).
	scope bool
	// odd is the body of a PIP that answers a list of one value that is not a
	// string (ADR-0083 R11).
	odd string
	// several is set for a PIP that has several values (ADR-0083 R16).
	several bool
	// literal is set for the literal null over a resource whose attribute null
	// is null, [], or not there (ADR-0083 R17).
	literal bool
}

// readsRow reports whether the operand is an attribute of the resource, which
// check/filter does not have.
func (o operand) readsRow() bool { return strings.HasPrefix(o.text, "resource.") || o.literal }

// comparison is a comparison of left with right, or with the text that op
// ends in where right is empty.
type comparison struct {
	left  operand
	op    string
	right operand
}

func (c comparison) String() string {
	return strings.TrimSpace(c.left.text + " " + c.op + " " + c.right.text)
}

// binaryOperators take an operand on each side.
var binaryOperators = []string{"==", "!=", "<", "<=", ">", ">=", "IN", "NOT IN", "CONTAINS", "NOT CONTAINS",
	"CONTAINS ANY", "NOT CONTAINS ANY", "IS SUBSET", "IS NOT SUBSET"}

// unaryOperators compare their left operand with nothing or with a literal.
var unaryOperators = []string{"IS NULL", "IS NOT NULL", "IS EMPTY", "IS NOT EMPTY", "MATCH x*", "NOT MATCH x*",
	"== 'x'", "!= 'x'", "!= 5", "< 7", ">= 7", "IN 'x', 'y'", "NOT IN 'x', 'y'", "CONTAINS 'x'", "NOT CONTAINS 'x'",
	"CONTAINS ANY 'x', 'y'", "NOT CONTAINS ANY 'x', 'y'", "IS SUBSET 'x', 'y'", "IS NOT SUBSET 'x', 'y'"}

// readsOneValue are the operators that read one value from the operand on their
// left and on their right (ADR-0083 R11).
var readsOneValue = struct{ left, right []string }{
	left: []string{"==", "!=", "<", "<=", ">", ">=", "IN", "NOT IN", "IS NULL", "IS NOT NULL", "MATCH x*", "NOT MATCH x*",
		"== 'x'", "!= 'x'", "!= 5", "< 7", ">= 7", "IN 'x', 'y'", "NOT IN 'x', 'y'"},
	right: []string{"==", "!=", "<", "<=", ">", ">=", "CONTAINS", "NOT CONTAINS"},
}

// settled is the outcome that the rules on the operands alone give c, in the
// order in which they apply, or "" where the values decide it. The tables of
// the generator take no part in it.
func settled(c comparison, inTarget bool) string {
	switch {
	case c.left.missing || c.right.missing:
		if c.op == "IS NULL" {
			return "T"
		}
		return "F"
	case c.left.several && slices.Contains(readsOneValue.left, c.op),
		c.right.several && slices.Contains(readsOneValue.right, c.op):
		return "F"
	case c.left.scope || c.right.scope:
		if inTarget {
			return "F"
		}
		return "U"
	case c.left.odd != "" && slices.Contains(readsOneValue.left, c.op),
		c.right.odd != "" && slices.Contains(readsOneValue.right, c.op),
		c.right.odd == "[null]" && slices.Contains([]string{"IN", "NOT IN"}, c.op),
		c.left.odd == "[null]" && slices.Contains([]string{"CONTAINS", "NOT CONTAINS"}, c.op) &&
			c.right.text != "resource.null",
		c.left.odd == "[null]" && slices.Contains([]string{"CONTAINS ANY", "NOT CONTAINS ANY"}, c.op) &&
			c.right.text != "resource.null" && c.right.text != "resource.empty":
		return "U"
	case c.left.literal || c.right.literal:
		switch {
		case c.left.text == failedPIP || c.right.text == failedPIP:
			return "U"
		case c.op == "IS NULL":
			return "T"
		case c.op != "IS EMPTY" && c.op != "IS NOT EMPTY":
			return "F"
		}
	}
	return ""
}

// failedPIP is the PIP whose source answers 500.
const failedPIP = "subject.failed"

// operandBodies are the answers of the PIPs, by the path of their url. The
// PIP failed answers 500.
var operandBodies = map[string]string{
	"/string": `["x"]`, "/strings": `["x", "5"]`, "/odd5": `[5]`, "/oddtrue": `[true]`, "/oddnull": `[null]`,
	"/oddobject": `[{"k": "v"}]`, "/ent": `{"entitlements": []}`,
	"/onestring": `["x", "x"]`, "/onelist": `[["x", "y"], ["x", "y"]]`,
}

// scalarTexts are the numbers and booleans that a PIP returns, by the name of
// the resource attribute that holds the same value.
var scalarTexts = map[string]string{"zero": `0`, "five": `5`, "minus": `-1`, "fraction": `5.0`, "huge": `1e400`,
	"yes": `true`, "no": `false`}

// operandPIPs declares a GENERAL PIP per path of operandBodies, one that
// fails, a FILTERED, a HEADER, and a TOKEN one of several values
// ([severalValues]), and three PIPs per scalar: a GENERAL one that answers it, a GENERAL
// one whose jsonPath selects it, and a FILTERED one that answers it.
func operandPIPs() string {
	pip := func(name, pipType, path, extra string) string {
		return fmt.Sprintf(`{"tenantId": "a", "name": "subject.%s", "pipType": %q, "url": "http://pip/%s",
			"httpMethod": "GET"%s}`, name, pipType, path, extra)
	}
	pips := []string{pip("failed", "GENERAL", "failed", ""), pip("filteredstrings", "FILTERED", "strings", ""),
		`{"tenantId": "a", "name": "subject.header", "pipType": "HEADER", "header": "x-operand"}`,
		`{"tenantId": "a", "name": "subject.token", "pipType": "TOKEN", "claim": "operand"}`}
	for _, path := range slices.Sorted(maps.Keys(operandBodies)) {
		if path != "/ent" {
			pips = append(pips, pip(path[1:], "GENERAL", path[1:], ""))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(scalarTexts)) {
		pips = append(pips, pip("whole"+name, "GENERAL", "whole/"+name, ""),
			pip("path"+name, "GENERAL", "path/"+name, `, "type": "JSON", "jsonPath": "$.k"`),
			pip("filtered"+name, "FILTERED", "whole/"+name, ""))
	}
	return strings.Join(pips, ",")
}

func answerOfOperand(path, _ string) (int, string) {
	if name, ok := strings.CutPrefix(path, "/whole/"); ok {
		return http.StatusOK, scalarTexts[name]
	}
	if name, ok := strings.CutPrefix(path, "/path/"); ok {
		return http.StatusOK, `{"k": ` + scalarTexts[name] + `}`
	}
	if strings.HasPrefix(path, "/ent/") {
		return http.StatusOK, operandBodies["/ent"]
	}
	if body, ok := operandBodies[path]; ok {
		return http.StatusOK, body
	}
	return http.StatusInternalServerError, "oops"
}

// operandRow is the resource of the comparisons, with the scalars of
// scalarTexts beside values of the other types.
func operandRow() string {
	attrs := []string{`"text": "x"`, `"digits": "5"`, `"infinity": "Infinity"`, `"list": ["x", 5, true]`, `"null": null`,
		`"empty": []`, `"object": {"k": "v"}`}
	for _, name := range slices.Sorted(maps.Keys(scalarTexts)) {
		attrs = append(attrs, fmt.Sprintf(`%q: %s`, name, scalarTexts[name]))
	}
	return "{" + strings.Join(attrs, ",") + "}"
}

// operandOutcomes evaluates each comparison for the subject over the resource
// row, which check/filter does not get, and returns its
// outcome in a rule condition or, inTarget, in a policy target: T, F, or U for
// an unknown one. With filter it returns F or "T or U", all that the answer
// ALLOW or DENY of check/filter tells of a DENY rule without a predicate.
func operandOutcomes(t *testing.T, src *bulkSources, subject Subject, row string, cs []comparison, inTarget, filter bool) []string {
	t.Helper()
	policies := []string{`{"policyId": "allow", "tenantId": "a", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES",
		"rules": [{"ruleId": "allow", "tenantId": "a", "target": "true", "effect": "ALLOW"}]}`}
	ops := make([]*regogen.Key, len(cs))
	for i, c := range cs {
		ops[i] = regogen.NewKey(fmt.Sprintf("op%d", i))
		target, condition := fmt.Sprintf("operation == 'op%d'", i), c.String()
		if inTarget {
			target, condition = target+" AND "+condition, "true"
		}
		policies = append(policies, fmt.Sprintf(`{"policyId": "p%[1]d", "tenantId": "a", "target": %[2]q,
			"combiningAlgorithm": "DENY_OVERRIDES", "rules": [{"ruleId": "r%[1]d", "tenantId": "a", "target": "true",
			"condition": %[3]q, "effect": "DENY"}]}`, i, target, condition))
	}
	r := bulkRegistry(t, src, 4, operandPIPs(), `{"policySetId": "s", "name": "s",
		"status": "ACTIVE", "tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
		"policies": [`+strings.Join(policies, ",")+`]}`)
	out := make([]string, len(cs))
	if filter {
		for i := range cs {
			op := fmt.Sprintf("op%d", i)
			got, err := r.Filter(context.Background(), FilterRequest{Subject: subject, ResourceType: "doc", Operation: &op})
			if err != nil {
				t.Fatalf("Filter(%s): %v", cs[i], err)
			}
			out[i] = map[string]string{regogen.FilterAllow: "F", regogen.FilterDeny: "T or U"}[got.Result]
		}
		return out
	}
	entry := readEntry(t, row)
	entry.Ops = ops
	for i, got := range decide(t, r, Request{Subject: subject, Entries: []regogen.Entry{entry}, Bulk: true}) {
		switch {
		case got.Allowed:
			out[i] = "F"
		case got.Reason == ReasonDenied:
			out[i] = "T"
		case strings.HasPrefix(got.Reason, ReasonUnknown):
			out[i] = "U"
		default:
			t.Fatalf("Decide(%s) = %+v", cs[i], got)
		}
	}
	return out
}

// severalValues are the PIPs of severalValuesUser that have several values, one
// of each type.
var severalValues = []operand{{text: "subject.strings", several: true}, {text: "subject.filteredstrings", several: true},
	{text: "subject.header", several: true}, {text: "subject.token", several: true}}

func severalValuesUser(t *testing.T) Subject {
	t.Helper()
	user := subjectOfClaims(t, `{"sub": "u1", "preferred_username": "alice", "operand": ["x", "5"]}`)
	user.Headers["x-operand"] = "x,5"
	return user
}

func subjectOfClaims(t *testing.T, claims string) Subject {
	t.Helper()
	return Subject{Tenant: "a", Claims: mustObject(t, claims).(*jsonvalue.Object), Headers: map[string]string{}}
}

// The other operators and operands are in the tests of this file that ask every
// combination; these rows hold the outcomes as literals.
func TestDecideAndFilterApplyTheRuleOfAnOperand(t *testing.T) {
	user := severalValuesUser(t)
	anonymous := Subject{Tenant: "a", Anonymous: true, Headers: map[string]string{}}
	for _, tc := range []struct {
		name                      string
		subject                   Subject
		comparison                string
		condition, target, filter string
		calls                     int
	}{
		{"a number of a PIP is ordered", user, "subject.wholefive > 3", "T", "T", "T or U", 1},
		{"a selected number is ordered", user, "subject.pathfive <= 3", "F", "F", "F", 1},
		{"a number of a PIP is in a list that holds its text", user, "subject.wholefive NOT IN '5', 'x'", "F", "F", "F", 1},
		{"a number of a PIP is not in a list without its text", user, "subject.wholefive NOT IN '6', 'x'", "T", "T", "T or U", 1},
		{"a number of a PIP matches no pattern", user, "subject.wholefive NOT MATCH x*", "F", "F", "F", 1},
		{"a string of a PIP matches a pattern", user, "subject.string MATCH x*", "T", "T", "T or U", 1},
		{"a list of one number is not ordered", user, "subject.odd5 > 7", "U", "U", "T or U", 1},
		{"a list of one number is a list", user, "subject.odd5 CONTAINS '7'", "F", "F", "F", 1},
		{"an absent attribute beside a failed source", user, "resource.none NOT IN subject.failed", "F", "F", "T or U", 1},
		{"an attribute beside a failed source", user, "resource.text NOT IN subject.failed", "U", "U", "T or U", 1},
		{"a key of the permission scope", user, "subject.permissionScope.k != 'x'", "U", "F", "T or U", 0},
		{"entitlements of a user", user, entitledDocs + " NOT CONTAINS 'x'", "T", "T", "T or U", 1},
		{"several values of a claim", user, "subject.token != 5", "F", "F", "F", 0},
		{"several values beside a failed source", user, "subject.failed != subject.header", "F", "F", "F", 1},
		{"several values before a failed source", user, "subject.filteredstrings NOT IN subject.failed", "F", "F", "F", 2},
		{"several values read as a list", user, "subject.token NOT CONTAINS '7'", "T", "T", "T or U", 0},
		{"an answer that repeats a string", user, "subject.onestring == 'x'", "T", "T", "T or U", 1},
		{"an answer that repeats a list", user, "subject.onelist == '[x, y]'", "T", "T", "T or U", 1},
		{"the literal null", user, "resource.null != null", "F", "F", "T or U", 0},
		{"the literal null before a failed source", user, "null NOT IN subject.failed", "U", "U", "T or U", 1},
		{"the literal null as a pattern", user, "subject.string NOT MATCH null", "T", "T", "T or U", 1},
		{"a PIP of an anonymous subject", anonymous, "subject.strings NOT CONTAINS 'y'", "F", "F", "F", 0},
		{"a PIP of a user", user, "subject.strings NOT CONTAINS 'y'", "T", "T", "T or U", 1},
	} {
		for _, place := range []struct {
			name             string
			want             string
			inTarget, filter bool
		}{{"condition", tc.condition, false, false}, {"target", tc.target, true, false}, {"filter", tc.filter, false, true}} {
			t.Run(tc.name+"/"+place.name, func(t *testing.T) {
				src := &bulkSources{answer: answerOfOperand}
				got := operandOutcomes(t, src, tc.subject, operandRow(), []comparison{{left: operand{text: tc.comparison}}}, place.inTarget, place.filter)[0]
				calls := 0
				for _, n := range src.calls {
					calls += n
				}
				if got != place.want || calls != tc.calls {
					t.Errorf("%s = %s after %d calls, want %s after %d", tc.comparison, got, calls, place.want, tc.calls)
				}
			})
		}
	}
}

const entitledDocs = "subject.entitledResources.of('doc').as('owner')"

// The outcome of a comparison that an operand settles whatever the other
// operand holds: one without a value, a key of the permission scope outside an
// iterate, a list of one value that is not a string, and the literal null, in
// this order. A PIP of several values settles it after an operand without a
// value.
func TestAnOperandSettlesItsComparisonByRule(t *testing.T) {
	attributes := []operand{{text: "resource.text"}, {text: "resource.five"}, {text: "resource.list"}, {text: "resource.null"},
		{text: "resource.empty"}}
	absent := []operand{{text: "resource.none", missing: true}, {text: "resource.list[9]", missing: true}}
	scope := operand{text: "subject.permissionScope.k", scope: true}
	answering := []operand{{text: "subject.wholefive"}, {text: failedPIP}}
	literal := operand{text: "null", literal: true}
	withoutNull := strings.Replace(operandRow(), `"null": null,`, "", 1)
	emptyNull := strings.Replace(operandRow(), `"null": null,`, `"null": [],`, 1)
	odd := []operand{{text: "subject.odd5", odd: "[5]"}, {text: "subject.oddnull", odd: "[null]"}, {text: "subject.oddobject", odd: "[object]"}}
	for _, tc := range []struct {
		name    string
		subject Subject
		row     string
		// each of settling stands on either side of each of others
		settling, others []operand
	}{
		{"a user", severalValuesUser(t), operandRow(),
			slices.Concat(absent, severalValues, []operand{scope}, odd, []operand{literal}),
			slices.Concat(attributes, absent, severalValues, []operand{scope}, answering, odd, []operand{literal})},
		{"the literal null over a resource without null", severalValuesUser(t), withoutNull,
			[]operand{literal}, slices.Concat(absent, severalValues, []operand{scope, {text: "resource.text"}, literal}, answering, odd)},
		{"the literal null over a resource whose null is an empty list", severalValuesUser(t), emptyNull,
			[]operand{literal}, slices.Concat(absent, severalValues,
				[]operand{scope, {text: "resource.text"}, {text: "resource.empty"}, literal}, answering, odd)},
		{"an anonymous subject", Subject{Tenant: "a", Anonymous: true, Headers: map[string]string{}}, operandRow(),
			[]operand{{text: "subject.string", missing: true}, {text: "subject.pathfive", missing: true},
				{text: "subject.filteredfive", missing: true}},
			slices.Concat(attributes, absent, []operand{scope})},
	} {
		var cs []comparison
		for _, o := range tc.settling {
			for _, op := range unaryOperators {
				cs = append(cs, comparison{left: o, op: op})
			}
			for _, other := range tc.others {
				for _, op := range binaryOperators {
					cs = append(cs, comparison{o, op, other}, comparison{other, op, o})
				}
			}
		}
		for _, place := range []struct {
			name             string
			inTarget, filter bool
		}{{"condition", false, false}, {"target", true, false}, {"filter", false, true}} {
			t.Run(tc.name+"/"+place.name, func(t *testing.T) {
				t.Parallel()
				var asked []comparison
				var want []string
				for _, c := range cs {
					w := settled(c, place.inTarget)
					if place.filter {
						// an attribute of the row is unknown, not absent
						c.left.missing = c.left.missing && !c.left.readsRow()
						c.right.missing = c.right.missing && !c.right.readsRow()
						c.left.literal, c.right.literal = false, false
						if w = settled(c, false); w == "T" || w == "U" {
							w = "T or U"
						}
					}
					if w != "" {
						asked, want = append(asked, c), append(want, w)
					}
				}
				for i, got := range operandOutcomes(t, &bulkSources{answer: answerOfOperand}, tc.subject, tc.row, asked, place.inTarget, place.filter) {
					if got != want[i] {
						t.Errorf("%s = %s, want %s", asked[i], got, want[i])
					}
				}
			})
		}
	}
}

// Every value that the entitlements or the permissions can have is a list, and a
// pattern gives F for a list; the F does not extend to a source that failed.
func TestMATCHAndNOTMATCHAreUnknownOverAFailedSource(t *testing.T) {
	const (
		allowed = "allowed"
		unknown = "unknown"
	)
	withID, withoutID := `{"sub": "u1", "preferred_username": "alice"}`, `{"preferred_username": "alice"}`
	brokenKey := `{"tenantId": "a", "name": "subject.blank", "pipType": "TOKEN"},
		{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.blank": {"r": ["p1"]}}}`
	goodKey := `{"tenantId": "a", "name": "subject.permissions", "pipType": "MAPPING", "customMapping": {"subject.id": {"u1": ["p1"]}}}`
	for _, tc := range []struct{ name, claims, pips, operand, want string }{
		{"entitlements of a user without an id", withoutID, "", entitledDocs, unknown},
		{"entitlements of a user with an id", withID, "", entitledDocs, allowed},
		{"permissions whose mapping key fails", withID, brokenKey, "subject.permissions", unknown},
		{"permissions whose mapping key is read", withID, goodKey, "subject.permissions", allowed},
	} {
		for _, op := range []string{"MATCH x*", "NOT MATCH x*"} {
			t.Run(tc.name+" "+op, func(t *testing.T) {
				condition := tc.operand + " " + op
				r := bulkRegistry(t, &bulkSources{answer: answerOfOperand}, 4, tc.pips, `{"policySetId": "s", "name": "s",
					"status": "ACTIVE", "tenantId": "a", "target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_OVERRIDES",
					"policies": [{"policyId": "p", "tenantId": "a", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES",
					"rules": [{"ruleId": "allow", "tenantId": "a", "target": "true", "effect": "ALLOW"},
						{"ruleId": "deny", "tenantId": "a", "target": "true", "condition": "`+condition+`", "effect": "DENY"}]}]}`)
				subject := subjectOfClaims(t, tc.claims)
				entry := readEntry(t, `{"id": "1"}`)
				for _, req := range []Request{
					{Subject: subject, Entries: []regogen.Entry{entry}},
					{Subject: subject, Entries: []regogen.Entry{entry, entry}, Bulk: true},
				} {
					for i, got := range decide(t, r, req) {
						outcome := got.Reason
						if got.Allowed {
							outcome = allowed
						} else if strings.HasPrefix(got.Reason, ReasonUnknown) {
							outcome = unknown
						}
						if outcome != tc.want {
							t.Errorf("DENY on %s, bulk = %t, item %d: %s, want %s", condition, req.Bulk, i, outcome, tc.want)
						}
					}
				}
				wantFilter := map[string]string{allowed: regogen.FilterAllow, unknown: regogen.FilterDeny}[tc.want]
				read := "read"
				got, err := r.Filter(context.Background(), FilterRequest{Subject: subject, ResourceType: "doc", Operation: &read})
				if err != nil || got.Result != wantFilter {
					t.Errorf("Filter with DENY on %s = %q (%v), want %q", condition, got.Result, err, wantFilter)
				}
			})
		}
	}
}

// A number or a boolean of a PIP compares as the same value of a resource
// attribute (ADR-0083 R12), and check/filter gives a comparison that reads no
// attribute the outcome of the check.
func TestAScalarOfAPIPComparesAsTheAttributeThatHoldsIt(t *testing.T) {
	others := []string{"resource.digits", "resource.infinity", "resource.list", "subject.strings", "subject.failed"}
	var fromPIP, fromResource []comparison
	for _, name := range slices.Sorted(maps.Keys(scalarTexts)) {
		attribute := operand{text: "resource." + name}
		for _, source := range []string{"whole", "path", "filtered"} {
			if source != "path" && name != "five" && name != "yes" {
				continue
			}
			scalar := operand{text: "subject." + source + name}
			for _, op := range unaryOperators {
				fromPIP = append(fromPIP, comparison{left: scalar, op: op})
				fromResource = append(fromResource, comparison{left: attribute, op: op})
			}
			for _, other := range others {
				for _, op := range binaryOperators {
					o := operand{text: other}
					fromPIP = append(fromPIP, comparison{scalar, op, o}, comparison{o, op, scalar})
					fromResource = append(fromResource, comparison{attribute, op, o}, comparison{o, op, attribute})
				}
			}
		}
	}
	user := subjectOfClaims(t, `{"sub": "u1", "preferred_username": "alice"}`)
	for _, place := range []struct {
		name     string
		inTarget bool
	}{{"condition", false}, {"target", true}} {
		t.Run(place.name, func(t *testing.T) {
			t.Parallel()
			got := operandOutcomes(t, &bulkSources{answer: answerOfOperand}, user, operandRow(), fromPIP, place.inTarget, false)
			want := operandOutcomes(t, &bulkSources{answer: answerOfOperand}, user, operandRow(), fromResource, place.inTarget, false)
			for i := range got {
				if got[i] != want[i] {
					t.Errorf("%s = %s, want %s as %s gives", fromPIP[i], got[i], want[i], fromResource[i])
				}
			}
		})
	}
	t.Run("filter", func(t *testing.T) {
		t.Parallel()
		var asked []comparison
		for _, c := range fromPIP {
			if !c.left.readsRow() && !c.right.readsRow() {
				asked = append(asked, c)
			}
		}
		check := operandOutcomes(t, &bulkSources{answer: answerOfOperand}, user, operandRow(), asked, false, false)
		for i, got := range operandOutcomes(t, &bulkSources{answer: answerOfOperand}, user, operandRow(), asked, false, true) {
			if (got == "F") != (check[i] == "F") {
				t.Errorf("%s = %s in check/filter, want %s as in check/resource", asked[i], got, check[i])
			}
		}
	})
}

func TestEqualityGivesOneOutcomeInBothOrdersOfItsOperands(t *testing.T) {
	texts := []string{"resource.none", "resource.text", "resource.five", "resource.list", "resource.null", "resource.empty",
		"resource.object", "subject.permissionScope.k", "subject.string", "subject.wholefive",
		"subject.odd5", "subject.oddnull", "subject.failed", entitledDocs, "subject.filteredstrings", "null"}
	var forward, backward []comparison
	for i, l := range texts {
		for _, r := range texts[i+1:] {
			for _, op := range []string{"==", "!="} {
				forward = append(forward, comparison{operand{text: l}, op, operand{text: r}})
				backward = append(backward, comparison{operand{text: r}, op, operand{text: l}})
			}
		}
	}
	user := subjectOfClaims(t, `{"sub": "u1", "preferred_username": "alice"}`)
	got, want := operandOutcomes(t, &bulkSources{answer: answerOfOperand}, user, operandRow(), forward, false, false), operandOutcomes(t, &bulkSources{answer: answerOfOperand}, user, operandRow(), backward, false, false)
	for i := range got {
		if got[i] != want[i] {
			t.Errorf("%s = %s, but %s = %s", forward[i], got[i], backward[i], want[i])
		}
	}
}
