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
	"fmt"
	"reflect"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// conditionOutcome is what the condition cond gives over the resource of
// body, read from two trees: one DENY_UNLESS_PERMIT set whose ALLOW rule
// allows on T only, and one PERMIT_UNLESS_DENY set whose DENY rule allows on F
// only. It is "T", "F", or "U" (neither), or the text of the error that stops
// generation or projection.
func conditionOutcome(t *testing.T, cond, body string) string {
	t.Helper()
	b, err := ReadBody([]byte(`{"operation": "read", "type": "doc", "resource": ` + body + `}`))
	if err != nil {
		t.Fatalf("ReadBody(%s): %v", body, err)
	}
	allow := func(algorithm, effect string) (bool, error) {
		m, err := Generate(tenantWithSet(t, algorithm, effect, cond), table(t), DefaultOptions())
		if err != nil {
			return false, fmt.Errorf("Generate: %w", err)
		}
		req := Request{Body: b, Values: map[string]Resolved{}}
		m.Resolve(b, req.Values)
		if _, err := Project(m, req); err != nil {
			return false, fmt.Errorf("Project: %w", err)
		}
		return evalModule(t, m, req), nil
	}
	onT, err := allow("DENY_UNLESS_PERMIT", "ALLOW")
	if err != nil {
		return err.Error()
	}
	onF, err := allow("PERMIT_UNLESS_DENY", "DENY")
	if err != nil {
		return err.Error()
	}
	switch {
	case onT && onF:
		return "both T and F"
	case onT:
		return "T"
	case onF:
		return "F"
	}
	return "U"
}

// nullBodies are resources with and without a member named null, as JSON
// objects; a test that renames the member writes nul for null.
var nullBodies = []struct{ name, body string }{
	{"y null, no member null", `{"y": null}`},
	{"y null, member null null", `{"y": null, "null": null}`},
	{"y and member null x", `{"y": "x", "null": "x"}`},
	{"y x, no member null", `{"y": "x"}`},
	{"y a list, member null x", `{"y": ["x", "z"], "null": "x"}`},
}

// The operand resource.null is the path .null like any other path: over a
// resource whose member null is renamed nul, resource.nul answers what
// resource.null answers over the original, for every operator, on either
// side, and whether or not the member is there. Only the bare word null is
// the null literal.
func TestResourceNullAnswersAsAnOrdinaryPath(t *testing.T) {
	type form struct{ name, cond string }
	var forms []form
	for _, op := range policyir.Operators() {
		spelled := operatorSpelling(op)
		switch {
		case op == policyir.OpMatch || op == policyir.OpNotMatch:
			// the right of MATCH is pattern text, not an operand
			forms = append(forms, form{"left " + spelled, "resource.null " + spelled + " x*"})
		case op.Unary():
			forms = append(forms, form{"left " + spelled, "resource.null " + spelled})
		default:
			forms = append(forms, form{"right " + spelled, "resource.y " + spelled + " resource.null"},
				form{"left " + spelled, "resource.null " + spelled + " resource.y"})
		}
	}
	for _, f := range forms {
		for _, b := range nullBodies {
			t.Run(f.name+"/"+b.name, func(t *testing.T) {
				renamedCond := strings.ReplaceAll(f.cond, "resource.null", "resource.nul")
				renamedBody := strings.ReplaceAll(b.body, `"null":`, `"nul":`)
				got := conditionOutcome(t, f.cond, b.body)
				want := conditionOutcome(t, renamedCond, renamedBody)
				failure := ""
				if got != want {
					failure = fmt.Sprintf("%s over %s gives %s, but %s over %s gives %s", f.cond, b.body, got,
						renamedCond, renamedBody, want)
				}
				reportFailure(t, t.Name(), failure)
			})
		}
	}
}

// The agent profile of the specification gives these outcomes, keeping the
// path resource.null apart from the literal null, which reads the member
// null of the resource where it has one. A comparison with resource.null is
// false where the resource has no such member (ADR-0083 R14).
func TestResourceNullAndTheNullLiteralAnswerAsTheSpecification(t *testing.T) {
	for _, tc := range []struct {
		cond, body, want string
	}{
		{"resource.y != resource.null", `{"y": null}`, "F"},
		{"resource.y NOT IN resource.null", `{"y": null}`, "F"},
		{"resource.y IS NOT SUBSET resource.null", `{"y": null}`, "F"},
		{"resource.y != null", `{"y": null}`, "F"},
		{"resource.y NOT IN null", `{"y": null}`, "F"},
		{"resource.y != resource.null", `{"y": null, "null": null}`, "T"},
		{"resource.y != null", `{"y": null, "null": null}`, "F"},
		{"resource.y NOT CONTAINS resource.null", `{"y": null, "null": null}`, "T"},
		{"resource.y NOT CONTAINS null", `{"y": null, "null": null}`, "F"},
		{"resource.y CONTAINS resource.null", `{"y": null}`, "F"},
		{"resource.y == null", `{"y": "x", "null": "x"}`, "T"},
		{"resource.y != null", `{"y": "x", "null": []}`, "F"},
		{"null != resource.y", `{"y": "x", "null": []}`, "F"},
		{"resource.y NOT IN null", `{"y": "x", "null": []}`, "F"},
		{"null NOT IN resource.y", `{"y": "x", "null": []}`, "F"},
		{"null != 5", `{"null": []}`, "F"},
		{"null NOT CONTAINS 'v'", `{"null": []}`, "F"},
		{"null IS NULL", `{"null": []}`, "T"},
		{"null IS EMPTY", `{"null": []}`, "T"},
		{"null IS NOT EMPTY", `{"null": []}`, "F"},
		{"null IS EMPTY", `{"null": null}`, "F"},
		{"null IS NOT EMPTY", `{"null": null}`, "T"},
		{"null IS EMPTY", `{}`, "F"},
		{"null IS NOT EMPTY", `{}`, "F"},
		{"resource.y != resource.null", `{"y": "x", "null": []}`, "T"},
		{"resource.y NOT IN resource.null", `{"y": "x", "null": []}`, "T"},
		{"resource.y == resource.null", `{"y": "x", "null": "x"}`, "T"},
	} {
		name := tc.cond + " over " + strings.NewReplacer(`"`, "", ":", "").Replace(tc.body)
		t.Run(name, func(t *testing.T) {
			failure := ""
			if got := conditionOutcome(t, tc.cond, tc.body); got != tc.want {
				failure = fmt.Sprintf("%s over %s gives %s, want %s", tc.cond, tc.body, got, tc.want)
			}
			reportFailure(t, t.Name(), failure)
		})
	}
}

// The parser reads resource.null as a path and null as the literal, so the
// two spellings give conditions that are not equal, on either side.
func TestTheParserKeepsResourceNullApartFromTheNullLiteral(t *testing.T) {
	for _, tc := range []struct{ path, literal string }{
		{"resource.y != resource.null", "resource.y != null"},
		{"resource.null == 'x'", "null == 'x'"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			path, err := policyir.ParseCondition(tc.path, policyir.PlaceRuleCondition, "")
			if err != nil {
				t.Fatalf("ParseCondition(%q): %v", tc.path, err)
			}
			literal, err := policyir.ParseCondition(tc.literal, policyir.PlaceRuleCondition, "")
			if err != nil {
				t.Fatalf("ParseCondition(%q): %v", tc.literal, err)
			}
			failure := ""
			if reflect.DeepEqual(path, literal) {
				failure = fmt.Sprintf("ParseCondition(%q) equals ParseCondition(%q): %+v", tc.path, tc.literal, path)
			}
			reportFailure(t, t.Name(), failure)
		})
	}
}
