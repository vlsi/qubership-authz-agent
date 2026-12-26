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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// The tests in this file edit one setting or one cell of the embedded table
// to each value the generator supports and check that the answer follows the
// edit, so a generator that ignores a setting, or reads a constant in its
// place, fails here.

// editedTableAll is [editedTable] with several replacements, applied in
// order; each from must be in the table as the earlier replacements leave it.
func editedTableAll(t *testing.T, fromTo ...string) *spectables.Table {
	t.Helper()
	text := agentTables
	for i := 0; i+1 < len(fromTo); i += 2 {
		if !bytes.Contains(text, []byte(fromTo[i])) {
			t.Fatalf("the edited table has no text %s", fromTo[i])
		}
		text = bytes.ReplaceAll(text, []byte(fromTo[i]), []byte(fromTo[i+1]))
	}
	tab, err := spectables.Load(bytes.NewReader(text))
	if err != nil {
		t.Fatalf("Load(edited table): %v", err)
	}
	return tab
}

// embeddedTable is [table] for a table of functions of *testing.T.
func embeddedTable(t *testing.T) *spectables.Table { return table(t) }

// loadSets loads the policySets document sets of tenant t1 with no PIPs.
func loadSets(t *testing.T, sets string) *policyir.Tree {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+sets+`]}`), []byte(`{"pips": []}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	tree, ok := exp.Trees["t1"]
	if !ok {
		t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	return tree
}

// absentAlgorithmTrees are trees with one node whose combiningAlgorithm
// member is alg, such as `"combiningAlgorithm": "  ",`, or nothing where alg is
// empty. Each tree holds one DENY rule that does not apply, under that node.
func absentAlgorithmTrees(alg string) []struct {
	name, sets string
	scope      *Scope
} {
	const notApplying = `{"ruleId": "r1", "target": "true", "condition": "resource.a == 'x'", "effect": "DENY",
		"tenantId": "t1"}`
	return []struct {
		name, sets string
		scope      *Scope
	}{
		{"a policy", `{"policySetId": "s1", "status": "ACTIVE", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES",
			"tenantId": "t1", "policies": [{"policyId": "p1", "target": "true", ` + alg + `
			"tenantId": "t1", "rules": [` + notApplying + `]}]}`, nil},
		{"a top-level set", `{"policySetId": "s1", "status": "ACTIVE", "target": "true", ` + alg + `
			"tenantId": "t1", "policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES",
			"tenantId": "t1", "rules": [` + notApplying + `]}]}`, nil},
		{"a nested set under an iterate", `{"policySetId": "s1", "status": "ACTIVE", "target": "true",
			"combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1",
			"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "PERMIT_OVERRIDES"},
			"policySets": [{"policySetId": "s2", "status": "ACTIVE", "target": "true", ` + alg + `
			"tenantId": "t1", "policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES",
			"tenantId": "t1", "rules": [` + notApplying + `]}]}], "policies": []}`,
			&Scope{Passes: []map[string]Resolved{{}}}},
	}
}

// The tables of [TestANodeWithoutAnAlgorithmTakesTheTablesAbsentAlgorithm]:
// the embedded one, whose absent_algorithm is DENY_UNLESS_PERMIT, and one
// edited to PERMIT_UNLESS_DENY.
var absentAlgorithmTables = []struct {
	name string
	tab  func(t *testing.T) *spectables.Table
}{
	{"DENY_UNLESS_PERMIT", embeddedTable},
	{"PERMIT_UNLESS_DENY", func(t *testing.T) *spectables.Table {
		return editedTable(t, `"absent_algorithm": "DENY_UNLESS_PERMIT"`, `"absent_algorithm": "PERMIT_UNLESS_DENY"`)
	}},
}

// A set or policy that leaves out its combining algorithm combines its
// children by the table's absent_algorithm, wherever it stands, so the node
// denies under DENY_UNLESS_PERMIT and permits under PERMIT_UNLESS_DENY.
func TestANodeWithoutAnAlgorithmTakesTheTablesAbsentAlgorithm(t *testing.T) {
	want := map[string]bool{"DENY_UNLESS_PERMIT": false, "PERMIT_UNLESS_DENY": true}
	for _, tr := range absentAlgorithmTrees("") {
		for _, tb := range absentAlgorithmTables {
			t.Run(tr.name+"/"+tb.name, func(t *testing.T) {
				failure := ""
				m, err := Generate(loadSets(t, tr.sets), tb.tab(t), DefaultOptions())
				if err != nil {
					failure = fmt.Sprintf("Generate: %v", err)
				} else {
					req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Scope: tr.scope,
						Values: map[string]Resolved{keyA: resolved(t, "VALUE", `"y"`)}}
					if got := evalModule(t, m, req); got != want[tb.name] {
						failure = fmt.Sprintf("allow(read) = %v with absent_algorithm %s, want %v", got, tb.name, want[tb.name])
					}
				}
				reportFailure(t, t.Name(), failure)
			})
		}
	}
}

// A set or policy whose combiningAlgorithm is blank is isolated, so it
// denies whatever the table's absent_algorithm, where the same node without
// the field permits under PERMIT_UNLESS_DENY.
func TestANodeWithABlankAlgorithmDeniesWhateverTheTablesAbsentAlgorithm(t *testing.T) {
	for _, tr := range absentAlgorithmTrees(`"combiningAlgorithm": "  ",`) {
		for _, tb := range absentAlgorithmTables {
			t.Run(tr.name+"/"+tb.name, func(t *testing.T) {
				m, err := Generate(loadSets(t, tr.sets), tb.tab(t), DefaultOptions())
				if err != nil {
					t.Fatalf("Generate: %v", err)
				}
				req := Request{Body: Body{Operation: "read", ResourceType: "doc"}, Scope: tr.scope,
					Values: map[string]Resolved{keyA: resolved(t, "VALUE", `"y"`)}}
				if got := evalModule(t, m, req); got {
					t.Errorf("allow(read) = %v with absent_algorithm %s, want false", got, tb.name)
				}
			})
		}
	}
}

// Each row of the table's algorithms gives a node the outcome its children
// combine to. For every algorithm and every combination of its children's
// outcomes (permit, deny, both, none), the table's row entry is edited to each
// node outcome, and the policy of that algorithm then permits only where the
// edited entry is permit. The set above the policy passes permit and deny on
// and has another algorithm, so the edit changes the policy alone.
func TestEachAlgorithmEntryDecidesItsNode(t *testing.T) {
	t.Parallel()
	rules := map[string]string{
		"permit": `{"ruleId": "r1", "target": "true", "effect": "ALLOW", "tenantId": "t1"}`,
		"deny":   `{"ruleId": "r1", "target": "true", "effect": "DENY", "tenantId": "t1"}`,
		"both": `{"ruleId": "r1", "target": "true", "effect": "ALLOW", "tenantId": "t1"},
			{"ruleId": "r2", "target": "true", "effect": "DENY", "tenantId": "t1"}`,
		"none": `{"ruleId": "r1", "target": "operation == 'write'", "effect": "ALLOW", "tenantId": "t1"}`,
	}
	rows := map[string]string{
		"DENY_OVERRIDES":     `{"permit": "permit", "deny": "deny", "both": "deny", "none": "na"}`,
		"DENY_UNLESS_PERMIT": `{"permit": "permit", "deny": "deny", "both": "permit", "none": "deny"}`,
		"PERMIT_OVERRIDES":   `{"permit": "permit", "deny": "deny", "both": "permit", "none": "na"}`,
		"PERMIT_UNLESS_DENY": `{"permit": "permit", "deny": "deny", "both": "deny", "none": "permit"}`,
	}
	for _, alg := range []string{"DENY_OVERRIDES", "DENY_UNLESS_PERMIT", "PERMIT_OVERRIDES", "PERMIT_UNLESS_DENY"} {
		// the set's algorithm passes permit as permit and deny or na as not
		// permit, and its row is not the one edited
		setAlg := "PERMIT_OVERRIDES"
		if alg == setAlg {
			setAlg = "DENY_OVERRIDES"
		}
		for _, children := range []string{"permit", "deny", "both", "none"} {
			sets := fmt.Sprintf(`{"policySetId": "s1", "status": "ACTIVE", "target": "true", "combiningAlgorithm": %q,
				"tenantId": "t1", "policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": %q,
				"tenantId": "t1", "rules": [%s]}]}`, setAlg, alg, rules[children])
			for _, outcome := range []string{"permit", "deny", "na"} {
				t.Run(alg+"/"+children+"/"+outcome, func(t *testing.T) {
					row := rows[alg]
					edited := strings.Replace(row, `"`+children+`": "`+entryOf(t, row, children)+`"`,
						`"`+children+`": "`+outcome+`"`, 1)
					tab := table(t)
					if edited != row {
						tab = editedTable(t, `"`+alg+`": `+row, `"`+alg+`": `+edited)
					}
					failure := ""
					m, err := Generate(loadSets(t, sets), tab, DefaultOptions())
					if err != nil {
						failure = fmt.Sprintf("Generate: %v", err)
					} else if got, want := evalModule(t, m, Request{Body: Body{Operation: "read", ResourceType: "doc"}}),
						outcome == "permit"; got != want {
						failure = fmt.Sprintf("allow(read) = %v with %s %s edited to %s, want %v", got, alg, children,
							outcome, want)
					}
					reportFailure(t, t.Name(), failure)
				})
			}
		}
	}
}

// entryOf returns the value of key in the one-line JSON object row.
func entryOf(t *testing.T, row, key string) string {
	t.Helper()
	_, rest, ok := strings.Cut(row, `"`+key+`": "`)
	if !ok {
		t.Fatalf("row %s has no key %s", row, key)
	}
	v, _, _ := strings.Cut(rest, `"`)
	return v
}

// A rule whose effect is not ALLOW or DENY counts as the table's effects say,
// and a rule without an effect counts as the table's absent_effect says.
func TestAnEffectCountsAsTheTablesEffects(t *testing.T) {
	rule := func(effect string) string {
		if effect != "" {
			effect = `"effect": "` + effect + `", `
		}
		return `{"policySetId": "s1", "status": "ACTIVE", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "t1", "policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
			"tenantId": "t1", "rules": [{"ruleId": "r1", "target": "true", ` + effect + `"tenantId": "t1"}]}]}`
	}
	for _, tc := range []struct {
		name, effect string
		tab          func(t *testing.T) *spectables.Table
		want         bool
	}{
		{"NOT_APPLICABLE as na", "NOT_APPLICABLE", embeddedTable, false},
		{"NOT_APPLICABLE as permit", "NOT_APPLICABLE", func(t *testing.T) *spectables.Table {
			return editedTable(t, `"NOT_APPLICABLE": "na"`, `"NOT_APPLICABLE": "permit"`)
		}, true},
		{"no effect as other, other as na", "", embeddedTable, false},
		{"no effect as other, other as permit", "", func(t *testing.T) *spectables.Table {
			return editedTable(t, `"other": "na"}, "absent_effect"`, `"other": "permit"}, "absent_effect"`)
		}, true},
		{"no effect as ALLOW", "", func(t *testing.T) *spectables.Table {
			return editedTable(t, `"absent_effect": "other"`, `"absent_effect": "ALLOW"`)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failure := ""
			m, err := Generate(loadSets(t, rule(tc.effect)), tc.tab(t), DefaultOptions())
			if err != nil {
				failure = fmt.Sprintf("Generate: %v", err)
			} else if got := evalModule(t, m, Request{Body: Body{Operation: "read", ResourceType: "doc"}}); got != tc.want {
				failure = fmt.Sprintf("allow(read) of a rule with effect %q = %v, want %v", tc.effect, got, tc.want)
			}
			reportFailure(t, t.Name(), failure)
		})
	}
}

// The setting right_list_scalar_ops is the outcome of a comparison with a
// list of two or more values on the right, and a shorter list compares by
// value whatever the setting: the string "[x]" equals the list of x by its
// text. ERR comes with the cells that name the rule listing ERR among their
// outcomes, as a table exported with that setting has them.
func TestRightListScalarOpsIsTheOutcomeOfALongListOnTheRight(t *testing.T) {
	const setting = `"right_list_scalar_ops": "ABORT"`
	tables := map[string]func(t *testing.T) *spectables.Table{
		"ABORT": embeddedTable,
		"T": func(t *testing.T) *spectables.Table {
			return editedTable(t, setting, `"right_list_scalar_ops": "T"`)
		},
		"ERR": func(t *testing.T) *spectables.Table {
			return editedTableAll(t, append([]string{setting, `"right_list_scalar_ops": "ERR"`},
				outcomesWithErr(t, spectables.RuleRightListScalarOps)...)...)
		},
	}
	for _, tc := range []struct {
		setting, a, roles, want string
	}{
		{"ABORT", `"x"`, `["x", "y"]`, "F"},
		{"T", `"x"`, `["x", "y"]`, "T"},
		{"ERR", `"x"`, `["x", "y"]`, "U"},
		{"ABORT", `"[x]"`, `["x"]`, "T"},
		{"T", `"[x]"`, `["x"]`, "T"},
		{"ERR", `"[x]"`, `["x"]`, "T"},
	} {
		t.Run(tc.setting+"/roles "+tc.roles, func(t *testing.T) {
			tab := tables[tc.setting](t)
			values := map[string]Resolved{keyA: resolved(t, "VALUE", tc.a),
				`["subj","roles"]`: resolved(t, "VALUE", tc.roles)}
			outcome := func(algorithm, effect string) (bool, error) {
				m, err := Generate(tenantWithSet(t, algorithm, effect, "resource.a == subject.roles"), tab, DefaultOptions())
				if err != nil {
					return false, err
				}
				return evalModule(t, m, Request{Body: Body{Operation: "read", ResourceType: "doc"}, Values: values}), nil
			}
			failure := ""
			onT, errT := outcome("DENY_UNLESS_PERMIT", "ALLOW")
			onF, errF := outcome("PERMIT_UNLESS_DENY", "DENY")
			got := map[[2]bool]string{{true, false}: "T", {false, true}: "F", {false, false}: "U",
				{true, true}: "both T and F"}[[2]bool{onT, onF}]
			switch {
			case errors.Join(errT, errF) != nil:
				failure = fmt.Sprintf("Generate: %v", errors.Join(errT, errF))
			case got != tc.want:
				failure = fmt.Sprintf("resource.a == subject.roles with a = %s, roles = %s under %s: %s, want %s",
					tc.a, tc.roles, tc.setting, got, tc.want)
			}
			reportFailure(t, t.Name(), failure)
		})
	}
}

// outcomesWithErr returns the replacements that add ERR to the outcomes of
// every code of the embedded table whose value rules include rule and whose
// outcomes do not hold ERR yet, for [editedTableAll].
func outcomesWithErr(t *testing.T, rule spectables.ValueRule) []string {
	t.Helper()
	var doc struct {
		Codes map[string]struct {
			Outcome   string                 `json:"outcome"`
			Outcomes  []string               `json:"outcomes"`
			ValueRule []spectables.ValueRule `json:"value_rule"`
		} `json:"codes"`
	}
	if err := json.Unmarshal(agentTables, &doc); err != nil {
		t.Fatalf("json.Unmarshal(agentTables): %v", err)
	}
	var out []string
	for code, c := range doc.Codes {
		if !slices.Contains(c.ValueRule, rule) || slices.Contains(c.Outcomes, "ERR") {
			continue
		}
		quoted := func(xs []string) string { return `"` + strings.Join(xs, `", "`) + `"` }
		prefix := fmt.Sprintf(`"%s": {"outcome": %q, "outcomes": [`, code, c.Outcome)
		out = append(out, prefix+quoted(c.Outcomes)+"]", prefix+quoted(append(slices.Clone(c.Outcomes), "ERR"))+"]")
	}
	if len(out) == 0 {
		t.Fatalf("no code of the embedded table has the value rule %s without ERR", rule)
	}
	return out
}

// string_list_split SPLIT reads the items of a literal list as the text
// between the commas, spaces kept, while SPLIT_TRIM trims each; so with
// resource.a = "y", "resource.a IN 'x', 'y'" holds under SPLIT_TRIM only.
func TestStringListSplitDecidesTheItemsOfALiteralList(t *testing.T) {
	for _, tc := range []struct {
		setting string
		want    bool
	}{{"SPLIT_TRIM", true}, {"SPLIT", false}, {"ELEMENTS", true}} {
		t.Run(tc.setting, func(t *testing.T) {
			tab := editedTable(t, `"string_list_split": "SPLIT_TRIM"`, `"string_list_split": "`+tc.setting+`"`)
			failure := ""
			if got := decideWith(t, tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a IN 'x', 'y'"), tab,
				DefaultOptions(), map[string]Resolved{keyA: resolved(t, "VALUE", `"y"`)}); got != tc.want {
				failure = fmt.Sprintf("allow(resource.a = y IN 'x', 'y') under %s = %v, want %v", tc.setting, got, tc.want)
			}
			reportFailure(t, t.Name(), failure)
		})
	}
}

// A setting of the table that holds a value the generator does not know is a
// defect of the table, so generation of a tree that reads the setting fails
// with an error that is not a rejection of the tenant.
func TestAnUnknownValueOfASettingFailsGeneration(t *testing.T) {
	for _, tc := range []struct {
		setting, value, cond string
	}{
		{"right_list_scalar_ops", "ABORT", "resource.a == subject.roles"},
		{"trailing_dot_path", "ERROR", "resource.a. == 'w'"},
		{"string_list_split", "SPLIT_TRIM", "resource.a IN 'x', 'y'"},
		{"idiom_list_item_trim", "java_trim", "resource.a IN 'x', 'y'"},
	} {
		t.Run(tc.setting, func(t *testing.T) {
			tab := editedTable(t, `"`+tc.setting+`": "`+tc.value+`"`, `"`+tc.setting+`": "MAYBE"`)
			_, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", tc.cond), tab, DefaultOptions())
			var rej *RejectedError
			failure := ""
			if err == nil || errors.As(err, &rej) || !strings.Contains(err.Error(), tc.setting) {
				failure = fmt.Sprintf("Generate(%s) with %s MAYBE: err = %v, want an error naming the setting that "+
					"is not a *RejectedError", tc.cond, tc.setting, err)
			}
			reportFailure(t, t.Name(), failure)
		})
	}
}

// A cell the specification answers unsupported or bad_request refuses the
// rule that reaches it with a rejection of form FormSpecification. The cell
// edited is EQ of a string resource attribute and a string literal in every
// context.
func TestACellTheSpecificationRefusesRejectsTheRule(t *testing.T) {
	const cell = `"EQ res:path lit:str a a d d d a A F F E"`
	for _, tc := range []struct {
		name string
		tab  func(t *testing.T) *spectables.Table
	}{
		{"unsupported", func(t *testing.T) *spectables.Table {
			return editedTable(t, cell, `"EQ res:path lit:str X a d d d a A F F E"`)
		}},
		{"bad_request", func(t *testing.T) *spectables.Table {
			return editedTableAll(t, `"X": {"outcome": "unsupported"}`,
				`"X": {"outcome": "unsupported"}, "Y": {"outcome": "bad_request"}`,
				cell, `"EQ res:path lit:str Y a d d d a A F F E"`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.a == 'x'"), tc.tab(t),
				DefaultOptions())
			var rej *RejectedError
			failure := ""
			switch {
			case !errors.As(err, &rej):
				failure = fmt.Sprintf("Generate(resource.a == 'x') with the cell %s: err = %v, want a *RejectedError",
					tc.name, err)
			case len(rej.Rejections) != 1 || rej.Rejections[0].Form != FormSpecification:
				failure = fmt.Sprintf("rejections = %+v, want one of form %s", rej.Rejections, FormSpecification)
			}
			reportFailure(t, t.Name(), failure)
		})
	}
}
