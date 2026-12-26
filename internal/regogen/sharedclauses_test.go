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
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

func TestTheClausesOfAPolicyDoNotGrowWithThePointsOfItsComparison(t *testing.T) {
	t.Parallel()
	regular := func(ruleTarget string) func(i int, condition string) string {
		return func(i int, condition string) string {
			return inappSet(fmt.Sprintf("s%03d", i), fmt.Sprintf("resourceType == 't%d'", i), inappDO,
				inappPolicy(fmt.Sprintf("p%03d", i), "true", inappDUP, inappRule(fmt.Sprintf("r%03d", i), ruleTarget, condition, "ALLOW")))
		}
	}
	for _, form := range []struct {
		name string
		set  func(i int, condition string) string
	}{
		{"a rule without a target", regular("true")},
		{"a rule with a target", regular("resource.a == 'q'")},
		{"a simplified policy", func(i int, condition string) string {
			return fmt.Sprintf(`{"policySetId": "s%03d", "name": "s", "status": "ACTIVE", "type": "SIMPLIFIED", "tenantId": "t1",
				"target": %q, "combiningAlgorithm": %q, "policies": [%s]}`, i, policyir.SimplifiedSetTarget(fmt.Sprintf("t%d", i)), inappDUP,
				inappPolicy(fmt.Sprintf("p%03d", i), "operation == 'read'", inappDUP,
					inappRule(fmt.Sprintf("r%03d", i), policyir.SimplifiedRuleTarget([]string{fmt.Sprintf("role%d", i)}), condition, "ALLOW")))
		}},
	} {
		// perPolicy is how many clauses a policy adds to the modules of allow
		// and of the decision, once 20 other policies hold its condition.
		perPolicy := func(t *testing.T, condition string) (allow, decision int) {
			t.Helper()
			stats := func(n int) Stats {
				sets := make([]string, n)
				for i := range sets {
					sets[i] = form.set(i, condition)
				}
				e, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(sets, ",\n")+`]}`), []byte(inappPIPs))
				if err != nil {
					t.Fatal(err)
				}
				m, err := Generate(e.Trees["t1"], table(t), agentOptions())
				if err != nil {
					t.Fatal(err)
				}
				return m.Stats
			}
			few, many := stats(20), stats(40)
			return (many.Clauses - few.Clauses) / 20, (many.DecisionClauses - few.DecisionClauses) / 20
		}
		for _, condition := range []string{
			"resource.b == resource.c",
			"resource.b != resource.c",
			"resource.b[0] == resource.c",
			"resource.b CONTAINS ANY resource.c",
			"resource.b IS SUBSET resource.c",
			"resource.b == resource.c AND resource.d == resource.e",
			"resource.b == resource.c OR resource.d == resource.e",
		} {
			t.Run(form.name+"/"+condition, func(t *testing.T) {
				maxAllow, maxDecision := perPolicy(t, "resource.b == 'x'")
				allow, decision := perPolicy(t, condition)
				if allow > maxAllow || decision > maxDecision {
					t.Errorf("a policy adds %d clauses to allow and %d to the decision, want at most %d and %d, as one with resource.b == 'x' adds",
						allow, decision, maxAllow, maxDecision)
				}
			})
		}
	}
}
