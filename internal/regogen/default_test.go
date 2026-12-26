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
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
)

func TestARefusedDefaultDoesNotRefuseTheRequest(t *testing.T) {
	long := strings.Repeat("x", 65537)
	for _, decl := range []string{`"pipType":"HEADER","header":"X-H"`, `"pipType":"TOKEN","claim":"h"`} {
		t.Run(decl, func(t *testing.T) {
			pip := fmt.Sprintf(`{"name":"subject.h",%s,"defaultValue":%q}`, decl, long)
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.h == 'yes'", pip), table(t), agentOptions())
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Failures) != 1 || m.Failures[0].PIP.String() != "subject.h" || !strings.Contains(m.Failures[0].Reason.String(), "defaultValue") {
				t.Errorf("load failures = %+v, want one for subject.h defaultValue", m.Failures)
			}
			project := func(value string) (*Input, error) {
				req := Request{Body: Body{ResourceType: "doc", Operation: "read"}}
				if value != "" {
					req.Claims = mustDecode(t, fmt.Sprintf(`{"h":%q}`, value)).(*jsonvalue.Object)
					req.Headers = map[string]string{"x-h": value}
				}
				m.ResolveSubject(&req)
				return Project(m, req)
			}
			for _, tc := range []struct{ value, want string }{{"", "unknown"}, {"yes", "permit"}, {"no", "deny"}} {
				in, err := project(tc.value)
				if err != nil {
					t.Errorf("Project(%q) = %v, want a decision", tc.value, err)
					continue
				}
				if got := evalInput(t, m, in, "decision"); got != tc.want {
					t.Errorf("decision(%q) = %v, want %s", tc.value, got, tc.want)
				}
			}
			if _, err := project(long); !errors.Is(err, errTextTooLong) {
				t.Errorf("explicit oversized value = %v, want errTextTooLong", err)
			}
		})
	}
}

func TestTheLoadChecksTheListAndLookupLimitsOfADefault(t *testing.T) {
	items := make([]string, 10001)
	for i := range items {
		items[i] = fmt.Sprint(i)
	}
	numbers := make([]string, 16)
	for i := range numbers {
		numbers[i] = fmt.Sprintf("0e%d", i)
	}
	for _, tc := range []struct {
		name   string
		values []string
		failed bool
	}{
		{"10000 items", items[:10000], false}, {"10001 items", items, true}, {"15 spellings", numbers[:15], false}, {"16 spellings", numbers, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pip := fmt.Sprintf(`{"name":"subject.h","pipType":"HEADER","header":"X-H","defaultValue":%q}`, strings.Join(tc.values, ","))
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.h IS SUBSET resource.a", pip), table(t), agentOptions())
			if err != nil {
				t.Fatal(err)
			}
			if got := len(m.Failures) > 0; got != tc.failed {
				t.Errorf("defaultValue failures = %+v, want failure %t", m.Failures, tc.failed)
			}
		})
	}
}

func TestTheFaultOfADefaultNamesTheLimitItIsOverAndTheRemedy(t *testing.T) {
	numbered := func(n int, format string) string {
		items := make([]string, n)
		for i := range items {
			items[i] = fmt.Sprintf(format, i)
		}
		return strings.Join(items, ",")
	}
	const shorten = "; the limit bounds the memory that comparing a value takes. Shorten the defaultValue, or supply the value in the request."
	for _, tc := range []struct{ name, value, want string }{
		{"a list too big to look up", numbered(16, "0e%d"), `defaultValue holds a list whose elements are equal and written differently, ` +
			`such as the numbers "1" and "1.0" written as strings, so looking a value up among them would take more than 16 steps. ` +
			`Write equal elements of the defaultValue the same way, or supply the value in the request.`},
		{"too many elements", numbered(10001, "%d"), "defaultValue holds more than 10000 elements, " +
			"counting the elements of nested lists and the members of objects" + shorten},
		{"a string too long", strings.Repeat("x", 65537),
			"defaultValue holds a string, a member key, or a number of more than 65536 bytes" + shorten},
		{"too much text in all", numbered(17, strings.Repeat("x", 65000)+"%d"),
			"defaultValue holds more than 1 MiB (1048576 bytes) of strings, member keys, and numbers in all" + shorten},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pip := fmt.Sprintf(`{"name":"subject.h","pipType":"HEADER","header":"X-H","defaultValue":%q}`, tc.value)
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.h IS SUBSET resource.a", pip), table(t), agentOptions())
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Failures) != 1 || m.Failures[0].Reason.String() != tc.want {
				t.Errorf("failures = %v, want one with the reason %q", m.Failures, tc.want)
			}
		})
	}
}

func TestALookupLimitOnADefaultDependsOnTheComparison(t *testing.T) {
	numbers := make([]string, maxLookup)
	for i := range numbers {
		numbers[i] = fmt.Sprintf("0e%d", i)
	}
	for _, decl := range []string{`"pipType":"HEADER","header":"X-H"`, `"pipType":"TOKEN","claim":"h"`} {
		pip := fmt.Sprintf(`{"name":"subject.h",%s,"defaultValue":%q}`, decl, strings.Join(numbers, ","))
		for _, tc := range []struct {
			condition, want string
			faults          int
		}{
			{"subject.h IS NOT EMPTY", "permit", 0},
			{"subject.h IS SUBSET resource.a", "unknown", 1},
		} {
			m, err := Generate(tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", tc.condition, pip), table(t), agentOptions())
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Failures) != tc.faults {
				t.Errorf("%s %s: failures %+v, want %d", decl, tc.condition, m.Failures, tc.faults)
			}
			req := Request{Body: Body{ResourceType: "doc", Operation: "read"}, Values: map[string]Resolved{keyA: resolved(t, "VALUE", `["x"]`)}}
			m.ResolveSubject(&req)
			in, err := Project(m, req)
			if err != nil {
				t.Fatal(err)
			}
			if got := evalInput(t, m, in, "decision"); got != tc.want {
				t.Errorf("%s %s: decision %v, want %s", decl, tc.condition, got, tc.want)
			}
		}
	}
}

func TestBulkRefusesTheDefaultOnlyForItemsThatNeedItsIndex(t *testing.T) {
	items := make([]string, maxLookup)
	for i := range items {
		items[i] = fmt.Sprintf("0e%d", i)
	}
	for _, decl := range []string{`"pipType":"TOKEN","claim":"t"`, `"pipType":"HEADER","header":"X-T"`} {
		pip := fmt.Sprintf(`{"name":"subject.t",%s,"defaultValue":%q}`, decl, strings.Join(items, ","))
		tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.t IS NOT EMPTY", pip)
		other := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.t IS SUBSET resource.a", pip).Sets[0]
		other.ID = "s2"
		other.Target = nil
		other.Policies[0].ID = "p2"
		other.Policies[0].Rules[0].ID = "r2"
		tree.Sets[0].Policies[0].Rules[0].Target = nil
		tree.Sets = append(tree.Sets, other)
		m, err := Generate(tree, table(t), agentOptions())
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Failures) != 1 || !strings.Contains(m.Failures[0].Reason.String(), "defaultValue") {
			t.Errorf("%s: failures = %+v, want one defaultValue fault", decl, m.Failures)
		}
		for _, ops := range [][]string{{"read"}, {"write"}, {"write", "write"}, {"read", "write"}, {"write", "read"}} {
			var bodies []Body
			for _, op := range ops {
				bodies = append(bodies, Body{ResourceType: "doc", Operation: op, HasResource: true, Resource: mustDecode(t, `{"a":["x"]}`)})
			}
			mm := m.ForEntries(entriesOf(bodies...))
			req := Request{}
			mm.ResolveSubject(&req)
			bulk, err := NewBulk(mm, req)
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range bodies {
				in, err := bulk.Item(b)
				if err != nil {
					t.Fatal(err)
				}
				want := "permit"
				if b.Operation == "read" {
					want = "unknown"
				}
				if got := evalInput(t, mm, in, "decision"); got != want {
					t.Errorf("%s %v: %s = %v, want %s", decl, ops, b.Operation, got, want)
				}
			}
		}
	}
}
