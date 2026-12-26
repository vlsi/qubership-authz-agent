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
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
)

func TestOnlyValuesOfApplicableRulesCanFailARequest(t *testing.T) {
	for _, path := range []string{"resource.b", "resource.b[0]"} {
		for _, cond := range []string{"true OR " + path + " == 'z'", path + " == 'z' OR true"} {
			t.Run(cond, func(t *testing.T) {
				m, err := Generate(tenantWithSet(t, "PERMIT_UNLESS_DENY", "DENY", cond), table(t), DefaultOptions())
				if err != nil {
					t.Fatal(err)
				}
				b, err := ReadBody([]byte(`{"resource":{"b":[` + nestedElements(2500, "x") + `]}}`))
				if err != nil {
					t.Fatal(err)
				}
				bulk, err := NewBulk(m, Request{})
				if err != nil {
					t.Fatal(err)
				}
				for _, tc := range []struct {
					typ, op string
					want    error
				}{
					{"user", "read", nil}, {"doc", "write", nil}, {"DOC", "READ", errTooManyElements},
				} {
					b.ResourceType, b.Operation = tc.typ, tc.op
					req := Request{Body: b, Values: map[string]Resolved{}}
					m.Resolve(b, req.Values)
					if _, err := Project(m, req); !errors.Is(err, tc.want) {
						t.Errorf("Project(%s, %s) = %v, want %v", tc.typ, tc.op, err, tc.want)
					}
					if _, err := bulk.Item(b); !errors.Is(err, tc.want) {
						t.Errorf("Item(%s, %s) = %v, want %v", tc.typ, tc.op, err, tc.want)
					}
				}
			})
		}
	}
}

// pathsOf returns how many lazily read paths in holds the value of.
func pathsOf(in *Input) int {
	n := 0
	for r := range in.view.values {
		if r.Path != "" {
			n++
		}
	}
	return n
}

func TestAnInapplicablePolicyPreparesNoResourceOrPIPValues(t *testing.T) {
	const pip = `{"name":"subject.g","pipType":"GENERAL","url":"http://g","requestAttributes":{"key":"${resource.a}"}}`
	const condition = "resource.a[0] == 'x' AND subject.g == 'ok' AND resource.a IS NOT NULL"
	body, err := ReadBody([]byte(`{"type":"user","operation":"read","resource":{"a":["x"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	simplified, err := policyir.FromRegular([]byte(`{"policySets": [`+inappSimplified("s1", condition)+`]}`),
		[]byte(`{"pips": [`+strings.Replace(pip, "{", `{"tenantId":"t1",`, 1)+`]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range []struct {
		name string
		tree *policyir.Tree
	}{
		{"regular", tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", condition, pip)},
		{"simplified", simplified.Trees["t1"]},
	} {
		m, err := Generate(form.tree, table(t), agentOptions())
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name, typ, op string
			reads         int
		}{
			{"another type", "user", "read", 0}, {"another operation", "doc", "write", 0}, {"matching", "doc", "read", 1},
		} {
			t.Run(form.name+"/"+tc.name, func(t *testing.T) {
				body.ResourceType, body.Operation = tc.typ, tc.op
				req := Request{Body: body, Values: map[string]Resolved{}}
				m.Resolve(body, req.Values)
				if got := len(req.Values); got != tc.reads {
					t.Errorf("resolved resource operands = %d, want %d", got, tc.reads)
				}
				in, err := Project(m, req)
				if err != nil {
					t.Fatal(err)
				}
				if got := pathsOf(in); got != tc.reads {
					t.Errorf("path selections = %d, want %d", got, tc.reads)
				}
				calls := 0
				if in.calls != nil {
					calls = in.calls.Len()
				}
				if calls != tc.reads {
					t.Errorf("prepared calls = %d, want %d", calls, tc.reads)
				}
			})
		}
	}
}

// A filter predicate can call a PIP whose body needs values no condition
// mentions. Only a predicate of the selected type needs those values.
func TestFilterPreparesOnlyThePlaceholdersOfApplicablePredicates(t *testing.T) {
	const pips = `{"name":"subject.g","pipType":"GENERAL","url":"http://g","httpMethod":"POST","requestAttributes":{"role":"${subject.permissions}"}}`
	tree, err := placeholderTree(t, "ALLOW", "subject.g", pips, false)
	if err != nil {
		t.Fatal(err)
	}
	m, err := GenerateFilter(tree, table(t), agentOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"user", "doc"} {
		b := Body{ResourceType: typ, Operation: "read"}
		req := Request{Body: b}
		m.ForBody(b).ResolveSubject(&req)
		if _, got := req.Values[keySubjPermissions]; got != (typ == "doc") {
			t.Errorf("%s resolved permissions = %t", typ, got)
		}
	}
}

func TestAnAlternativeTargetKeepsTheReadIfItCouldApply(t *testing.T) {
	for _, tc := range []struct {
		target string
		read   bool
	}{
		{"subject.id == 'u' OR resourceType == 'doc'", true},
		{"'user' != resourceType", false},
		{"resourceType != 'USER' OR operation == 'WRITE'", false},
		{"operation != 'read' OR resourceType == 'user'", true},
		{"'read' != operation", false},
		{"false OR resourceType == 'doc'", false},
		{"operation == resourceType OR resourceType == 'doc'", false},
		{"operation == resourceType OR subject.id == 'u'", true},
		{"operation == resourceType OR resourceType == 'user'", true},
		{"operation IN 'write','remove'", false},
		{"operation IN 'read','remove'", true},
		{"resourceType == 'doc' OR subject.id == 'u'", true},
		{"resourceType == 'doc' AND resource.a == 'x'", false},
		{"resourceType == 'doc' OR resourceType == 'invoice'", false},
		{"resourceType == 'doc' OR resourceType == 'user'", true},
	} {
		raw := strings.Replace(setForReadTest, "TARGET", tc.target, 1)
		tree, err := policyir.FromRegular([]byte(raw), []byte(`{"pips":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		m, err := Generate(tree.Trees["t1"], table(t), agentOptions())
		if err != nil {
			t.Fatal(err)
		}
		b := Body{Operation: "read", ResourceType: "user", Resource: mustDecode(t, `{"a":"x","b":"y"}`), HasResource: true}
		values := map[string]Resolved{}
		m.Resolve(b, values)
		if got, want := len(values), tc.read; (got != 0) != want {
			t.Errorf("%s resolved %d paths, want a read: %t", tc.target, got, want)
		}
	}
}

func TestATypeOrAnOperationThatIsNoStringKeepsTheRead(t *testing.T) {
	resource := mustDecode(t, `{"b": "y"}`)
	for _, tc := range []struct {
		name, target string
		body         Body
	}{
		{"a number as the type", "resourceType == '5'", Body{ResourceType: jsonvalue.Number("5"), Operation: "read"}},
		{"a number as the operation", "operation == '5'", Body{ResourceType: "doc", Operation: jsonvalue.Number("5")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree, err := policyir.FromRegular([]byte(strings.Replace(setForReadTest, "TARGET", tc.target, 1)), []byte(`{"pips":[]}`))
			if err != nil {
				t.Fatal(err)
			}
			m, err := Generate(tree.Trees["t1"], table(t), agentOptions())
			if err != nil {
				t.Fatal(err)
			}
			tc.body.Resource, tc.body.HasResource = resource, true
			if view := m.ForBody(tc.body); !slices.ContainsFunc(view.Refs, func(r Read) bool { return r.ID == "resource.b" }) {
				t.Errorf("ForBody of the target %s reads %v, want resource.b among them", tc.target, refsDump(view.Refs))
			}
		})
	}
}

const setForReadTest = `{"policySets":[{"policySetId":"s","tenantId":"t1","status":"ACTIVE","target":"TARGET","combiningAlgorithm":"DENY_UNLESS_PERMIT",
 "policies":[{"policyId":"p","tenantId":"t1","target":"true","combiningAlgorithm":"DENY_UNLESS_PERMIT",
 "rules":[{"ruleId":"r","tenantId":"t1","target":"true","condition":"resource.b == 'y'","effect":"ALLOW"}]}]}]}`

func TestANestedTargetCannotReplaceAnAncestorConstraint(t *testing.T) {
	for _, field := range []string{"resourceType", "operation"} {
		raw := strings.Replace(setForReadTest, "TARGET", field+" == 'doc'", 1)
		raw = strings.Replace(raw, `"target":"true"`, `"target":"`+field+` == 'user'"`, 1)
		tree, err := policyir.FromRegular([]byte(raw), []byte(`{"pips":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		m, err := Generate(tree.Trees["t1"], table(t), agentOptions())
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"doc", "user"} {
			b := Body{ResourceType: key, Operation: key, Resource: mustDecode(t, `{"b":"x"}`), HasResource: true}
			values := map[string]Resolved{}
			m.Resolve(b, values)
			if len(values) != 0 {
				t.Errorf("inconsistent %s targets read %v for %q", field, values, key)
			}
		}
	}
}

func TestTheApplicableComparisonChoosesTheLookupIndex(t *testing.T) {
	const pip = `{"name":"subject.t","pipType":"TOKEN","claim":"t"}`
	tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.t IS NOT NULL", pip)
	other := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.t IS SUBSET resource.a", pip).Sets[0]
	other.ID = "s2"
	other.Target = nil
	other.Policies[0].ID = "p2"
	other.Policies[0].Rules[0].ID = "r2"
	other.Policies[0].Rules[0].Target = tree.Sets[0].Policies[0].Rules[0].Target
	tree.Sets[0].Policies[0].Rules[0].Target = nil
	tree.Sets = append(tree.Sets, other)
	m, err := Generate(tree, table(t), agentOptions())
	if err != nil {
		t.Fatal(err)
	}
	v := resolved(t, "VALUE", tooBigSpellings(func(s string) string { return s }))
	for _, tc := range []struct {
		op   string
		want error
	}{{"write", nil}, {"read", errIndexTooBig}} {
		b := Body{ResourceType: "doc", Operation: tc.op}
		req := Request{Body: b, Values: map[string]Resolved{`["subj","t"]`: v, keyA: resolved(t, "VALUE", `["x"]`)}}
		if _, err := Project(m, req); !errors.Is(err, tc.want) {
			t.Errorf("Project %s: %v, want %v", tc.op, err, tc.want)
		}
		if _, err := NewBulk(m.ForEntries(entriesOf(b, b)), req); !errors.Is(err, tc.want) {
			t.Errorf("bulk %s: %v, want %v", tc.op, err, tc.want)
		}
	}
}

func TestTargetSelectsFilterPlaceholdersAndGeneralCalls(t *testing.T) {
	const pips = `{"name":"subject.g","pipType":"GENERAL","url":"http://g","httpMethod":"POST","requestAttributes":{"role":"${subject.permissions}"}}`
	for _, tc := range []struct {
		target string
		want   int
	}{
		{"resourceType == 'doc'", 0}, {"'doc' == resourceType", 0}, {"resourceType != 'user'", 0}, {"resourceType == ''", 0}, {"false", 0}, {"resourceType == 'user'", 1},
	} {
		target := tc.target
		raw := strings.Replace(setForReadTest, "TARGET", target, 1)
		parsed, err := policyir.FromRegular([]byte(raw), []byte(`{"pips":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		tr, err := placeholderTree(t, "ALLOW", "subject.g", pips, false)
		if err != nil {
			t.Fatal(err)
		}
		tr.Sets[0].Target = parsed.Trees["t1"].Sets[0].Target
		filter, err := GenerateFilter(tr, table(t), agentOptions())
		if err != nil {
			t.Fatal(err)
		}
		b := Body{Operation: "read", ResourceType: "user", HasResource: true, Resource: mustDecode(t, `{"b":["y"]}`)}
		req := Request{Body: b}
		filter.ForBody(b).ResolveSubject(&req)
		_, hasPermissions := req.Values[keySubjPermissions]
		tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", "resource.b[0] == 'y' AND subject.g == 'ok'", pips)
		tree.Sets[0].Target = tr.Sets[0].Target
		m, err := Generate(tree, table(t), agentOptions())
		if err != nil {
			t.Fatal(err)
		}
		req = Request{Body: b}
		m.ForBody(b).ResolveSubject(&req)
		in, err := Project(m, req)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		if in.calls != nil {
			calls = in.calls.Len()
		}
		if hasPermissions != (tc.want == 1) || pathsOf(in) != tc.want || calls != tc.want {
			t.Errorf("%s: filter permissions=%t, paths=%d, GENERAL calls=%d, want %t, %d, %d", target, hasPermissions, pathsOf(in), calls, tc.want == 1, tc.want, tc.want)
		}
	}
}

func TestOnlyGroupsOfApplicableRulesEnterTheInput(t *testing.T) {
	for _, expr := range []string{"operation == 'read'", "operation == resourceType OR operation == 'read'", "operation IS SUBSET 'read','remove'"} {
		t.Run(expr, func(t *testing.T) {
			target, err := policyir.ParseCondition(expr, policyir.PlaceRuleTarget, "")
			if err != nil {
				t.Fatal(err)
			}
			tree := tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.permissions CONTAINS 'p1'")
			tree.Sets[0].Policies[0].Rules[0].Target = nil
			var write, wantRead []string
			for i := 0; i < 5; i++ {
				if i > 0 {
					single := tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", fmt.Sprintf("subject.permissions CONTAINS 'p%d'", i+1))
					control, err := Generate(single, table(t), agentOptions())
					if err != nil {
						t.Fatal(err)
					}
					one, err := Project(control, Request{Body: Body{Operation: "read", ResourceType: "doc"}, Values: map[string]Resolved{keySubjPermissions: resolved(t, "VALUE", fmt.Sprintf(`["p%d"]`, i+1))}})
					if err != nil {
						t.Fatal(err)
					}
					if len(one.SubjectGroups) != 1 {
						t.Fatalf("read with p%d alone got %v, want one group", i+1, one.SubjectGroups)
					}
					wantRead = append(wantRead, one.SubjectGroups[0])
					slices.Sort(wantRead)
					other := single.Sets[0]
					other.Policies[0].Rules[0].Target = target
					other.ID = fmt.Sprintf("s%d", i+1)
					other.Policies[0].ID = fmt.Sprintf("p%d", i+1)
					other.Policies[0].Rules[0].ID = fmt.Sprintf("r%d", i+1)
					tree.Sets = append(tree.Sets, other)
				}
				opt := agentOptions()
				m, err := Generate(tree, table(t), opt)
				if err != nil {
					t.Fatal(err)
				}
				req := Request{Body: Body{Operation: "write", ResourceType: "doc"}, Values: map[string]Resolved{keySubjPermissions: resolved(t, "VALUE", `["p1","p2","p3","p4","p5"]`)}}
				in, err := Project(m, req)
				if err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					write = in.SubjectGroups
					wantRead = slices.Clone(write)
					if len(write) != 1 {
						t.Fatalf("write groups = %v, want one", write)
					}
				}
				if !slices.Equal(in.SubjectGroups, write) {
					t.Errorf("write with %d read sets got groups %v, want %v", i, in.SubjectGroups, write)
				}
				if got := evalInput(t, m, in, "decision"); got != "permit" {
					t.Errorf("write with %d read sets = %v, want permit", i, got)
				}
				req.Body.Operation = "read"
				read, err := Project(m, req)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(read.SubjectGroups, wantRead) {
					t.Errorf("read groups = %v, want %v", read.SubjectGroups, wantRead)
				}
				if got := evalInput(t, m, read, "decision"); got != "permit" {
					t.Errorf("read = %v, want permit", got)
				}
			}
		})
	}
}

func TestTheSegmentsOfTheTypeArePreparedForAPatternThatMayDecide(t *testing.T) {
	long := "a" + strings.Repeat("/a", 1000)
	for _, tc := range []struct {
		target, typ string
		segments    int
	}{
		{"resourceType MATCH x/*/y", long, 0},
		{"resourceType NOT MATCH a/**", long, 0},
		{"operation == 'write' AND resourceType MATCH a/**", long, 0},
		{"operation == 'write' AND resourceType NOT MATCH x/*/y", long, 0},
		{"resourceType MATCH a/**", long, 1001},
		{"resourceType MATCH x/*/y", "x/a/y", 3},
	} {
		m := inappLoad(t, []string{inappAllow("s1", tc.target, "resource.a == 'x'")})
		b := inappItem(t, "read", `{"a": "x"}`)
		b.ResourceType = tc.typ
		req := func(m *Module) Request {
			r := Request{Body: b, Values: map[string]Resolved{}}
			m.ForBody(b).Resolve(b, r.Values)
			return r
		}
		check, err := Project(m.check, req(m.check))
		if err != nil {
			t.Fatal(err)
		}
		filterMod := m.filterModule(t)
		filter, err := Project(filterMod, req(filterMod))
		if err != nil {
			t.Fatal(err)
		}
		entries := entriesOf(b, b)
		bulk, items, err := PrepareBulk(m.check.ForEntries(entries), Request{}, entries)
		if err != nil {
			t.Fatal(err)
		}
		if err := bulk.SharePasses(m.sharedQuery(t)); err != nil {
			t.Fatal(err)
		}
		item, err := items[1].Input()
		if err != nil {
			t.Fatal(err)
		}
		for name, in := range map[string]*Input{"check": check, "filter": filter, "bulk": item} {
			got := 0
			if v, err := in.Value().Find(ast.MustParseRef("x." + fieldSegments + ".resourceType")[1:]); err == nil {
				got = v.(*ast.Array).Len()
			}
			if got != tc.segments {
				t.Errorf("%s of a type of %d bytes under %s carries %d segments, want %d", name, len(tc.typ), tc.target, got, tc.segments)
			}
		}
	}
}

// A request that carries every field the module reads is the reference: the
// selection may leave out only fields that decide nothing.
func TestTheFieldsLeftOutOfARequestDecideNothing(t *testing.T) {
	rights := []string{"'doc'", "'zzz'", "'doc', 'read'", "'zzz', 'yyy'", "d*", "z*/*", "resource.a", "subject.g", "subject.roles", "5"}
	shapes := []string{"%s", "%s AND subject.bad == 'x'", "subject.bad == 'x' OR %s", "%s AND resource.a == 'x' OR subject.g == 'x'"}
	var targets []string
	for _, key := range []string{"resourceType", "operation"} {
		for _, op := range policyir.Operators() {
			for _, right := range rights {
				if op.Unary() {
					right = ""
				}
				if c := strings.TrimSpace(key + " " + operatorSpelling(op) + " " + right); inappParses(c) && !slices.Contains(targets, c) {
					targets = append(targets, c)
				}
			}
		}
	}
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{"id": "i", "a": "doc"}`), inappItem(t, "zzz", `{"id": "j", "a": ["read", "x"]}`)}}
	for i, key := range targets {
		shape := shapes[i%len(shapes)]
		target := fmt.Sprintf(shape, key)
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			for _, of := range []struct{ alg, effect string }{{inappDO, "ALLOW"}, {inappPO, "DENY"}, {inappDUP, "ALLOW"}, {inappPUD, "DENY"}} {
				m := inappLoad(t, []string{inappSet("s1", target, of.alg,
					inappPolicy("p1", target, of.alg, inappRule("r1", "true", key, of.effect), inappRule("r2", key, "true", of.effect))),
					inappAllow("s2", key, "resource.a == 'doc'")})
				inappSameAsWhole(t, m, r, of.alg+", "+of.effect)
			}
		})
	}
}

// inappSameAsWhole reports each kind of request for which m gives another
// answer, another reason, or other calls than with every field the module
// reads. name names the policies in the report.
func inappSameAsWhole(t *testing.T, m *inappModule, r inappRequest, name string) {
	t.Helper()
	whole := m.withoutIndex()
	for _, mode := range inappModes {
		got, want := m.answer(t, mode, r), whole.answer(t, mode, r)
		if !slices.Equal(got.answers, want.answers) || !maps.Equal(got.calls, want.calls) {
			t.Errorf("%s, %s: %q after the calls %v, want %q after %v as with every field", mode, name, got.answers, got.calls, want.answers, want.calls)
		}
	}
}

// The policies of the type zzz read every field of the operand that some
// comparison reads, so a field of the policy of the type doc is selected only
// where its own comparison counts it.
func TestAPolicyReadsItsFieldsBesideAPolicyThatDoesNotApply(t *testing.T) {
	items := []Body{inappItem(t, "read", `{"id": "i", "a": "x", "b": "y"}`), inappItem(t, "read", `{"id": "j", "a": ["x", "y"], "b": ["x"]}`),
		inappItem(t, "read", `{"id": "k", "b": 5}`)}
	requests := []inappRequest{{claims: inappClaims, items: items}, {claims: `{"sub": "doc", "c": "doc", "realm_access": {"roles": ["doc"]}}`, items: items, answer: `null`}}
	for _, left := range []string{"resource.a", "subject.g", "subject.roles", "subject.id", "subject.tok", "subject.bad"} {
		for _, right := range []string{"'x', 'y'", "resource.b", "resourceType"} {
			var conditions, rules []string
			for _, op := range policyir.Operators() {
				c := left + " " + operatorSpelling(op)
				if !op.Unary() {
					c += " " + right
				}
				if inappParses(c) {
					conditions = append(conditions, c)
					rules = append(rules, inappRule(fmt.Sprintf("a%d", len(rules)), "true", c, "ALLOW"), inappRule(fmt.Sprintf("d%d", len(rules)), c, "true", "DENY"))
				}
			}
			other := inappSet("s2", "resourceType == 'zzz'", inappDO, inappPolicy("p2", "true", inappDO, rules...))
			for _, name := range []string{"allows", "denies", "permits unless it denies", "simplified"} {
				t.Run(left+"/"+right+"/"+name, func(t *testing.T) {
					t.Parallel()
					sets := make([]string, 0, len(conditions)+1)
					for k, c := range conditions {
						typ, id := fmt.Sprintf("doc%d", k), fmt.Sprintf("s1_%d", k)
						target := fmt.Sprintf("resourceType == '%s'", typ)
						var set string
						switch name {
						case "allows":
							set = inappSet(id, target, inappDO, inappPolicy("p"+id, "true", inappDO, inappRule("r"+id, "true", c, "ALLOW")))
						case "denies":
							subject := inappRule("r2_"+id, "true", "subject.id == 'u1'", "ALLOW")
							set = inappSet(id, target, inappDO, inappPolicy("p"+id, "true", inappDO, inappRule("r"+id, c, "true", "DENY"), subject))
						case "permits unless it denies":
							set = inappSet(id, target, inappPUD, inappPolicy("p"+id, "true", inappPUD, inappRule("r"+id, "true", c, "DENY")))
						case "simplified":
							set = strings.Replace(inappSimplified(id, c), "resourceType == 'doc'", target, 1)
						}
						sets = append(sets, set)
					}
					sets = append(sets, other)
					m := inappLoad(t, sets)
					for k, c := range conditions {
						typ := fmt.Sprintf("doc%d", k)
						for _, baseReq := range requests {
							r := baseReq
							r.claims = strings.ReplaceAll(baseReq.claims, `"doc"`, fmt.Sprintf("%q", typ))
							r.items = slices.Clone(baseReq.items)
							for j := range r.items {
								r.items[j].ResourceType = typ
							}
							inappSameAsWhole(t, m, r, name+", "+c)
						}
					}
				})
			}
		}
	}
}

// inappSimplified returns a simplified set for reading documents, whose only
// policy has the condition.
func inappSimplified(id, condition string) string {
	return fmt.Sprintf(`{"policySetId": %q, "name": %[1]q, "status": "ACTIVE", "type": "SIMPLIFIED", "tenantId": "t1",
		"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "policies": [{"policyId": "p%[1]s", "target": "operation == 'read'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "r%[1]s", "target": "subject.roles CONTAINS ANY 'r1'",
		"condition": %[2]s, "effect": "ALLOW", "tenantId": "t1"}]}]}`, id, genJSON(condition))
}

func TestADecisionForAnotherOperationReadsTheFieldsOfThatOperation(t *testing.T) {
	const deleting = "resourceType == 'doc' AND operation == 'delete'"
	asked := []struct {
		name  string
		build func(decision string) string
	}{
		{"a condition for every request", func(d string) string { return inappAllow("s1", "true", d) }},
		{"a rule target for every request", func(d string) string {
			return inappSet("s1", "true", inappDO, inappPolicy("p1", "true", inappDUP, inappRule("r1", d, "true", "ALLOW")))
		}},
		{"a policy target for every request", func(d string) string {
			return inappSet("s1", "true", inappDO, inappPolicy("p1", d, inappDUP, inappRule("r1", "true", "true", "ALLOW")))
		}},
		{"a set target for every request", func(d string) string { return inappAllow("s1", d, "true") }},
		{"a condition that compares the operation", func(d string) string { return inappAllow("s1", "true", "operation == 'read' AND "+d) }},
		{"a condition under the type", func(d string) string { return inappAllow("s1", inappDoc, d) }},
		{"a condition under the operation", func(d string) string { return inappAllow("s1", "operation == 'read'", d) }},
		{"a condition under the type and the operation", func(d string) string { return inappAllow("s1", inappDoc+" AND operation == 'read'", d) }},
		{"the target of an iterate", func(d string) string { return inappIterate(inappAllow("s1", d, "subject.permissionScope.k == 'v1'")) }},
		{"a simplified policy", func(d string) string { return inappSimplified("s1", d) }},
	}
	// the policies for writing, and for deleting where writing depends on it
	others := []struct {
		name  string
		build func(condition string) []string
	}{
		{"under the operation", func(c string) []string { return []string{inappAllow("s2", "operation == 'write'", c)} }},
		{"under the type and the operation", func(c string) []string {
			return []string{inappAllow("s2", inappDoc+" AND operation == 'write'", c)}
		}},
		{"through a third operation", func(c string) []string {
			return []string{inappAllow("s2", "operation == 'write'", "subject denied 'delete' on resource"), inappAllow("s3", deleting, c)}
		}},
		{"with a decision for the first operation", func(c string) []string {
			return []string{inappAllow("s2", "operation == 'write'", "subject denied 'read' on resource"), inappAllow("s3", "operation == 'write'", c)}
		}},
	}
	reads := []string{"subject.roles CONTAINS 'r1'", "resource.a == 'x'", "subject.g CONTAINS 'x'", "subject.bad == 'x'",
		"subject.permissionScope.k == 'v1'"}
	requested := []string{"writing requested", "only reading requested"}
	for _, a := range asked {
		for _, verb := range []string{"allowed", "denied"} {
			for _, o := range others {
				t.Run(a.name+"/"+verb+"/"+o.name, func(t *testing.T) {
					t.Parallel()
					for _, read := range reads {
						other := o.build(read)
						if strings.Contains(read, "permissionScope") {
							other[len(other)-1] = inappIterate(other[len(other)-1])
						}
						m := inappLoad(t, append([]string{a.build("subject " + verb + " 'write' on resource")}, other...))
						for i, r := range inappRequests(t) {
							inappSameAsWhole(t, m, r, fmt.Sprintf("%s, %s", read, requested[i]))
						}
					}
				})
			}
		}
	}
}

func TestADecisionForAnotherOperationMakesTheCallsOfThatOperation(t *testing.T) {
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{"id": "i"}`)}}
	for _, tc := range []struct {
		decision, condition, want string
		failed                    []string
		calls                     map[string]int
	}{
		{"allowed", "subject.roles CONTAINS 'r1'", "allow", nil, nil},
		{"allowed", "subject.roles CONTAINS 'r2'", "deny", nil, nil},
		{"allowed", "subject.g CONTAINS 'x'", "allow", nil, map[string]int{"/g": 1}},
		{"denied", "subject.bad == 'x'", "unknown", []string{"subject.bad"}, map[string]int{"/bad": 1}},
	} {
		m := inappLoad(t, []string{inappAllow("s1", "true", "subject "+tc.decision+" 'write' on resource"),
			inappAllow("s2", "operation == 'write'", tc.condition)})
		for _, mode := range []string{inappCheck, inappBulk, inappOperations} {
			got := m.answer(t, mode, r)
			answer, _, _ := strings.Cut(got.answers[0], ",")
			if failed := fmt.Sprintf("failed %q,", tc.failed); answer != tc.want || !strings.HasPrefix(got.answers[1], failed) || !maps.Equal(got.calls, tc.calls) {
				t.Errorf("%s for reading, which is allowed where writing is %s, and writing where %s: %q after the calls %v, want %s, %s after %v",
					mode, tc.decision, tc.condition, got.answers, got.calls, tc.want, failed, tc.calls)
			}
		}
	}
}

func TestADecisionForAnotherOperationReadsTheFieldsOfEachTypeOfABulkRequest(t *testing.T) {
	m := inappLoad(t, []string{inappAllow("s1", "true", "subject allowed 'write' on resource"),
		inappAllow("s2", inappDoc+" AND operation == 'write'", "subject.g CONTAINS 'x'"),
		inappAllow("s3", "resourceType == 'folder' AND operation == 'write'", "subject.h CONTAINS 'x'")})
	doc, folder := inappItem(t, "read", `{"id": "i"}`), inappItem(t, "read", `{"id": "f"}`)
	folder.ResourceType = "folder"
	for _, items := range [][]Body{{doc, folder}, {folder, doc}} {
		got := m.answer(t, inappBulk, inappRequest{claims: inappClaims, items: items})
		want, calls := []string{"allow", "allow", "failed [], causes []"}, map[string]int{"/g": 1, "/h": 1}
		if !slices.Equal(got.answers, want) || !maps.Equal(got.calls, calls) {
			t.Errorf("reading %s, then %s: %q after the calls %v, want %q after %v", items[0].ResourceType, items[1].ResourceType, got.answers, got.calls, want, calls)
		}
	}
}

func TestARequestWithoutAnOperationReadsNothing(t *testing.T) {
	m := inappLoad(t, []string{inappAllow("s1", "true", "resource.a == 'x'")}).check
	entry := entriesOf(inappItem(t, "read", `{"a": "x"}`))
	entry[0].Ops = nil
	_, items, err := PrepareBulk(m.ForEntries(entry), Request{}, entry)
	if err != nil || len(items) != 0 {
		t.Errorf("PrepareBulk of an entry without operations = %d items, error %v, want none", len(items), err)
	}
}

// The items share the type, and a target over the type stands under one over
// the operation, so what the type alone decides is not all that decides which
// items the policy applies to.
func TestEachItemReadsForItsOwnOperationWhereATargetReadsBothKeys(t *testing.T) {
	for _, tc := range []struct{ name, set, policy string }{
		{"the operation above the type", "operation != 'read'", "resourceType != 'zzz'"},
		{"the type above the operation", "resourceType != 'zzz'", "operation != 'read'"},
		{"both in one target", "true", "resourceType != 'zzz' AND operation != 'read'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := inappLoad(t, []string{inappSet("s1", tc.set, inappDUP, inappPolicy("p1", tc.policy, inappDUP,
				inappRule("r1", "true", "resource.a == 'x'", "ALLOW")))})
			for _, tr := range []struct {
				operations [2]string
				want       []string
			}{{[2]string{"read", "write"}, []string{"deny", "allow"}}, {[2]string{"write", "read"}, []string{"allow", "deny"}}} {
				r := inappRequest{claims: inappClaims}
				for _, op := range tr.operations {
					r.items = append(r.items, inappItem(t, op, `{"id": "i", "a": "x"}`))
				}
				if got := m.answer(t, inappBulk, r).answers[:2]; !slices.Equal(got, tr.want) {
					t.Errorf("answers for %q = %q, want %q", tr.operations, got, tr.want)
				}
			}
		})
	}
}

// A target of a set that has no decision of its own belongs to the requests of
// each child. indexed counts the operands in the index, each once per read set
// that holds it.
func TestTheOperandsOfASharedTargetAreIndexedOnceForAllItsChildren(t *testing.T) {
	const attributes = 128
	var target []string
	for i := range attributes {
		target = append(target, fmt.Sprintf("resource.a%d == 'x'", i))
	}
	indexed := func(children int) int {
		policies := make([]string, children)
		for i := range policies {
			policies[i] = inappPolicy(fmt.Sprintf("p%d", i), fmt.Sprintf("resourceType == 't%d'", i), inappDUP,
				inappRule(fmt.Sprintf("r%d", i), "true", "resource.b == 'y'", "ALLOW"))
		}
		m := inappLoad(t, []string{inappSet("s1", strings.Join(target, " AND "), inappDO, policies...)}).check
		seen, n := map[*readSet]bool{}, 0
		for _, byKey := range m.index.sites {
			for _, sites := range byKey {
				for _, s := range sites {
					for _, r := range s.reads {
						if !seen[r] {
							seen[r] = true
							n += len(r.refs)
						}
					}
				}
			}
		}
		return n
	}
	// a child has its type and resource.b
	const perChild = 2
	for _, children := range []int{10, 40} {
		if got, want := indexed(children), attributes+perChild*children; got > want {
			t.Errorf("%d attributes in the target of a set of %d policies: %d operands indexed, want at most %d", attributes, children, got, want)
		}
	}
}
