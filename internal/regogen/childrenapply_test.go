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
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

const (
	childFailing = "subject.bad == 'y'"
	childAnswers = "subject.g CONTAINS 'x'"
)

// childBase holds a set that denies every request and one that denies where
// its failed target holds, so read is denied whatever the failed source would
// answer, and ask, which asks whether read is denied, is allowed. A second
// target that is unknown leaves read, and ask with it, undecided.
func childBase() []string {
	denies := func(id, target string) string {
		return inappSet(id, target, inappDUP, inappPolicy("p"+id, "true", inappDUP, inappRule("r"+id, "true", "false", "ALLOW")))
	}
	return []string{denies("s1", "operation != 'ask'"), denies("s2", "operation != 'ask' AND subject.bad == 'x'"),
		inappSet("s3", "operation == 'ask'", inappDO, inappPolicy("p3", "true", inappDO,
			inappRule("r3", "true", "subject denied 'read' on resource", "ALLOW")))}
}

// childPlaces are the places of a target t that reads a source, above a node
// with the target e. alg combines the children of the node with the target t.
var childPlaces = []struct {
	name string
	// base holds the sets that the request has without the target t
	base  []string
	build func(t, e, alg string) string
}{
	{"a set over a rule", nil, func(t, e, alg string) string {
		return inappSet("s4", t, alg, inappPolicy("p4", "true", inappDO, inappRule("r4", e, "true", "ALLOW")))
	}},
	{"a policy over a rule", nil, func(t, e, alg string) string {
		return inappSet("s4", "true", inappDO, inappPolicy("p4", t, alg, inappRule("r4", e, "true", "ALLOW")))
	}},
	{"a set over a policy", nil, func(t, e, alg string) string {
		return inappSet("s4", t, alg, inappPolicy("p4", e, inappDUP, inappRule("r4", "true", "true", "ALLOW")))
	}},
	{"a set over a set", nil, func(t, e, alg string) string {
		return inappNested(inappSet("s4", t, alg),
			inappSet("s5", e, inappDUP, inappPolicy("p4", "true", inappDUP, inappRule("r4", "true", "true", "ALLOW"))))
	}},
	// an iterate reads the permission scope whatever the nodes below it exclude
	{"a policy in an iterate over a rule", []string{inappIterate(inappSet("s4", "true", inappDO,
		inappPolicy("p4", "resourceType == 'other'", inappDO, inappRule("r4", "true", "true", "ALLOW"))))}, func(t, e, alg string) string {
		return inappIterate(inappSet("s4", "true", inappDO, inappPolicy("p4", t, alg, inappRule("r4", e, "true", "ALLOW"))))
	}},
}

func TestATargetOverChildrenThatCannotApplyLeavesARequestUnchanged(t *testing.T) {
	t.Parallel()
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "ask", `{"a": "x"}`), inappItem(t, "read", `{"a": "x"}`)}}
	for _, place := range childPlaces {
		base := inappLoad(t, slices.Concat(childBase(), place.base))
		for _, target := range []string{childFailing, childAnswers} {
			for _, excluding := range []string{"operation == 'write'", "resourceType == 'zzz'"} {
				added := place.build(target, excluding, inappDO)
				for order, sets := range map[string][]string{
					"first": append([]string{added}, childBase()...),
					"last":  append(childBase(), added),
				} {
					t.Run(fmt.Sprintf("%s for %s, %s, %s", place.name, excluding, target, order), func(t *testing.T) {
						with := inappLoad(t, sets)
						for _, mode := range inappModes {
							for k, v := range inappDiffer(base.answer(t, mode, r), with.answer(t, mode, r)) {
								t.Errorf("%s: the %s with the added set: %s", mode, k, v)
							}
						}
					})
				}
			}
		}
	}
}

func TestAFailedTargetThatMayDecideLeavesTheDecisionUnknown(t *testing.T) {
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{"a": "x"}`), inappItem(t, "ask", `{"a": "x"}`)}}
	for _, place := range childPlaces {
		for _, tc := range []struct{ name, excluding, alg string }{
			{"a child applies", "operation == 'read'", inappDO},
			{"the algorithm denies without a child", "operation == 'write'", inappDUP},
			{"the algorithm permits without a child", "operation == 'write'", inappPUD},
		} {
			t.Run(place.name+", "+tc.name, func(t *testing.T) {
				m := inappLoad(t, append(childBase(), place.build(childFailing, tc.excluding, tc.alg)))
				for _, mode := range []string{inappCheck, inappBulk, inappOperations} {
					got := m.answer(t, mode, r).answers
					for i, answer := range got[:len(got)-1] {
						if want := `unknown, sources []`; answer != want {
							t.Errorf("%s: the answer to %s = %s, want %s", mode, r.items[i].Operation, answer, want)
						}
					}
				}
			})
		}
	}
}

// The children of the target t apply to write alone, so the search for the
// targets that are unknown gives the two operations two answers.
func TestABulkRequestCountsAFailedTargetForTheOperationsOfItsChildren(t *testing.T) {
	read, write := inappItem(t, "read", `{"a": "x"}`), inappItem(t, "write", `{"a": "x"}`)
	for _, place := range childPlaces {
		for _, tc := range []struct{ target, write string }{
			{childFailing, `unknown, sources []`},
			{childAnswers, "allow"},
		} {
			m := inappLoad(t, append(childBase(), place.build(tc.target, "operation == 'write'", inappDO)))
			for _, items := range [][]Body{{read, write}, {write, read}} {
				want := map[any]string{"read": "deny", "write": tc.write}
				t.Run(fmt.Sprintf("%s, %s, %s first", place.name, tc.target, items[0].Operation), func(t *testing.T) {
					for _, mode := range []string{inappCheck, inappBulk, inappOperations} {
						got := m.answer(t, mode, inappRequest{claims: inappClaims, items: items}).answers
						for i, answer := range got[:len(got)-1] {
							if op := items[i].Operation; answer != want[op] {
								t.Errorf("%s: the answer to %s = %s, want %s", mode, op, answer, want[op])
							}
						}
					}
				})
			}
		}
	}
}

// childTree draws sets from the four algorithms and from targets and
// conditions over the request, a source that answers, and one that fails.
type childTree struct {
	*rand.Rand
	ids int
}

func (d *childTree) id() string {
	d.ids++
	return fmt.Sprintf("n%d", d.ids)
}

func (d *childTree) pick(of ...string) string { return of[d.IntN(len(of))] }

// target draws a target that may hold for the request.
func (d *childTree) target() string {
	return d.pick("true", "true", inappDoc, "operation == 'read'", "resource.a == 'x'", childFailing, childAnswers,
		"subject.bad == 'z' OR resource.a == 'q'")
}

func (d *childTree) condition() string {
	return d.pick("true", "false", "resource.a == 'x'", childAnswers, "subject.bad IS EMPTY", "subject.h CONTAINS 'q'")
}

func (d *childTree) algorithm() string { return d.pick(inappDO, inappPO, inappDUP, inappPUD) }

func (d *childTree) policy(target string) string {
	var rules []string
	for range 1 + d.IntN(2) {
		rules = append(rules, inappRule(d.id(), d.target(), d.condition(), d.pick("ALLOW", "DENY")))
	}
	return inappPolicy(d.id(), target, d.algorithm(), rules...)
}

func (d *childTree) set() string {
	set := inappSet(d.id(), d.target(), d.algorithm(), d.policy(d.target()), d.policy(d.target()))
	if d.IntN(2) == 0 {
		set = inappNested(set, inappSet(d.id(), d.target(), d.algorithm(), d.policy(d.target())))
	}
	return set
}

// excluded draws a set that cannot apply: each of its branches ends in a node
// whose target excludes the request, below nodes whose algorithm has no
// decision without a child.
func (d *childTree) excluded() string {
	overrides := func() string { return d.pick(inappDO, inappPO) }
	excluding := func() string { return d.pick("operation == 'write'", "resourceType == 'zzz'") }
	branch := func() string {
		if d.IntN(2) == 0 {
			return d.policy(excluding())
		}
		return inappPolicy(d.id(), d.target(), overrides(), inappRule(d.id(), excluding(), d.condition(), d.pick("ALLOW", "DENY")),
			inappRule(d.id(), excluding(), d.condition(), d.pick("ALLOW", "DENY")))
	}
	set := inappSet(d.id(), d.target(), overrides(), branch(), branch())
	if d.IntN(2) == 0 {
		set = inappNested(set, inappSet(d.id(), d.target(), overrides(), branch()))
	}
	return set
}

// The calls stay out of the comparison: the order of the expressions in a body
// decides which of the sources in the input an evaluation still calls once the
// answer is known, and the added set may change that order.
func TestARandomSetThatCannotApplyLeavesTheDecisionsUnchanged(t *testing.T) {
	const trees, workers = 160, 8
	seed := rand.Uint64()
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "ask", `{"a": "x"}`), inappItem(t, "read", `{"a": "x"}`),
		inappItem(t, "read", `{"a": "y"}`)}}
	decided := func(m *inappModule, mode string) inappSeen {
		seen := m.answer(t, mode, r)
		return inappSeen{answers: seen.answers[:len(seen.answers)-1], prepared: seen.prepared}
	}
	check := func(t *testing.T, seed uint64, i int) {
		d := &childTree{Rand: rand.New(rand.NewPCG(seed, uint64(i)))}
		base := []string{d.set(), d.set(), childBase()[2]}
		added := d.excluded()
		without, with := inappLoad(t, base), inappLoad(t, slices.Insert(slices.Clone(base), d.IntN(3), added))
		changes := map[string]string{}
		for _, mode := range inappModes {
			want, got := decided(without, mode), decided(with, mode)
			for k, v := range inappDiffer(want, got) {
				changes[mode+" | "+k] = v
			}
		}
		for _, k := range slices.Sorted(maps.Keys(changes)) {
			t.Errorf("seed %d, tree %d: %s: %s\nthe sets:\n%s\nthe added set:\n%s", seed, i, k, changes[k],
				strings.Join(base, "\n"), added)
		}
	}
	t.Run("a failed target for another operation", func(t *testing.T) {
		check(t, 1880611463607302703, 125)
	})
	for w := range workers {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			t.Parallel()
			for i := w; i < trees; i += workers {
				check(t, seed, i)
			}
		})
	}
}

// childReadPolicy permits read even without its ALLOW rule. Only the count
// of failed targets can need that rule's target.
func childReadPolicy() string {
	return inappPolicy("read", "operation == 'read'", inappPUD,
		inappRule("allow", "subject.bad == 'z' OR resource.a == 'q'", "true", "ALLOW"))
}

func TestAWritePolicyLeavesTheTargetsOfReadOutOfTheInput(t *testing.T) {
	write := map[string]string{
		"write below a source": inappSet("s2", "true", inappDO, inappPolicy("write", "subject.h == 'f'", inappPO,
			inappRule("writeOnly", "operation == 'write'", "true", "ALLOW"))),
	}
	for _, target := range []string{"operation == 'write'", "operation == 'write' AND subject.h == 'f'"} {
		for _, access := range []string{"allowed", "denied"} {
			write[target+", "+access] = inappAllow("s2", target, "subject "+access+" 'read' on resource")
		}
	}
	for _, tc := range []struct{ name, decision, base string }{
		{"read always permitted", "allow", inappSet("s1", "true", inappDO, childReadPolicy())},
		{"read never permitted", "deny", inappSet("s1", "true", inappPO, inappPolicy("read", "operation == 'read'", inappPO,
			inappRule("deny", "resource.a == 'x'", "true", "DENY")))},
		{"read permitted beside a denial", "allow", inappSet("s1", "true", inappPO,
			inappPolicy("yes", "operation == 'read'", inappPO, inappRule("y", "true", "true", "ALLOW")),
			inappPolicy("read", "operation == 'read'", inappPO, inappRule("deny", "resource.a == 'x'", "true", "DENY")))},
	} {
		without := inappLoad(t, []string{tc.base})
		for name, added := range write {
			t.Run(tc.name+", "+name, func(t *testing.T) {
				with := inappLoad(t, []string{tc.base, added})
				for _, size := range []int{1, 65537} {
					item := inappItem(t, "read", `{"a":"`+strings.Repeat("x", size)+`"}`)
					r := inappRequest{claims: inappClaims, items: []Body{item}}
					for _, mode := range []string{inappCheck, inappBulk, inappOperations} {
						want, got := without.answer(t, mode, r), with.answer(t, mode, r)
						if want.answers[0] != tc.decision {
							t.Errorf("%s with %d bytes before adding write = %s, want %s", mode, size, want.answers[0], tc.decision)
						}
						for k, v := range inappDiffer(want, got) {
							t.Errorf("%s with %d bytes after adding write, %s: %s", mode, size, k, v)
						}
					}
				}
			})
		}
	}
}

// The missing PIP leaves one DENY target unknown. If resource.a does
// not settle the ALLOW target, the failure of subject.bad leaves a second
// target unknown and the agent must refuse ask.
func TestASecondFailedTargetLeavesSubjectDeniedUnknown(t *testing.T) {
	deny := inappSet("s2", "operation == 'read'", inappDO, inappPolicy("p2", "true", inappDO,
		inappRule("r2", "subject.missing == 'x'", "true", "DENY")))
	read := inappSet("s4", "true", inappDO, childReadPolicy(),
		inappPolicy("deny", "operation == 'read'", inappDO, inappRule("always", "true", "true", "DENY")))
	m := inappLoad(t, []string{deny, childBase()[2], read})
	for _, tc := range []struct {
		a, want string
		calls   int
	}{{"x", "unknown, sources []", 1}, {"q", "allow", 0}} {
		r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "ask", `{"a":"`+tc.a+`"}`)}}
		for _, mode := range []string{inappCheck, inappBulk, inappOperations} {
			got := m.answer(t, mode, r)
			if got.answers[0] != tc.want {
				t.Errorf("%s asking whether read is denied with a=%q = %s, want %s", mode, tc.a, got.answers[0], tc.want)
			}
			if calls := got.calls["/bad"]; calls != tc.calls {
				t.Errorf("%s with a=%q called subject.bad %d times, want %d", mode, tc.a, calls, tc.calls)
			}
		}
	}
}

func TestCountingFailedTargetsForWriteKeepsTheFieldsOfRead(t *testing.T) {
	write := inappAllow("s1", "operation == 'write' AND subject.bad == 'x'", "true")
	ask := inappAllow("s2", "operation == 'ask'", "subject denied 'write' on resource")
	read := inappSimplified("s3", "resource.a == 'x'")
	m := inappLoad(t, []string{write, ask, read})
	r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{"a":"x"}`)}}
	for _, mode := range []string{inappCheck, inappBulk, inappOperations} {
		if got := m.answer(t, mode, r).answers[0]; got != "allow" {
			t.Errorf("%s read with a=x = %s, want allow", mode, got)
		}
	}
}

// A decision may read the same condition as the count of failed targets,
// even on a request for which that count cannot matter.
func TestRandomDecisionsAgreeWithEveryFieldOfTheModule(t *testing.T) {
	t.Parallel()
	seed := rand.Uint64()
	for i := range 12 {
		d := &childTree{Rand: rand.New(rand.NewPCG(seed, uint64(i)))}
		write := inappAllow("write", "operation == 'write' AND subject.bad == 'x'", "true")
		// Preparing the whole input loads the scope, so the iterate must
		// apply to every operation if the calls are to agree.
		pass := inappIterate(inappAllow("pass", "true", "subject.permissionScope.k CONTAINS 'v2' OR resource.b == 'v1'"))
		set := d.set()
		if i%3 == 0 {
			// Only write can have a failed target. A read needs its own
			// fields even when the count cannot affect it.
			set = inappNested(inappSet("other", "operation == 'write'", inappDO), set)
		}
		sets := []string{set, pass, inappSimplified("simple", "resource.c == 'x'"), write}
		// A copy for another operation may already have read the fields
		// of the main decision. Exercise the same reads without a copy.
		if i%4 != 0 {
			access := []string{"allowed", "denied"}[i%2]
			sets = append(sets, inappAllow("ask", "operation == 'ask'", "subject "+access+" 'read' on resource"))
		}
		d.Shuffle(len(sets), func(i, j int) { sets[i], sets[j] = sets[j], sets[i] })
		items := []Body{inappItem(t, "read", `{"a":"x","b":"z","c":"x"}`), inappItem(t, "ask", `{"a":"y","b":"z"}`),
			inappItem(t, "write", `{"a":"x"}`), inappItem(t, "list", `{"b":"v1"}`)}
		for range 2 {
			m := inappLoad(t, sets)
			name := fmt.Sprintf("seed %d, tree %d, sets %s", seed, i, strings.Join(sets, "\n"))
			for range len(items) {
				inappSameAsWhole(t, m, inappRequest{claims: inappClaims, items: items}, name)
				items = append(items[1:], items[0])
			}
			slices.Reverse(sets)
		}
	}
}

// Permuting sets alone cannot put the count before the ordinary flags
// of the same root. Use the same flag in both orders, through a pass
// and its children, so that the second use finds a saved body.
func TestAFlagKeepsItsReadsInEitherOrder(t *testing.T) {
	tree := iterateTree(t, inappDUP, "subject.permissionScope.k == 'x'")
	for _, f := range []nodeFlag{surePermit, mayPermit} {
		for _, first := range []bool{true, false} {
			g, err := newGen(tree, table(t), agentOptions())
			if err != nil {
				t.Fatal(err)
			}
			tops, err := g.tops()
			if err != nil {
				t.Fatal(err)
			}
			var passes []string
			for i, counting := range []bool{first, !first} {
				g.forFailedDenial = counting
				if _, err := g.flag(tops[0], f); err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					passes = slices.Clone(g.sharedPasses)
				} else if !slices.Equal(passes, g.sharedPasses) {
					t.Errorf("using %s twice changed the shared passes from %v to %v", f, passes, g.sharedPasses)
				}
			}
			for c, ordinary := range g.read {
				if !ordinary {
					t.Errorf("%s with count first %t lost the read of %s", f, first, condText(c))
				}
			}
		}
	}
}
