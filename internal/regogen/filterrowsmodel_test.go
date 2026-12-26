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
	"encoding/json"
	"fmt"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// This file states the rows ADR-0099 gives a filter: [rowsByRule] combines the
// rows of the rules by the algorithms of R2, on each row, and names the rules
// that give a node fewer rows than check/resource does. It reads the value of
// each comparison from check/resource, so no part of the filter decides what
// the filter has to answer.

// ruledRows are the rows a filter has to admit: the rows of the answer
// ADR-0099 defines, without those one of its narrowing rules leaves out.
type ruledRows struct {
	// admitted holds, for each row asked about, whether the filter has to
	// admit it.
	admitted []bool
	// rules names the rules of the decision records that narrowed a node.
	rules map[string]bool
	// unread names the part that a failed source leaves unread under targets
	// that are not false, for which the answer is DENY; "" for none.
	unread string
}

// The rules of ADR-0099 (filter) and ADR-0098 (values) that leave out of a
// filter rows the check allows.
const (
	ruleR3  = "ADR-0099 R3"  // a condition unknown on the request, or a resource condition without a predicate
	ruleR5  = "ADR-0099 R5"  // a predicate without a text in the dialect
	ruleR6  = "ADR-0099 R6"  // a placeholder without a value
	ruleR9  = "ADR-0099 R9"  // a target that is unknown on the request
	ruleR11 = "ADR-0098 R11" // a condition that a failed source leaves unknown on some row
	ruleR23 = "ADR-0098 R23" // a permission scope that failed
	ruleR2  = "ADR-0098 R2"  // an iterate that legacy never evaluates
	// ruleIsolated marks a policy that the export isolates, whose decision is
	// unknown under its target.
	ruleIsolated = "isolated policy"
)

// narrowingRules are the rules that leave out a row on some tree of
// [TestTheFilterAdmitsTheRowsTheCheckAllows]. Where R23 or R2 of ADR-0098
// applies, the check denies the row as well.
var narrowingRules = []string{ruleR3, ruleR5, ruleR6, ruleR9, ruleR11}

// ruleCounts counts, by the rules that applied to the tree, the rows left out
// of a filter by a narrowing rule. It is safe for parallel use.
type ruleCounts struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *ruleCounts) add(rules map[string]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	for r := range rules {
		c.n[r]++
	}
}

// valueSet is the set of values a comparison or a condition can have on the
// rows, in the logic of ADR-0098 R1.
type valueSet uint8

const (
	canHold     valueSet = 1 << iota // true
	canFail                          // false
	canBeFailed                      // unknown because a source failed
	canBeOther                       // unknown for another reason
)

// each calls f with every value of v as a set of its own.
func (v valueSet) each(f func(valueSet)) {
	for b := canHold; b <= canBeOther; b <<= 1 {
		if v&b != 0 {
			f(b)
		}
	}
}

// combineValues are the values of an AND (absorbing canFail) or of an OR
// (absorbing canHold) of two conditions.
func combineValues(v, w, absorbing valueSet) valueSet {
	neutral := (canHold | canFail) &^ absorbing
	var out valueSet
	v.each(func(x valueSet) {
		w.each(func(y valueSet) {
			switch {
			case x == absorbing || y == absorbing:
				out |= absorbing
			case x == neutral:
				out |= y
			case y == neutral:
				out |= x
			case x == canBeFailed || y == canBeFailed:
				out |= canBeFailed
			default:
				out |= canBeOther
			}
		})
	})
	return out
}

// rowModel evaluates one tree for one subject. A pass is the index of a pass
// of the permission scope, or -1 outside an iterate over it.
type rowModel struct {
	t       *testing.T
	checks  []diffCheck
	s       diffSubject
	rows    []diffRow
	dialect policyir.Dialect
	// resource reports that the tree compares an attribute of the resource.
	resource bool
	// isolatedWrite reports an isolated policy that no target of it or of a set
	// above it limits to read.
	isolatedWrite bool
	out           *ruledRows
	// denyAll is set where the answer is DENY whatever the algorithms give.
	denyAll bool
}

// nodeRows are the allowed and the denied rows of a node: an element per row
// asked about, and a last one for a row that no predicate of an ALLOW rule
// selects and the predicate of every DENY rule does. A node that denies the
// last one can deny in the sense of ADR-0099 R9. Denied rows that are unknown
// are denied on every element.
type nodeRows struct{ a, d []bool }

func (m *rowModel) noRows() nodeRows {
	return nodeRows{make([]bool, len(m.rows)+1), make([]bool, len(m.rows)+1)}
}

// allowing and denying are nodes that allow or deny every row.
func (m *rowModel) allowing() nodeRows {
	n := m.noRows()
	for i := range n.a {
		n.a[i] = true
	}
	return n
}

func (m *rowModel) denying() nodeRows {
	n := m.allowing()
	return nodeRows{a: n.d, d: n.a}
}

// narrowed names rule as one that leaves out rows of the tree, and returns n.
func (m *rowModel) narrowed(rule string, n nodeRows) nodeRows {
	m.out.rules[rule] = true
	return n
}

// deny makes the whole answer DENY under rule, for the part named what. An
// empty what lets the filter leave out every row and does not require it to.
func (m *rowModel) deny(rule, what string) nodeRows {
	m.denyAll = true
	if m.out.unread == "" {
		m.out.unread = what
	}
	return m.narrowed(rule, m.denying())
}

// rowsByRule returns the rows of ADR-0099 for the subject s of tr in dialect.
// checks are check/resource of the folded readings of tr ([checksOf]).
func rowsByRule(t *testing.T, tr *genTree, checks []diffCheck, s diffSubject, rows []diffRow,
	dialect policyir.Dialect) ruledRows {
	t.Helper()
	out := ruledRows{rules: map[string]bool{}}
	m := &rowModel{t: t, checks: checks, s: s, rows: rows, dialect: dialect, resource: tr.reads("resource."),
		isolatedWrite: isolatesWrite(tr.sets), out: &out}
	var sets []nodeRows
	for _, set := range tr.sets {
		sets = append(sets, m.set(set, -1, false))
	}
	out.admitted = m.combine("DENY_UNLESS_PERMIT", sets).a[:len(rows)]
	if m.denyAll {
		clear(out.admitted)
	}
	return out
}

func isolatesWrite(sets []*genSet) bool {
	const readOnly = "operation == 'read'"
	return slices.ContainsFunc(sets, func(s *genSet) bool {
		return s.target != readOnly && (isolatesWrite(s.nested) ||
			slices.ContainsFunc(s.policies, func(p *genPolicy) bool { return p.isolated && p.target != readOnly }))
	})
}

// combine is the table of ADR-0099 R2.
func (m *rowModel) combine(alg string, kids []nodeRows) nodeRows {
	out := m.noRows()
	for i := range out.a {
		var a, d bool
		for _, k := range kids {
			a, d = a || k.a[i], d || k.d[i]
		}
		switch alg {
		case "DENY_OVERRIDES":
			out.a[i], out.d[i] = a && !d, d
		case "PERMIT_OVERRIDES":
			out.a[i], out.d[i] = a, d && !a
		case "DENY_UNLESS_PERMIT":
			out.a[i], out.d[i] = a, !a
		case "PERMIT_UNLESS_DENY":
			out.a[i], out.d[i] = !d, d
		default:
			m.t.Fatalf("combining algorithm %q", alg)
		}
	}
	return out
}

// under gives a node with target its rows, where body evaluates the node as
// if the target held; below reports a target above it that is unknown.
func (m *rowModel) under(target string, pass int, below bool, body func(below bool) nodeRows) nodeRows {
	switch m.condition(target, true, pass) {
	case canFail:
		return m.noRows()
	case canHold:
		return body(below)
	}
	if n := body(true); n.d[len(m.rows)] {
		return m.narrowed(ruleR9, m.denying())
	}
	return m.narrowed(ruleR9, m.noRows())
}

// set gives the rows of s inside pass of the iterate that encloses it. The
// target of a set with iterate reads that pass and none of its own.
func (m *rowModel) set(s *genSet, pass int, below bool) nodeRows {
	return m.under(s.target, pass, below, func(below bool) nodeRows {
		if s.iterate == "" {
			return m.children(s, pass, below)
		}
		over, alg := iterateOf(m.t, s.iterate)
		switch {
		case over != "subject.permissionScope" || alg == "":
			return m.narrowed(ruleR2, m.denying())
		case m.s.scope == nil || m.s.scope.Failed:
			return m.deny(ruleR23, "the failed permission scope of set "+s.id)
		}
		var passes []nodeRows
		for i := range m.s.scope.Passes {
			passes = append(passes, m.children(s, i, below))
		}
		return m.combine(alg, passes)
	})
}

func (m *rowModel) children(s *genSet, pass int, below bool) nodeRows {
	var kids []nodeRows
	for _, p := range s.policies {
		kids = append(kids, m.under(p.target, pass, below, func(below bool) nodeRows {
			if p.isolated {
				return m.narrowed(ruleIsolated, m.denying())
			}
			var rules []nodeRows
			for _, r := range p.rules {
				rules = append(rules, m.rule(r, s.simplified, pass, below))
			}
			return m.combine(p.alg, rules)
		}))
	}
	for _, n := range s.nested {
		kids = append(kids, m.set(n, pass, below))
	}
	return m.combine(s.alg, kids)
}

func (m *rowModel) rule(r *genRule, simplified bool, pass int, below bool) nodeRows {
	target := m.condition(r.target, true, pass)
	if target == canFail {
		return m.noRows()
	}
	below = below || target != canHold
	cond := m.condition(r.cond.text(), false, pass)
	unread := r.pred != nil && r.pred.name == diffBad.name
	switch {
	case cond&canBeFailed != 0 && !m.failsWhateverAccess(r.cond.text(), pass):
		return m.deny(ruleR11, "")
	case cond&canBeFailed != 0:
		return m.deny(ruleR11, "the failed condition of rule "+r.id)
	case unread && !below:
		return m.deny(ruleR6, "the placeholder without a value of rule "+r.id)
	case cond == canFail:
		return m.noRows()
	}
	if r.effect == "ALLOW" {
		n := m.noRows()
		switch {
		case unread:
			return m.narrowed(ruleR6, n)
		case target != canHold:
			return m.narrowed(ruleR9, n)
		case cond&canBeOther != 0, r.pred == nil && cond != canHold:
			return m.narrowed(ruleR3, n)
		case r.pred == nil:
			return m.allowing()
		case !m.written(r.pred, simplified, false):
			return m.narrowed(ruleR5, n)
		}
		copy(n.a, m.selected(r.pred, pass))
		return n
	}
	switch {
	case unread:
		return m.narrowed(ruleR6, m.denying())
	case cond&canBeOther != 0, r.pred == nil && cond != canHold:
		return m.narrowed(ruleR3, m.denying())
	case r.pred == nil && target != canHold:
		return m.narrowed(ruleR9, m.denying())
	case r.pred == nil:
		return m.denying()
	case !m.written(r.pred, simplified, true):
		return m.narrowed(ruleR5, m.denying())
	}
	n := m.noRows()
	copy(n.d, m.selected(r.pred, pass))
	n.d[len(m.rows)] = true
	if target != canHold {
		// the rows of the predicate where the target does not hold are denied too
		return m.narrowed(ruleR9, n)
	}
	return n
}

// written reports whether the rule of p, in a simplified set or not, has a
// text in the dialect, negated for a DENY rule: a rule of a simplified set has
// none in QueryDSL or customFilterCondition, and RSQL has no negation of
// =like=.
func (m *rowModel) written(p *genPredicate, simplified, negated bool) bool {
	switch m.dialect {
	case dialectCustom:
		_, ok := customPredicates[p.name]
		return ok && !simplified
	case policyir.DialectRSQL:
		if negated && strings.Contains(p.rsql, "=like=") {
			return false
		}
		return p.rsql != ""
	case policyir.DialectSQL:
		return p.sql != ""
	case policyir.DialectMongoDB:
		return p.mongo != ""
	}
	return p.querydsl != "" && !simplified
}

// selected holds, for each row, whether the condition the predicate p stands
// for ([diffFold]) holds on it.
func (m *rowModel) selected(p *genPredicate, pass int) []bool {
	f, ok := diffFold[p.name]
	if !ok {
		m.t.Fatalf("predicate %q has no entry in diffFold", p.name)
	}
	out := make([]bool, len(m.rows))
	for i, row := range m.rows {
		out[i] = m.conditionOn(f.text(), func(atom string) valueSet { return m.probe(atom, false, pass, row) }) == canHold
	}
	return out
}

// condition is the values that text, a target or a condition, can have on the
// rows; an empty text holds.
func (m *rowModel) condition(text string, target bool, pass int) valueSet {
	return m.conditionOn(text, func(atom string) valueSet { return m.onRows(atom, target, pass) })
}

// failsWhateverAccess reports whether a failed source can leave the condition
// text unknown both where the decisions it reads for another operation allow
// and where they deny. [rowModel.access] gives such a decision as unknown
// beside any failed source, also where no failed source can change it.
func (m *rowModel) failsWhateverAccess(text string, pass int) bool {
	for _, access := range []valueSet{canHold, canFail} {
		v := m.conditionOn(text, func(atom string) valueSet {
			if strings.Contains(atom, "on resource") {
				return access
			}
			return m.onRows(atom, false, pass)
		})
		if v&canBeFailed == 0 {
			return false
		}
	}
	return true
}

func (m *rowModel) conditionOn(text string, value func(atom string) valueSet) valueSet {
	if text == "" {
		return canHold
	}
	out := canFail
	for _, group := range strings.Split(text, " OR ") {
		g := canHold
		for _, atom := range strings.Split(group, " AND ") {
			g = combineValues(g, value(atom), canFail)
		}
		out = combineValues(out, g, canHold)
	}
	return out
}

// witnessRows are rows whose attributes hold the values that a comparison of
// the trees tells apart, beside those of [diffRows]: every class of a value and
// the states without one, in the attributes and as the resource itself.
var witnessRows = func() []diffRow {
	out := []diffRow{{name: "no attribute", resource: `{}`}}
	for _, v := range []string{`null`, `""`, `"a"`, `"x"`, `"y"`, `"q"`, `"zz"`, `"3"`, `2`, `3`, `4`, `true`, `[]`, `"[]"`, `{}`, `[null]`, `["y"]`,
		`["y","z"]`, `["w"]`, `[3]`, `[true]`, `["y",null]`} {
		out = append(out, diffRow{name: "every attribute " + v,
			resource: fmt.Sprintf(`{"a": %[1]s, "b": %[1]s, "c": %[1]s, "d": %[1]s}`, v)},
			diffRow{name: "the resource " + v, resource: v})
	}
	return out
}()

// onRows is the values a comparison can have when the attributes of the
// resource are unknown. One over the resource can hold and can fail unless it
// has one value on every row, or a failed source leaves it unknown on every row
// with a value, and one that fails on a row can be failed.
func (m *rowModel) onRows(atom string, target bool, pass int) valueSet {
	switch {
	case atom == "true", atom == "operation == 'read'", atom == "resourceType == 'doc'":
		return canHold
	case atom == "false", strings.HasPrefix(atom, "operation == "):
		return canFail
	case strings.Contains(atom, "on resource"):
		return m.access(atom)
	case !readsRow(atom):
		return m.probe(atom, target, pass, diffRows[0])
	}
	var out valueSet
	for _, row := range diffRows {
		if len(row.cols) == 4 {
			out |= m.probe(atom, target, pass, row)
		}
	}
	if out == canBeFailed {
		return out
	}
	every := out
	for _, row := range append(slices.Clone(diffRows), witnessRows...) {
		every |= m.probe(atom, target, pass, row)
	}
	if bits.OnesCount8(uint8(every)) == 1 {
		return every
	}
	return out | canHold | canFail
}

// access is the value of subject allowed or subject denied 'write' on
// resource: what check/resource reads for write ([diffCheck.accessed]) where
// that is the same on every row, and unknown otherwise. It is unknown as well
// beside a failed source, and where check/resource denies write and an isolated
// policy can apply to it: check/resource denies both a decision that is DENY and
// one that is unknown.
func (m *rowModel) access(atom string) valueSet {
	if m.resource || len(m.s.failed()) > 0 {
		return canBeOther
	}
	var allowed, denied bool
	for _, c := range m.checks {
		for _, row := range m.rows {
			if c.accessed.allowsTo(m.t, "write", m.s, row) {
				allowed = true
			} else {
				denied = true
			}
		}
	}
	switch {
	case denied && (allowed || m.isolatedWrite):
		return canBeOther
	case allowed == strings.HasPrefix(atom, "subject allowed"):
		return canHold
	}
	return canFail
}

// iterateOf is the list an iterate walks and its combining algorithm.
func iterateOf(t *testing.T, iterate string) (over, alg string) {
	t.Helper()
	var it struct{ Foreach, CombiningAlgorithm string }
	if err := json.Unmarshal([]byte(iterate), &it); err != nil {
		t.Fatalf("iterate %s: %v", iterate, err)
	}
	return it.Foreach, it.CombiningAlgorithm
}

// probeKey names a probe: the comparison, whether it stands in a target, and
// whether an iterate over the permission scope encloses it.
type probeKey struct {
	atom           string
	target, inPass bool
}

// treeHasDialectDiff reports whether any rule of tr carries a predicate whose
// availability differs across the filter dialects.
func treeHasDialectDiff(tr *genTree) bool {
	diff := false
	tr.eachSet(func(s *genSet) {
		for _, p := range s.policies {
			for _, r := range p.rules {
				if r.pred == nil {
					continue
				}
				_, custom := customPredicates[r.pred.name]
				if s.simplified || !custom || r.pred.rsql == "" || r.pred.sql == "" || r.pred.mongo == "" ||
					r.pred.querydsl == "" || strings.Contains(r.pred.rsql, "=like=") {
					diff = true
				}
			}
		}
	})
	return diff
}

// probeValue names one value of a probe.
type probeValue struct {
	probe   probeKey
	subject string
	row     [5]string
	pass    int
}

var (
	probes      sync.Map // probeKey to func() *diffCheck
	probeValues sync.Map // probeValue to valueSet
)

// probeRowKey identifies row by the columns that atom reads, so probes that do
// not depend on unread columns share their cached result without allocating.
func probeRowKey(atom string, row diffRow) [5]string {
	if row.resource != "" {
		return [5]string{4: row.resource}
	}
	if !strings.Contains(atom, "resource") {
		return [5]string{}
	}
	if strings.Contains(atom, "resource ") || strings.HasSuffix(atom, "resource") {
		return [5]string{4: row.name}
	}
	var key [5]string
	for i, col := range [4]string{"a", "b", "c", "d"} {
		if strings.Contains(atom, "resource."+col) {
			if v, ok := row.cols[col]; ok {
				key[i] = v
			} else {
				key[i] = "\x00"
			}
		}
	}
	return key
}

// probe is the value check/resource gives atom for the subject on row, read
// from three sets of one rule: under DENY_UNLESS_PERMIT an ALLOW rule permits
// only where the comparison holds, under PERMIT_UNLESS_DENY a DENY rule
// permits only where it fails, and there an ALLOW rule permits unless a failed
// source leaves it unknown (ADR-0098 R11).
func (m *rowModel) probe(atom string, target bool, pass int, row diffRow) valueSet {
	if v, ok := map[string]valueSet{"true": canHold, "false": canFail}[atom]; ok {
		return v
	}
	key := probeKey{atom, target, pass >= 0}
	at := probeValue{key, m.s.name, probeRowKey(atom, row), pass}
	if v, ok := probeValues.Load(at); ok {
		return v.(valueSet)
	}
	made, _ := probes.LoadOrStore(key, sync.OnceValue(func() *diffCheck { return newProbe(m.t, key) }))
	c := made.(func() *diffCheck)()
	if c == nil {
		m.t.Fatalf("check/resource refuses the comparison %q of a tree it generates", atom)
	}
	s := m.s
	if pass >= 0 {
		s.scope = &Scope{Passes: s.scope.Passes[pass : pass+1]}
	}
	v := canBeOther
	switch {
	case c.allowsTo(m.t, "holds", s, row):
		v = canHold
	case c.allowsTo(m.t, "fails", s, row):
		v = canFail
	case !c.allowsTo(m.t, "vetoes", s, row):
		v = canBeFailed
	}
	probeValues.Store(at, v)
	return v
}

// newProbe generates the sets [rowModel.probe] reads, each for the operation
// it is asked by; nil where the generator refuses them.
func newProbe(t *testing.T, key probeKey) *diffCheck {
	set := func(operation, alg, effect string) *genSet {
		policyTarget, cond := "true", genAtom(key.atom)
		if key.target {
			policyTarget, cond = key.atom, nil
		}
		s := &genSet{id: operation, target: "operation == '" + operation + "'", alg: alg, policies: []*genPolicy{
			{id: "p" + operation, target: policyTarget, alg: alg, rules: []*genRule{
				{id: "r" + operation, target: "true", effect: effect, cond: cond}}}}}
		if key.inPass {
			s.iterate = fmt.Sprintf(`{"foreach": "subject.permissionScope", "combiningAlgorithm": %q}`, alg)
		}
		return s
	}
	tr := &genTree{sets: []*genSet{set("holds", "DENY_UNLESS_PERMIT", "ALLOW"), set("fails", "PERMIT_UNLESS_DENY", "DENY"),
		set("vetoes", "PERMIT_UNLESS_DENY", "ALLOW")}}
	tree, err := tr.export()
	if err != nil {
		return nil
	}
	mod, err := Generate(tree, table(t), DefaultOptions())
	if err != nil {
		return nil
	}
	return &diffCheck{m: mod, pq: prepareAllow(t, mod)}
}

// rowsReadBy are the rows of [diffRows] without those that differ from an
// earlier one only in columns tr does not read.
func rowsReadBy(tr *genTree) []diffRow {
	folded := tr.folded(false, nil)
	var read []string
	for _, col := range []string{"a", "b", "c", "d"} {
		if folded.reads("resource." + col) {
			read = append(read, col)
		}
	}
	seen := map[string]bool{}
	var out []diffRow
	for _, r := range diffRows {
		var key strings.Builder
		for _, col := range read {
			v, ok := r.cols[col]
			fmt.Fprintf(&key, "%s %t,", v, ok)
		}
		if !seen[key.String()] {
			seen[key.String()] = true
			out = append(out, r)
		}
	}
	return out
}

// checkFilterPairs are the trees of two one-rule policies in a nested set,
// for every algorithm of each of the four nodes and every pair of effects,
// keyed pairs/<algorithm of the outer set> over <algorithm of the nested set>.
func checkFilterPairs() []checkFilterCase {
	effects := []string{"ALLOW", "DENY"}
	preds := []*genPredicate{&genPredicates[0], &genPredicates[2]}
	var cases []checkFilterCase
	for _, outer := range genAlgorithms {
		for _, inner := range genAlgorithms {
			for i := range 64 {
				n := &genSet{id: "n", target: "true", alg: inner}
				for j, digits := range []int{i % 8, i / 8} {
					n.policies = append(n.policies, &genPolicy{id: fmt.Sprintf("p%d", j), target: "true",
						alg: genAlgorithms[digits%4], rules: []*genRule{{id: fmt.Sprintf("r%d", j), target: "true",
							effect: effects[digits/4], pred: preds[j]}}})
				}
				cases = append(cases, checkFilterCase{key: fmt.Sprintf("pairs/%s over %s", outer, inner),
					tree: &genTree{sets: []*genSet{{id: "s", target: "resourceType == 'doc'", alg: outer, nested: []*genSet{n}}}}})
			}
		}
	}
	return cases
}

// layered draws a set whose nested sets hold policies, and some of them sets of
// their own, with an algorithm drawn at each level and a predicate on nearly
// every rule. A few policies have no rule. With unknowns, targets and
// conditions are drawn too, among them the condition that equals the predicate
// of its rule; without, the algorithms alone decide the rows, so rows pass
// through every level.
func layered(g *treeGen, unknowns bool) *genTree {
	target := func() string {
		if !unknowns {
			return "true"
		}
		return pick(g, []string{"true", "true", "true", "false", "resource.d == 'y'", "subject.g == 'x'"})
	}
	cond := func() *genCond {
		if !unknowns || g.rnd.IntN(2) == 0 {
			return nil
		}
		return pick(g, []*genCond{genAtom("false"), genAtom("resource.a == 'y'"), genAtom("subject.g == 'x'"),
			{op: "and", l: genAtom("subject.g == 'x'"), r: genAtom("resource.a == 'y'")}})
	}
	policies := func(n int) (ps []*genPolicy) {
		for range n {
			p := &genPolicy{id: g.next("p"), target: target(), alg: pick(g, genAlgorithms)}
			rules := g.rnd.IntN(2) + 1
			if g.rnd.IntN(10) == 0 {
				rules = 0
			}
			for range rules {
				r := &genRule{id: g.next("r"), target: target(), effect: pick(g, []string{"ALLOW", "ALLOW", "DENY"}),
					cond: cond()}
				if g.rnd.IntN(8) > 0 {
					r.pred = &genPredicates[g.rnd.IntN(len(genPredicates))]
				}
				p.rules = append(p.rules, r)
			}
			ps = append(ps, p)
		}
		return ps
	}
	s := &genSet{id: g.next("s"), target: "resourceType == 'doc'", alg: pick(g, genAlgorithms)}
	if g.rnd.IntN(4) == 0 {
		s.policies = policies(1)
	}
	for range g.rnd.IntN(3)/2 + 1 {
		n := &genSet{id: g.next("s"), target: target(), alg: pick(g, genAlgorithms), policies: policies(g.rnd.IntN(2) + 1)}
		if g.rnd.IntN(4) == 0 {
			n.nested = []*genSet{{id: g.next("s"), target: target(), alg: pick(g, genAlgorithms),
				policies: policies(g.rnd.IntN(2) + 1)}}
		}
		s.nested = append(s.nested, n)
	}
	return &genTree{sets: []*genSet{s}}
}

// layeredCheckFilterCases draws n trees of [layered] from seed, keyed
// layered/<i>; half of them hold unknown targets and conditions.
func layeredCheckFilterCases(seed uint64, n int) []checkFilterCase {
	g := newTreeGen(seed)
	var cases []checkFilterCase
	for i := range n {
		cases = append(cases, checkFilterCase{key: fmt.Sprintf("layered/%d", i), tree: layered(g, i%2 == 1)})
	}
	return cases
}

// scopePredicate selects the rows of a pass of the permission scope: its k is
// the list of one value.
var scopePredicate = genPredicate{"a==k", `a==${subject.permissionScope.k}`, `a = ${subject.permissionScope.k}`,
	`"a": {"$in": ${subject.permissionScope.k}}`, `a.eq(${subject.permissionScope.k})`}

// scopeSubjects are subjects whose permission scope holds a pass for each of
// the values of k, and one whose scope failed.
func scopeSubjects(t *testing.T) []diffSubject {
	t.Helper()
	of := func(name string, ks ...string) diffSubject {
		s := newDiffSubject(t, "x", "x", "x")
		s.name += " scope=" + name
		s.scope = &Scope{Passes: []map[string]Resolved{}}
		for _, k := range ks {
			s.scope.Passes = append(s.scope.Passes, map[string]Resolved{
				`["subj","permissionScope.k"]`: resolved(t, "VALUE", `["`+k+`"]`)})
			s.scope.grants = append(s.scope.grants, map[string][]jsonvalue.Value{"k": {k}})
		}
		return s
	}
	failed := of("failed")
	failed.scope = &Scope{Failed: true}
	return []diffSubject{of("[]"), of("[y]", "y"), of("[y],[z]", "y", "z"), failed}
}

// scopeCheckFilterCases are the trees of a set that iterates over the
// permission scope, for every algorithm of the outer set, of the iterate, and
// of its policy, keyed iterate/<algorithm of the outer set> over <algorithm of
// the iterate>, and trees that compare the scope outside an iterate, where a
// comparison in a target is false (ADR-0098 R21).
func scopeCheckFilterCases() []checkFilterCase {
	const holdsY = "subject.permissionScope.k CONTAINS 'y'"
	var cases []checkFilterCase
	add := func(key string, set *genSet) {
		cases = append(cases, checkFilterCase{key: key, tree: &genTree{sets: []*genSet{set}}})
	}
	for _, outer := range genAlgorithms {
		for _, over := range genAlgorithms {
			for _, alg := range genAlgorithms {
				for _, r := range []genRule{
					{target: "true", effect: "ALLOW", pred: &scopePredicate},
					{target: "true", effect: "DENY", pred: &scopePredicate},
					{target: holdsY, effect: "ALLOW", pred: &genPredicates[2]},
					{target: "true", effect: "DENY", cond: genAtom(holdsY)},
				} {
					r.id = "r"
					add(fmt.Sprintf("iterate/%s over %s", outer, over), &genSet{id: "s", target: "resourceType == 'doc'",
						alg: outer, nested: []*genSet{{id: "n", target: "true", alg: alg,
							iterate:  fmt.Sprintf(`{"foreach": "subject.permissionScope", "combiningAlgorithm": %q}`, over),
							policies: []*genPolicy{{id: "p", target: "true", alg: alg, rules: []*genRule{&r}}}}}})
				}
			}
		}
	}
	for _, target := range []string{"resource.a == 'y'", holdsY, "resource.a == 'y' OR " + holdsY, "resource.a == 'y' AND " + holdsY} {
		for _, pred := range []*genPredicate{nil, &genPredicates[0]} {
			name := "no predicate"
			if pred != nil {
				name = "the predicate " + pred.name
			}
			add(fmt.Sprintf("scope outside iterate/a DENY rule with the target %s and %s", target, name),
				&genSet{id: "s", target: "resourceType == 'doc'", alg: "DENY_OVERRIDES", policies: []*genPolicy{
					{id: "p0", target: "true", alg: "DENY_UNLESS_PERMIT", rules: []*genRule{{id: "r0", target: "true", effect: "ALLOW"}}},
					{id: "p1", target: "true", alg: "DENY_OVERRIDES", rules: []*genRule{
						{id: "r1", target: target, effect: "DENY", pred: pred}}}}})
		}
	}
	for _, target := range []string{"resource.d == 'y'", "subject.g == 'y'"} {
		for _, over := range genAlgorithms {
			for _, alg := range genAlgorithms {
				for _, effect := range []string{"ALLOW", "DENY"} {
					r := &genRule{id: "r", target: "true", effect: effect, pred: &scopePredicate}
					add(fmt.Sprintf("iterate under the target %s/%s over %s", target, over, alg),
						&genSet{id: "s", target: "resourceType == 'doc'", alg: "DENY_UNLESS_PERMIT",
							nested: []*genSet{{id: "n", target: target, alg: alg,
								iterate:  fmt.Sprintf(`{"foreach": "subject.permissionScope", "combiningAlgorithm": %q}`, over),
								policies: []*genPolicy{{id: "p", target: "true", alg: alg, rules: []*genRule{r}}}}}})
				}
			}
		}
	}
	return cases
}

// nestedScopeCheckFilterCases are the trees of a set with iterate over the
// permission scope whose nested set reads a pass, for every algorithm of the
// iterate and of the nested set, keyed nested sets/<algorithm of the iterate>
// over <algorithm of the nested set>. The nested set reads the pass in its
// target, in the target of its policy, in a condition, and in a predicate.
func nestedScopeCheckFilterCases() []checkFilterCase {
	const holdsY = "subject.permissionScope.k CONTAINS 'y'"
	var cases []checkFilterCase
	for _, over := range genAlgorithms {
		for _, alg := range genAlgorithms {
			for _, tc := range []struct {
				set, policy string
				rule        genRule
			}{
				{holdsY, "true", genRule{effect: "ALLOW", pred: &genPredicates[0]}},
				{holdsY, "true", genRule{effect: "DENY", pred: &genPredicates[0]}},
				{"true", holdsY, genRule{effect: "ALLOW", pred: &genPredicates[0]}},
				{"true", "true", genRule{effect: "DENY", cond: genAtom(holdsY)}},
				{"true", "true", genRule{effect: "ALLOW", pred: &scopePredicate}},
				{"true", "true", genRule{effect: "DENY", pred: &scopePredicate}},
			} {
				r := tc.rule
				r.id, r.target = "r", "true"
				inner := &genSet{id: "i", target: tc.set, alg: alg,
					policies: []*genPolicy{{id: "p", target: tc.policy, alg: alg, rules: []*genRule{&r}}}}
				cases = append(cases, checkFilterCase{key: fmt.Sprintf("nested sets/%s over %s", over, alg), named: true,
					tree: &genTree{sets: []*genSet{{id: "s", target: "resourceType == 'doc'", alg: "DENY_UNLESS_PERMIT",
						nested: []*genSet{{id: "n", target: "true", alg: over,
							iterate: fmt.Sprintf(`{"foreach": "subject.permissionScope", "combiningAlgorithm": %q}`, over),
							nested:  []*genSet{inner}}}}}}})
			}
		}
	}
	return cases
}

// emptyPolicyCheckFilterCases are the trees of a policy without rules beside a
// policy that allows the rows of a predicate, for every algorithm of the set
// and of the policy and under each kind of target, keyed empty
// policy/<algorithm of the policy> under <algorithm of the set>.
func emptyPolicyCheckFilterCases() []checkFilterCase {
	var cases []checkFilterCase
	for _, outer := range genAlgorithms {
		for _, alg := range genAlgorithms {
			for _, target := range []string{"true", "operation == 'write'", "subject.g == 'x'", "resource.d == 'y'"} {
				cases = append(cases, checkFilterCase{key: fmt.Sprintf("empty policy/%s under %s", alg, outer), named: true,
					tree: &genTree{sets: []*genSet{{id: "s", target: "resourceType == 'doc'", alg: outer, policies: []*genPolicy{
						{id: "p0", target: "true", alg: "PERMIT_OVERRIDES",
							rules: []*genRule{{id: "r0", target: "true", effect: "ALLOW", pred: &genPredicates[0]}}},
						{id: "p1", target: target, alg: alg}}}}}})
			}
		}
	}
	return cases
}

// operatorText spells the operators whose spelling is not their name.
var operatorText = map[policyir.Operator]string{policyir.OpEQ: "==", policyir.OpNE: "!=", policyir.OpLT: "<",
	policyir.OpLE: "<=", policyir.OpGT: ">", policyir.OpGE: ">="}

// rowForms are the forms in which a comparison reads the row: a column, the
// whole resource, and a path that ends in a dot.
var rowForms = []string{"resource.a", "resource", "resource.a."}

// comparisonsOf are the comparisons of subject.g and of each of [rowForms]
// with the operator op, on each side it has.
func comparisonsOf(op policyir.Operator) []string {
	text, ok := operatorText[op]
	if !ok {
		text = strings.ReplaceAll(string(op), "_", " ")
	}
	var out []string
	add := func(right string) {
		for _, left := range append([]string{"subject.g"}, rowForms...) {
			out = append(out, left+" "+text+right)
		}
	}
	switch {
	case op.Unary():
		add("")
		return out
	case op == policyir.OpMatch || op == policyir.OpNotMatch:
		add(" ^y$")
		return out
	case op.TakesList():
		out = append(out, "subject.g "+text+" 'y', 'z'")
	default:
		out = append(out, "subject.g "+text+" 'y'")
	}
	for _, row := range rowForms {
		out = append(out, row+" "+text+" subject.g", "subject.g "+text+" "+row)
	}
	return out
}

// operatorShapes are the places a comparison takes in a tree beside a policy
// that allows every row or the rows of a predicate.
var operatorShapes = []func(comparison string) *genSet{
	func(c string) *genSet {
		return oneRuleBeside("DENY_UNLESS_PERMIT", nil, "true", genRule{target: "true", effect: "ALLOW", cond: genAtom(c)})
	},
	func(c string) *genSet {
		return oneRuleBeside("PERMIT_UNLESS_DENY", nil, "true", genRule{target: "true", effect: "ALLOW", cond: genAtom(c)})
	},
	func(c string) *genSet {
		return oneRuleBeside("PERMIT_UNLESS_DENY", &genPredicates[0], "true", genRule{target: "true", effect: "DENY", cond: genAtom(c)})
	},
	func(c string) *genSet {
		return oneRuleBeside("DENY_OVERRIDES", nil, c, genRule{target: "true", effect: "DENY"})
	},
	func(c string) *genSet {
		return oneRuleBeside("DENY_OVERRIDES", nil, "true", genRule{target: c, effect: "DENY", pred: &genPredicates[0]})
	},
}

// besideRowShapes are the conditions of a rule that joins a comparison and
// one of a column, for each effect, with and without a predicate, beside the
// places of [operatorShapes]: the comparison alone under an ALLOW rule with a
// predicate is the first.
func besideRowShapes(c string) []*genSet {
	out := []*genSet{oneRuleBeside("DENY_UNLESS_PERMIT", &genPredicates[3], "true", genRule{target: "true", effect: "ALLOW",
		pred: &genPredicates[0], cond: genAtom(c)})}
	for _, op := range []string{"and", "or"} {
		for _, pred := range []*genPredicate{nil, &genPredicates[0]} {
			cond := &genCond{op: op, l: genAtom(c), r: genAtom("resource.b == 'y'")}
			out = append(out,
				oneRuleBeside("DENY_UNLESS_PERMIT", &genPredicates[3], "true",
					genRule{target: "true", effect: "ALLOW", pred: pred, cond: cond}),
				oneRuleBeside("DENY_OVERRIDES", nil, "true",
					genRule{target: "true", effect: "DENY", pred: pred, cond: cond}))
		}
	}
	return out
}

// oneRuleBeside is a set of the algorithm alg with a policy of the rule r
// under target, beside a policy that allows the rows of allowed, or every row
// where it is nil.
func oneRuleBeside(alg string, allowed *genPredicate, target string, r genRule) *genSet {
	r.id = "r1"
	return &genSet{id: "s", target: "resourceType == 'doc'", alg: alg, policies: []*genPolicy{
		{id: "p0", target: "true", alg: "PERMIT_OVERRIDES", rules: []*genRule{{id: "r0", target: "true", effect: "ALLOW", pred: allowed}}},
		{id: "p1", target: target, alg: alg, rules: []*genRule{&r}}}}
}

// operatorCheckFilterCases are the trees of every comparison operator in each
// of [operatorShapes], keyed operators/<comparison>.
func operatorCheckFilterCases() []checkFilterCase {
	var cases []checkFilterCase
	for _, op := range policyir.Operators() {
		for _, c := range comparisonsOf(op) {
			for _, shape := range operatorShapes {
				cases = append(cases, checkFilterCase{key: "operators/" + c,
					tree: &genTree{sets: []*genSet{shape(c)}}, named: true})
			}
			for _, set := range besideRowShapes(c) {
				cases = append(cases, checkFilterCase{key: "operators/" + c, tree: &genTree{sets: []*genSet{set}}, named: true})
			}
		}
	}
	return cases
}

// valueSubjects are subjects whose PIP g is in each state a GENERAL PIP can
// have, among them lists with a null beside the value of a row.
func valueSubjects(t *testing.T) []diffSubject {
	t.Helper()
	values := map[spectables.State][]string{
		spectables.StateError:     {""},
		spectables.StatePIPNull:   {""},
		spectables.StatePIPEmpty:  {""},
		spectables.StateValue:     {`"y"`, `["y","z"]`, `[null,"y"]`, `null`, `3`},
		spectables.StateSingleOdd: {`[null]`, `[true]`},
	}
	dom, ok := table(t).Domain(spectables.KindPIPGeneral)
	if !ok {
		t.Fatalf("the tables have no domain of %s", spectables.KindPIPGeneral)
	}
	var out []diffSubject
	for _, st := range dom.States {
		if st == spectables.StateAbsent {
			// only a request without a subject gives it
			continue
		}
		if len(values[st]) == 0 {
			t.Errorf("no subject has a PIP in state %s: add a value of it", st)
		}
		for _, v := range values[st] {
			s := newDiffSubject(t, "x", "x", "x")
			s.g, s.name = string(st), fmt.Sprintf("g=%s %s", st, v)
			s.values[`["subj","g"]`] = resolved(t, string(st), v)
			out = append(out, s)
			if strings.Contains(v, ",") {
				several := newDiffSubject(t, "x", "x", "x")
				several.g, several.name = s.g, s.name+", several values"
				several.values[`["subj","g"]`] = asPIPList(s.values[`["subj","g"]`])
				out = append(out, several)
			}
		}
	}
	return out
}

// substitutedID and literalText are predicates of RSQL alone whose texts are equal
// for the subject of [sameTextSubject]. The condition substitutedID stands for
// compares the column a with the whole id.
var (
	substitutedID = genPredicate{name: "a==id", rsql: `a==${subject.id}`}
	literalText   = genPredicate{name: "a==y or b==y", rsql: `a==y,b==y`}
)

func sameTextSubject(t *testing.T) diffSubject {
	t.Helper()
	s := newDiffSubject(t, "x", "x", "x")
	s.name = "id=y,b==y"
	s.values[`["subj","id"]`] = resolved(t, "VALUE", `"y,b==y"`)
	return s
}

// sameTextCheckFilterCases are two DENY rules of one policy whose predicates
// have one text for the subject of [sameTextSubject], with one ruleId and with
// two.
func sameTextCheckFilterCases() []checkFilterCase {
	var cases []checkFilterCase
	for name, ids := range map[string][2]string{"one ruleId": {"r", "r"}, "two ruleIds": {"r1", "r2"}} {
		cases = append(cases, checkFilterCase{key: "predicates of one text/" + name, named: true,
			tree: &genTree{sets: []*genSet{{id: "s", target: "resourceType == 'doc'", alg: "PERMIT_UNLESS_DENY",
				policies: []*genPolicy{{id: "p", target: "true", alg: "PERMIT_UNLESS_DENY", rules: []*genRule{
					{id: ids[0], target: "true", effect: "DENY", pred: &substitutedID},
					{id: ids[1], target: "true", effect: "DENY", pred: &literalText}}}}}}}})
	}
	return cases
}
