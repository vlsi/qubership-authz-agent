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

	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

var errUndeclared = errors.New("the PIP is not declared")

// leafRails are the two rails of a leaf: the clauses where it is true and the
// clauses where it is false. A request on neither rail leaves the leaf
// undefined; threeValued is set when such a request exists.
type leafRails struct {
	t, f        dnf
	threeValued bool
	// subjectOnly is set when every expression reads only the subject's
	// projected attributes, so that the leaf can join a subject group.
	subjectOnly bool
	// failed holds where the leaf is unknown because a value it reads
	// failed on the request: a point of a side at the failure of its source
	// whose outcome depends on the source's value, a PIP that is not
	// declared, or a value on which the specification's cell is ERR, such
	// as IS EMPTY over a null PIP body or CONTAINS over a list with a null
	// element, where legacy fails the decision though the source answered.
	// It is false for a leaf that reads no such value.
	failed dnf
	// row is set on a leaf over the resource in check/filter whose outcome
	// may differ from row to row: its rails hold what it is on every row, and
	// where none holds, it is true on the rows it matches.
	row bool
	// undecided is set on subject allowed or denied over a decision that
	// may be unknown (item 4 of ADR-0098): where the leaf is neither true
	// nor false, it is an unknown value, not a failed one. unknown holds
	// there; it is false for any other leaf.
	undecided bool
	unknown   dnf
	// noValue is set where a call of nc.list.compare in a rail may have no
	// value, which leaves the leaf on no rail ([gen.maybeNoValue]).
	noValue bool
	// operands are the sides of a comparison that read a reference of the
	// request; nil for a leaf that is decided whatever the request holds.
	operands []*side
}

// decided reports whether the leaf has one outcome for every request.
func (l leafRails) decided() bool { return l.t.isTrue() || l.f.isTrue() || l.failed.isTrue() }

// refs are the references whose record may leave a comparison on no rail; nil
// for one over the resource in check/filter, which is unknown wherever no rail
// holds.
func (l leafRails) refs() []*Ref {
	if l.row {
		return nil
	}
	var out []*Ref
	for _, s := range l.operands {
		out = append(out, s.ref)
	}
	return out
}

// undefined reports whether a request may leave the leaf neither true nor
// false.
func (l leafRails) undefined() bool { return l.threeValued || l.noValue }

// comparesLists reports whether a rail of the leaf calls nc.list.compare.
func (l leafRails) comparesLists() bool {
	calls := func(d dnf) bool {
		return slices.ContainsFunc(d, func(c clause) bool {
			return slices.ContainsFunc(c, func(e expr) bool { return strings.HasPrefix(e.text, ListCompareDecl.Name+"(") })
		})
	}
	return calls(l.t) || calls(l.f)
}

type point struct {
	st spectables.State
	cl spectables.Class
}

func (p point) spec(k spectables.Kind) spectables.Point {
	return spectables.Point{Kind: k, State: p.st, Class: p.cl}
}

// points lists the (state, class) pairs the side can be in at this leaf.
func (s *side) points() []point {
	switch {
	case s.lit != nil:
		return []point{{spectables.StateValue, s.lit.class}}
	case s.isPattern():
		return []point{{spectables.StateValue, spectables.ClassString}}
	case s.fixed != "":
		return []point{{s.fixed, ""}}
	}
	var out []point
	for _, st := range s.ref.domain.States {
		if st != spectables.StateValue {
			out = append(out, point{st, ""})
			continue
		}
		for _, cl := range s.ref.domain.Classes {
			out = append(out, point{st, cl})
		}
	}
	return out
}

// use tracks both the fields required by this comparison and the union
// needed when generating the module.
func (s *side) use(f string) {
	bit := fieldBit(f)
	s.read |= bit
	s.ref.read |= bit
}

// field is the expression that reads one field of the side's value record.
func (s *side) field(f string) string {
	s.use(f)
	if s.ref.Network {
		return "p_" + s.ref.Var + "." + f
	}
	if s.ref.Pass {
		return "p." + f + refIndex(s.ref.ID)
	}
	return "input." + f + refIndex(s.ref.ID)
}

// check is an expression that reads the field f of the side and no other field
// of a record: format holds the place of the field.
func (s *side) check(f, format string, about fact, t *test) expr {
	return expr{cls: s.cls(clsCheck), text: fmt.Sprintf(format, s.field(f)), fact: about,
		reads: fieldReads{s.ref.ID, fieldBit(f)}, test: t}
}

// bind is the clause that binds the record of a network PIP or of a lazily
// read resource path, empty for any other side.
func (s *side) bind() clause {
	if s.ref == nil || !s.ref.Network {
		return nil
	}
	if s.ref.Path != "" {
		return clause{{cls: clsPath, text: fmt.Sprintf("p_%s := path_%s", s.ref.Var, s.ref.Var)}}
	}
	if s.ref.pip != nil {
		return clause{{cls: clsBuiltin, text: fmt.Sprintf("p_%s := pip_%s", s.ref.Var, s.ref.Var)}}
	}
	if s.ref.ent != nil {
		return clause{{cls: clsBuiltin, text: fmt.Sprintf("p_%s := ent_%s", s.ref.Var, s.ref.Var)}}
	}
	panic(fmt.Sprintf("regogen: network reference %s has no path, PIP, or entitlements source", s.ref.ID))
}

// cls is the class of a check of the side that has the class c, clsCheck or
// lower, over any operand: before the other checks for the type and the
// operation, and after the binding for a resource path or a source.
func (s *side) cls(c int) int {
	switch {
	case s.ref == nil:
		return c
	case s.row:
		return clsRow
	case s.kind == spectables.KindOperation || s.kind == spectables.KindResourceType:
		return c - clsIndexEq + clsTargetEq
	case !s.ref.Network:
		return c
	case s.ref.Path != "":
		return clsAfterPath
	}
	return clsAfterBuilt
}

// pairCls is the class of a check that reads both sides.
func pairCls(L, R *side) int {
	switch {
	case L.ref == nil:
		return R.cls(clsCheck)
	case R.ref == nil:
		return L.cls(clsCheck)
	}
	return max(L.cls(clsCheck), R.cls(clsCheck))
}

// at is the clause that holds exactly when the side is at the point; empty
// when the side has no other point.
func (s *side) at(p point) clause {
	if s.ref == nil || len(s.points()) == 1 {
		return nil
	}
	if p.st != spectables.StateValue {
		return conj(s.bind(), clause{s.check(fieldState, fmt.Sprintf("%%s == %q", p.st),
			fact{ref: s.ref.ID, field: factState, val: string(p.st)},
			refTest(s, &test{kind: "state", val: string(p.st)}))})
	}
	return conj(s.bind(), clause{s.check(fieldClass, fmt.Sprintf("%%s == %q", p.cl),
		fact{ref: s.ref.ID, field: factClass, val: string(p.cl)}, refTest(s, &test{kind: "cls", val: string(p.cl)}))})
}

// compare builds the rails of a comparison. In check/filter a comparison over
// the resource is a leaf over the rows ([gen.compareRows]). In a target, a
// comparison with subject.permissionScope outside an iterate is false whatever
// the other operand holds (ADR-0098 R21).
func (g *gen) compare(c policyir.Compare, ctx spectables.Context) (leafRails, error) {
	L, R, err := g.sides(c)
	scopeInTarget := targetPlaces[ctx.Place] && (readsScope(c.Left) || readsScope(c.Right))
	rows := g.filter && (readsResource(c.Left) || readsResource(c.Right))
	switch {
	case errors.Is(err, errUndeclared):
		g.reportLeaf(leafText(c), nil)
		if scopeInTarget {
			return leafRails{f: dnfTrue}, nil
		}
		return leafRails{threeValued: true, failed: dnfTrue, row: rows}, nil
	case err != nil:
		return leafRails{}, err
	}
	cells, err := g.cellsOf(spectables.Operator(c.Op), L, R, ctx)
	if err != nil {
		return leafRails{}, err
	}
	switch {
	case scopeInTarget:
		g.reportLeaf(leafText(c), nil)
		return leafRails{f: dnfTrue}, nil
	case rows:
		// check/filter has no resource: what a comparison over it gives
		// row by row is the predicate's part of the answer
		g.reportLeaf(leafText(c), nil)
		return g.compareRows(spectables.Operator(c.Op), L, R, cells)
	}
	rails, _, templates, err := g.rails(spectables.Operator(c.Op), L, R, cells)
	if err != nil {
		return leafRails{}, err
	}
	if g.opt.Report {
		g.reportLeaf(leafText(c), reportCells(L, R, L.points(), rightPoints(R), cells, templates))
	}
	return rails, nil
}

// leafText is a comparison as the report names its leaf.
func leafText(c policyir.Compare) string {
	leaf := policyir.FormatOperand(c.Left) + " " + opText(spectables.Operator(c.Op))
	if c.Right != nil {
		leaf += " " + policyir.FormatOperand(c.Right)
	}
	return leaf
}

// readsScope reports whether o is subject.permissionScope itself, which a
// condition reads only outside an iterate: inside one it reads a
// [policyir.PassValue].
func readsScope(o policyir.Operand) bool {
	s, ok := o.(policyir.Subject)
	return ok && s.Attr == policyir.SubjectPermissionScope
}

// sides builds the operands of a comparison; R is nil for a unary operator.
func (g *gen) sides(c policyir.Compare) (L, R *side, err error) {
	build := func(o policyir.Operand, name string) (*side, error) {
		if res, ok := o.(policyir.Resource); ok && g.filter {
			return g.rowSide(res, name)
		}
		return g.side(o)
	}
	if L, err = build(c.Left, "left"); err != nil || c.Right == nil {
		return L, nil, err
	}
	R, err = build(c.Right, "right")
	return L, R, err
}

// rightPoints are the points of the right side, one empty point for a unary
// operator.
func rightPoints(R *side) []point {
	if R == nil {
		return []point{{}}
	}
	return R.points()
}

// cellsOf returns the specification's cell for each pair of points of the
// sides. A cell that is unsupported or a bad request is a generation error.
func (g *gen) cellsOf(op spectables.Operator, L, R *side, ctx spectables.Context) ([][]spectables.Cell, error) {
	lps, rps := L.points(), rightPoints(R)
	cells := make([][]spectables.Cell, len(lps))
	for i, lp := range lps {
		cells[i] = make([]spectables.Cell, len(rps))
		for j, rp := range rps {
			key := spectables.Key{Op: op, Left: lp.spec(L.kind), Context: ctx}
			if R != nil {
				key.Right = rp.spec(R.kind)
			}
			cell, err := g.comparisonCell(key)
			if err != nil {
				return nil, err
			}
			switch cell.Outcome {
			case spectables.OutcomeUnsupported, spectables.OutcomeBadRequest:
				return nil, gap(FormSpecification, fmt.Errorf("%s(%s %v, %s %v) at %s: the specification answers %s",
					op, L.kind, lp, kindOf(R), rps[j], ctx.Place, cell.Outcome))
			}
			cells[i][j] = cell
		}
	}
	g.stats.Lookups += len(lps) * len(rps)
	return cells, nil
}

// compareRows is the leaf of check/filter for a comparison over the resource.
// Its rails hold what the comparison gives on every row: true or false where
// it is so at every point of the row, and failed where a source that failed, or
// a value of a source that fails the comparison, leaves it unknown at some
// point of the row (ADR-0098 R11), or where it is unknown at every point at
// which the row holds a value. Where no rail holds, the outcome differs from
// row to row and is the predicate's to decide. A comparison that one rail
// decides for every request is an ordinary leaf.
func (g *gen) compareRows(op spectables.Operator, L, R *side, cells [][]spectables.Cell) (leafRails, error) {
	// the rails of a comparison read fields that the clauses holding on every
	// row do not, so they are built over copies of the sides, and the request
	// gets the fields those clauses read
	l, r := L.unread(), R.unread()
	rails, cause, _, err := g.rails(op, l, r, cells)
	if err != nil {
		return leafRails{}, err
	}
	onEvery := func(d dnf, points func(*side) []point) dnf {
		var ds []dnf
		for _, row := range rowsOf(l, r, points) {
			ds = append(ds, onRow(d, row))
		}
		return allOf(ds)
	}
	some := dnfFalse
	for _, row := range rowsOf(l, r, (*side).points) {
		some = union(some, onRow(cause, row))
	}
	out := leafRails{threeValued: true, row: true,
		t: onEvery(rails.t, (*side).points), f: onEvery(rails.f, (*side).points),
		failed: orTrue(union(some, onEvery(rails.failed, (*side).valuePoints)))}
	if out.t.isTrue() || out.f.isTrue() {
		return leafRails{t: out.t, f: out.f}, nil
	}
	use := func(s, read *side) {
		if s != nil && s.ref != nil && !s.row {
			s.useOf(read, out.t, out.f, out.failed)
			out.operands = append(out.operands, s)
		}
	}
	use(L, l)
	use(R, r)
	return out, nil
}

// unread is a copy of s over a copy of its reference, neither of which has a
// field read.
func (s *side) unread() *side {
	if s == nil || s.ref == nil {
		return s
	}
	c, r := *s, *s.ref
	c.ref, c.read, r.read = &r, fieldsKnown, fieldsKnown
	return &c
}

// useOf tracks the fields of s that the rails ds, which are built over the copy
// of it that [side.unread] returned, read. An expression that does not list the
// fields it reads counts as one that reads every field the copy has read. The
// mark of a list on the left of IS SUBSET, which no expression reads, comes
// with any field, since it decides whether the list has a record at all.
func (s *side) useOf(of *side, ds ...dnf) {
	var read fieldSet
	for _, d := range ds {
		for _, c := range d {
			for _, e := range c {
				switch {
				case e.cls == clsPath || e.cls == clsBuiltin:
				case e.reads.fields == 0:
					read |= of.read
				case e.reads.ref == s.ref.ID:
					read |= e.reads.fields
				}
			}
		}
	}
	if read != 0 {
		read |= of.read & fieldBit(fieldSubsetLeft)
	}
	s.read |= read
	s.ref.read |= read
}

// orTrue is d, or true where a clause of d asks for nothing.
func orTrue(d dnf) dnf {
	if slices.ContainsFunc(d, func(c clause) bool { return len(c) == 0 }) {
		return dnfTrue
	}
	return d
}

// valuePoints are the points of s where a row holds a value, rather than
// nothing, null, or an empty collection: all of them where none is.
func (s *side) valuePoints() []point {
	ps := slices.DeleteFunc(s.points(), func(p point) bool { return p.st != spectables.StateValue })
	if len(ps) == 0 {
		return s.points()
	}
	return ps
}

// rowsOf returns the points a row can be at, by the ID of the sides over it,
// where points gives those of one side.
func rowsOf(L, R *side, points func(*side) []point) []map[string]point {
	rows := []map[string]point{{}}
	for _, s := range []*side{L, R} {
		if s == nil || !s.row {
			continue
		}
		var next []map[string]point
		for _, row := range rows {
			for _, p := range points(s) {
				at := maps.Clone(row)
				at[s.ref.ID] = p
				next = append(next, at)
			}
		}
		rows = next
	}
	return rows
}

// onRow is the part of d that holds on every row at the points row: the
// checks of a point are decided, and a clause that reads anything else of the
// row is left out, since the filter does not hold the row's value.
func onRow(d dnf, row map[string]point) dnf {
	holds := func(e expr) bool {
		p, ok := row[e.fact.ref]
		switch {
		case !ok:
			return false
		case e.fact.field == factState:
			return e.fact.val == string(p.st)
		case e.fact.vals != nil:
			return slices.Contains(e.fact.vals, string(p.cl))
		}
		return e.fact.field == factClass && e.fact.val == string(p.cl)
	}
	out := dnf{}
	for _, c := range d {
		if slices.ContainsFunc(c, func(e expr) bool { return e.cls == clsRow && !holds(e) }) {
			continue
		}
		out = append(out, slices.DeleteFunc(slices.Clone(c), func(e expr) bool { return e.cls == clsRow }))
	}
	return orTrue(union(out))
}

// allOf is the conjunction of ds, with the clauses that each of them has kept
// whole rather than multiplied.
func allOf(ds []dnf) dnf {
	out := ds[0]
	for _, d := range ds[1:] {
		shared := func(in dnf) func(clause) bool {
			return func(c clause) bool {
				return slices.ContainsFunc(in, func(x clause) bool { return x.key() == c.key() })
			}
		}
		common := slices.DeleteFunc(slices.Clone(out), func(c clause) bool { return !shared(d)(c) })
		out = union(common, prod(slices.DeleteFunc(slices.Clone(out), shared(common)),
			slices.DeleteFunc(slices.Clone(d), shared(common))))
	}
	return orTrue(out)
}

// rails builds the rails of a comparison from the specification's cells, which
// it changes: the cells where a source failed get the outcomes [failedCells]
// gives them. A constant cell becomes a clause of the operands' states, and a
// cell whose outcome depends on the values becomes the template of the
// operator; without a template it is a generation error. cause is the part of
// the failed rail whose clauses name what fails: a side whose source failed, or
// the value that ends the comparison, such as a null element. templates names
// the template of each by_value cell for the report.
func (g *gen) rails(op spectables.Operator, L, R *side, cells [][]spectables.Cell) (rails leafRails, cause dnf,
	templates map[[2]int]string, err error) {
	lps, rps := L.points(), rightPoints(R)
	failedL, failedR := failedCells(cells, L, lps, R, rps)

	// unknownAll reports whether the leaf is unknown at the point i of the
	// left side whatever the right side holds
	unknownAll := func(i int) bool {
		return !slices.ContainsFunc(cells[i], func(c spectables.Cell) bool { return c.Outcome != spectables.OutcomeU })
	}
	// an operator of the CONTAINS family reads the elements of its left list, so
	// a value of the left source, such as a list with a null element, ends it at
	// some values of the right side and not at others
	endsL := false
	switch op {
	case spectables.OpContains, spectables.OpNotContains, spectables.OpContainsAny, spectables.OpNotContainsAny:
		endsL = !L.row
	}
	for i := range lps {
		if failedL[i] && unknownAll(i) {
			cause = union(cause, dnf{L.at(lps[i])})
			continue
		}
		for j := range rps {
			if (failedL[i] || failedR[j] || endsL) && cells[i][j].Outcome == spectables.OutcomeU {
				cause = union(cause, dnf{conj(L.at(lps[i]), rightAt(R, rps[j]))})
			}
		}
	}
	rails.failed = cause
	// add puts c on the rail of outcome o
	add := func(o spectables.Outcome, c clause) {
		switch o {
		case spectables.OutcomeT:
			rails.t = union(rails.t, dnf{c})
		case spectables.OutcomeF:
			rails.f = union(rails.f, dnf{c})
		case spectables.OutcomeU:
			rails.threeValued = true
			rails.failed = union(rails.failed, dnf{c})
		}
	}
	constant := func(cs []spectables.Cell) (spectables.Outcome, bool) {
		o := cs[0].Outcome
		for _, c := range cs {
			if c.Outcome != o || o == spectables.OutcomeByValue {
				return "", false
			}
		}
		return o, true
	}
	if g.opt.Report {
		templates = map[[2]int]string{}
	}
	if o, ok := constant(slices.Concat(cells...)); ok && o != spectables.OutcomeU {
		add(o, nil)
		return rails, cause, templates, nil
	}
	coveredL := make([]bool, len(lps))
	coveredR := make([]bool, len(rps))
	for j := range rps {
		col := make([]spectables.Cell, len(lps))
		for i := range lps {
			col[i] = cells[i][j]
		}
		if o, ok := constant(col); ok && R != nil && R.ref != nil {
			coveredR[j] = true
			add(o, R.at(rps[j]))
		}
	}
	for i := range lps {
		if coveredL[i] {
			continue
		}
		if o, ok := constant(cells[i]); ok {
			coveredL[i] = true
			add(o, L.at(lps[i]))
		}
	}
	for i, lp := range lps {
		if coveredL[i] {
			continue
		}
		for j, rp := range rps {
			if coveredR[j] {
				continue
			}
			cell := cells[i][j]
			if cell.Outcome != spectables.OutcomeByValue {
				add(cell.Outcome, conj(L.at(lp), rightAt(R, rp)))
				continue
			}
			known := len(rails.failed)
			tmpl, err := g.byValue(&rails, op, L, R, cells, lps, rps, i, j)
			if err != nil {
				return leafRails{}, nil, nil, err
			}
			cause = union(cause, rails.failed[known:])
			if templates != nil {
				templates[[2]int{i, j}] = tmpl
			}
		}
	}
	for _, s := range []*side{L, R} {
		rails.t, rails.f = joinClasses(rails.t, s), joinClasses(rails.f, s)
	}
	rails.subjectOnly = sideSubjectOnly(L) && (R == nil || sideSubjectOnly(R))
	for _, s := range []*side{L, R} {
		if s != nil && s.ref != nil && !s.row {
			rails.operands = append(rails.operands, s)
		}
	}
	rails.noValue = g.maybeNoValue(rails)
	return rails, cause, templates, nil
}

// maybeNoValue reports whether l calls nc.list.compare in a rail, so that a
// call without a value leaves l on no rail. In check/filter it is false for a
// two-valued comparison over the operation or the resource type and literals:
// the negation of its false rail would make a request read more for each
// policy its type and operation exclude.
func (g *gen) maybeNoValue(l leafRails) bool {
	if !l.comparesLists() || g.opt.Groups && l.grouped() {
		return false
	}
	return !g.filter || l.threeValued || slices.ContainsFunc(l.refs(), func(r *Ref) bool {
		return r.Kind != spectables.KindOperation && r.Kind != spectables.KindResourceType
	})
}

// failedCells replaces the cell of each point where a side's source failed
// ([side.failed]): the source has no value, so the point gets the outcome
// every value of the source gives against the other side's point, and U
// where the values give different outcomes or depend on the value. A rule
// over a failed source is then unknown wherever its outcome depends on the
// source, although the table gives the failure itself T or F. A point that the
// table gives U stays U, though every value of the source may give F, as MATCH
// does over a list (ADR-0083 R15). A point where both sides failed is U.
// failedCells returns, for each point of each side, whether the side's source
// failed there.
func failedCells(cells [][]spectables.Cell, L *side, lps []point, R *side, rps []point) (failedL, failedR []bool) {
	failedL = make([]bool, len(lps))
	for i, p := range lps {
		failedL[i] = L.failed(p)
	}
	failedR = make([]bool, len(rps))
	for j, p := range rps {
		failedR[j] = R != nil && R.failed(p)
	}
	unknown := spectables.Cell{Outcome: spectables.OutcomeU}
	// valueOutcome is the one constant outcome of the cells at, or U
	valueOutcome := func(at [][2]int) spectables.Cell {
		var o spectables.Outcome
		for _, ij := range at {
			c := cells[ij[0]][ij[1]]
			if c.Outcome != spectables.OutcomeT && c.Outcome != spectables.OutcomeF || o != "" && c.Outcome != o {
				return unknown
			}
			o = c.Outcome
		}
		if o == "" {
			return unknown
		}
		return spectables.Cell{Outcome: o}
	}
	out := make([][]spectables.Cell, len(cells))
	for i := range cells {
		out[i] = slices.Clone(cells[i])
		for j := range cells[i] {
			var at [][2]int
			switch {
			case failedL[i] && failedR[j]:
				out[i][j] = unknown
				continue
			case failedL[i]:
				for k := range lps {
					if !failedL[k] {
						at = append(at, [2]int{k, j})
					}
				}
			case failedR[j]:
				for k := range rps {
					if !failedR[k] {
						at = append(at, [2]int{i, k})
					}
				}
			default:
				continue
			}
			if cells[i][j].Outcome != spectables.OutcomeU {
				out[i][j] = valueOutcome(at)
			}
		}
	}
	for i := range cells {
		copy(cells[i], out[i])
	}
	return failedL, failedR
}

// failed reports whether the side at p has no value because its source failed:
// it is in state ERROR. A path that ends in a dot is in that state by the knob
// trailing_dot_path, with no source that failed.
func (s *side) failed(p point) bool {
	return s.ref != nil && p.st == spectables.StateError && s.ref.dotState == ""
}

// joinClasses replaces each set of clauses of d that are equal except for the
// class they require of s with one clause that requires any of those classes,
// so d holds for the same requests with fewer clauses. A template that reads
// a field several classes share, such as element_keys, gives such a set: CONTAINS ANY
// with literals writes a membership per literal for each class.
func joinClasses(d dnf, s *side) dnf {
	if s == nil || s.ref == nil || len(d) < 2 {
		return d
	}
	type joined struct {
		at      int
		classes []string
	}
	out := make(dnf, 0, len(d))
	var groups []*joined
	byRest := map[string]int{}
	for _, c := range d {
		at := slices.IndexFunc(c, func(e expr) bool { return e.fact.field == factClass && e.fact.ref == s.ref.ID })
		if at < 0 || c[at].fact.vals != nil {
			out, groups = append(out, c), append(groups, nil)
			continue
		}
		rest := slices.Delete(slices.Clone(c), at, at+1).key()
		if k, ok := byRest[rest]; ok {
			groups[k].classes = append(groups[k].classes, c[at].fact.val)
			continue
		}
		byRest[rest] = len(out)
		out, groups = append(out, c), append(groups, &joined{at: at, classes: []string{c[at].fact.val}})
	}
	for k, j := range groups {
		if j == nil || len(j.classes) < 2 {
			continue
		}
		slices.Sort(j.classes)
		c := slices.Clone(out[k])
		cls := c[j.at].cls
		c[j.at] = s.check(fieldClass, "%s in "+setLit(j.classes), fact{ref: s.ref.ID, field: factClass, vals: j.classes},
			refTest(s, &test{kind: "clsin", set: j.classes}))
		c[j.at].cls = cls
		out[k] = c
	}
	return out
}

func rightAt(R *side, p point) clause {
	if R == nil {
		return nil
	}
	return R.at(p)
}

// byValue adds the template rows of the value-dependent cell (i, j) and
// returns how it answered the cell, as [CellReport.Template] names it. A true
// row leaves out the class check of a side when the cell of every class whose
// record has the fields the row reads gives the same true rows:
// then the fields themselves select the classes, and the index sees the bare
// equality. A false row keeps the checks, because its negations also hold
// where the fields are missing.
func (g *gen) byValue(rails *leafRails, op spectables.Operator, L, R *side, cells [][]spectables.Cell,
	lps, rps []point, i, j int) (string, error) {
	lp, rp := lps[i], rps[j]
	cell := cells[i][j]
	// A one-element GENERAL list of null, a boolean, or an object
	// (SINGLE_ODD) is a list that may hold a null element to the collection
	// operators: the templates of class list_with_null, whose guard reads the
	// record's has_null.
	odd := func(p point) point {
		if p.st == spectables.StateSingleOdd {
			return point{spectables.StateValue, spectables.ClassNullElement}
		}
		return p
	}
	oddL, oddR := lp.st == spectables.StateSingleOdd, rp.st == spectables.StateSingleOdd
	lp, rp = odd(lp), odd(rp)
	// the cell compares no elements: the other side, such as a list of several
	// values on the left of IN, gives one outcome whatever its elements are
	aside := slices.Equal(cell.ValueRule, []spectables.ValueRule{spectables.RuleSingleOdd})
	if oddL != oddR && (rp.st != spectables.StateValue || aside) {
		// the other side has no value, or one whose elements do not take
		// part, so only a null element of the odd list decides: it fails
		// the PIP (ERR), and any other element gives the cell's one
		// remaining outcome
		oddSide := L
		if oddR {
			oddSide = R
		}
		var rest []spectables.Outcome
		for _, o := range cell.Outcomes {
			if o != spectables.OutcomeU {
				rest = append(rest, o)
			}
		}
		if len(rest) != 1 || !slices.Contains(cell.Outcomes, spectables.OutcomeU) {
			g.stats.NoTemplate[fmt.Sprintf("%s(%s %s, %s %s) odd", op, L.kind, lps[i].st, kindOf(R), rps[j].st)]++
			return "", gap(FormGenerator, fmt.Errorf("%s: value-dependent cell in state %s × %s has no template", op, lps[i].st, rps[j].st))
		}
		// the other side reads as an empty list, so a collection rule
		// compares the odd list with nothing, or with a resource list no
		// element equals, and gives that one outcome
		if r, ok := uncovered(cell.ValueRule, spectables.RuleSingleOdd, spectables.RuleContainsAny,
			spectables.RuleContainsRightAttributeList); ok {
			g.stats.NoTemplate[fmt.Sprintf("%s(%s %s, %s %s) rule %s", op, L.kind, lps[i].st, kindOf(R), rps[j].st, r)]++
			return "", gap(FormGenerator, fmt.Errorf("%s: value rule %s of a SINGLE_ODD cell has no template", op, r))
		}
		// the guard reads the odd list in its own state, so it states no
		// fact of state VALUE, which would contradict that state
		g2 := conj(oddSide.bind(), clause{oddSide.check(fieldHasNull, "not %s", fact{},
			refTest(oddSide, &test{kind: "non0"}))})
		at := conj(L.at(lps[i]), rightAt(R, rps[j]))
		c := conj(at, g2)
		if rest[0] == spectables.OutcomeT {
			rails.t = union(rails.t, dnf{c})
		} else {
			rails.f = union(rails.f, dnf{c})
		}
		rails.threeValued = true
		rails.failed = union(rails.failed, dnf{conj(at, oddSide.bind(), clause{oddSide.check(fieldHasNull, "%s", fact{}, nil)})})
		return "single_odd against no value", nil
	}
	if (op == spectables.OpEQ || op == spectables.OpNE) && lp.st == spectables.StateValue &&
		lp.cl == spectables.ClassString && L.ref != nil && R != nil && rp.st != spectables.StateValue &&
		len(cell.ValueRule) == 1 && cell.ValueRule[0] == spectables.RuleEq {
		// a right operand in a special state whose cell evaluates the values
		// is read as an empty list, and a string equals it by the text []
		eq := conj(L.bind(), clause{L.check(fieldKey, `%s == "[]"`, vfact(L), nil)})
		ne := conj(L.bind(), clause{L.check(fieldKey, `%s != "[]"`, vfact(L), nil)})
		if op == spectables.OpNE {
			eq, ne = ne, eq
		}
		at := conj(L.at(lps[i]), rightAt(R, rps[j]))
		rails.t = union(rails.t, prod(dnf{at}, dnf{eq}))
		rails.f = union(rails.f, prod(dnf{at}, dnf{ne}))
		return "eq with the right side read as []", nil
	}
	if (op == spectables.OpEQ || op == spectables.OpNE) && lp.st == spectables.StateValue &&
		lp.cl == spectables.ClassList && L.ref != nil && R != nil && rp.st != spectables.StateValue &&
		len(cell.ValueRule) == 1 && cell.ValueRule[0] == spectables.RuleListEq {
		// the same reading with a list on the left, which equals the empty
		// list as a set only when it has no element
		eq := conj(L.bind(), clause{L.check(fieldLength, "%s == 0", vfact(L), nil)})
		ne := conj(L.bind(), clause{L.check(fieldLength, "%s > 0", vfact(L), nil)})
		if op == spectables.OpNE {
			eq, ne = ne, eq
		}
		at := conj(L.at(lps[i]), rightAt(R, rps[j]))
		rails.t = union(rails.t, prod(dnf{at}, dnf{eq}))
		rails.f = union(rails.f, prod(dnf{at}, dnf{ne}))
		return "list_eq with the right side read as []", nil
	}
	if (op == spectables.OpEQ || op == spectables.OpNE) && lp.st == spectables.StateValue &&
		lp.cl == spectables.ClassString && L.ref == nil && L.lit != nil && R != nil && R.ref != nil &&
		rp.st != spectables.StateValue && len(cell.ValueRule) == 1 && cell.ValueRule[0] == spectables.RuleEq {
		// the same reading with a string literal on the left, whose text is
		// known at generation
		at := conj(L.at(lps[i]), rightAt(R, rps[j]))
		if (L.lit.text == "[]") == (op == spectables.OpEQ) {
			rails.t = union(rails.t, dnf{at})
		} else {
			rails.f = union(rails.f, dnf{at})
		}
		return "eq of a literal with the right side read as []", nil
	}
	if lp.st != spectables.StateValue || R != nil && rp.st != spectables.StateValue {
		g.stats.NoTemplate[fmt.Sprintf("%s(%s %s, %s %s)", op, L.kind, lp.st, kindOf(R), rp.st)]++
		return "", gap(FormGenerator, fmt.Errorf("%s(%s %s, %s %s): value-dependent cell in a state other than VALUE has no template", op,
			L.kind, lp.st, kindOf(R), rp.st))
	}
	if L.lit != nil && R != nil && R.ref == nil {
		// both values known at generation, such as the operation in the copy
		// of the tree for one operation
		v, err := g.literalCell(op, L, R, lp, rp, cell)
		if err != nil {
			g.stats.NoTemplate[fmt.Sprintf("%s(%s, %s) of two literals", op, L.kind, R.kind)]++
			return "", err
		}
		if v {
			rails.t = union(rails.t, dnfTrue)
		} else {
			rails.f = union(rails.f, dnfTrue)
		}
		return "two literals compared at generation", nil
	}
	tp, stat, err := g.cellTemplate(op, L, R, lp, rp, oddL, oddR, cell)
	if err != nil {
		g.stats.NoTemplate[stat]++
		return "", err
	}
	if !tp.u.isFalse() {
		// the cell is ERR for the values on u, and an ERR denies the
		// resource as a failed source does, whether it is decided at
		// generation or by the value
		rails.threeValued = true
		rails.failed = union(rails.failed, prod(dnf{conj(L.at(lps[i]), rightAt(R, rps[j]))}, tp.u))
	}
	// same reports whether the cell's true rows are the same at every point
	// of s whose record carries the fields they read, with the other side at
	// its point: the rows [gen.cellTemplate] builds there, value rules
	// included. A SINGLE_ODD record carries element_keys,
	// element_string_keys, and list too, so a row that reads them keeps its
	// check where the domain has that state.
	same := func(s *side, isLeft bool) bool {
		if s == nil || s.ref == nil {
			return true
		}
		fields := tp.fields[s]
		if len(fields) == 0 || fields["guard"] ||
			(fields[fieldElementKeys] || fields[fieldElementStringKeys] || fields[fieldList]) &&
				slices.Contains(s.ref.domain.States, spectables.StateSingleOdd) {
			return false
		}
		classes := tp.fieldClasses(s)
		if len(classes) == 0 {
			return false
		}
		want := tp.t.key()
		for _, cl := range classes {
			var c spectables.Cell
			olp, orp := lp, rp
			if isLeft {
				idx := slices.Index(lps, point{spectables.StateValue, cl})
				if idx < 0 {
					return false
				}
				c, olp = cells[idx][j], lps[idx]
			} else {
				idx := slices.Index(rps, point{spectables.StateValue, cl})
				if idx < 0 {
					return false
				}
				c, orp = cells[i][idx], rps[idx]
			}
			if c.Outcome != spectables.OutcomeByValue {
				return false
			}
			other, _, err := g.cellTemplate(op, L, R, olp, orp, oddL, oddR, c)
			if err != nil || other.t.key() != want {
				return false
			}
		}
		return true
	}
	// At most one side drops its check: with both dropped, a row would also
	// hold at the pairs where both sides moved, which no check above covers.
	gl, gr := L.at(lps[i]), rightAt(R, rps[j])
	tl, tr := gl, gr
	if !oddL && same(L, true) {
		tl = L.bind()
	} else if R != nil && !oddR && same(R, false) {
		tr = R.bind()
	}
	rails.t = union(rails.t, prod(dnf{conj(tl, tr)}, tp.t))
	rails.f = union(rails.f, prod(dnf{conj(gl, gr)}, tp.f))
	if !g.opt.Report {
		return "", nil
	}
	if oddL || oddR {
		tp.rules[spectables.RuleSingleOdd] = true
	}
	return ruleNames(tp.rules), nil
}

func kindOf(s *side) spectables.Kind {
	if s == nil {
		return "-"
	}
	return s.kind
}

// sideSubjectOnly reports whether a side reads only what Go projects from the
// subject before Eval: a literal, or a subject attribute that is not a network
// PIP.
func sideSubjectOnly(s *side) bool {
	if s.ref == nil {
		return s.fixed == ""
	}
	if s.ref.Network {
		return false
	}
	switch s.ref.Kind {
	case spectables.KindSubjID, spectables.KindSubjName, spectables.KindSubjType, spectables.KindSubjRoles,
		spectables.KindSubjScopes, spectables.KindSubjPermissions, spectables.KindPIPToken,
		spectables.KindPIPHeader, spectables.KindPIPMapping:
		return true
	}
	return false
}

// cellTemplate returns the rows the module gets for the value-dependent cell
// at the points lp and rp: the operator's template with the cell's value rules
// applied. oddL and oddR say that lp or rp is a SINGLE_ODD point the caller
// already reads as a list with a null element. It fails where no template
// covers the cell or a rule it names, or the profile's setting the cell reads
// is not an outcome, and then returns the key the generator's statistics
// count the cell under.
func (g *gen) cellTemplate(op spectables.Operator, L, R *side, lp, rp point, oddL, oddR bool,
	cell spectables.Cell) (tpl, string, error) {
	stat := func(suffix string) string {
		return fmt.Sprintf("%s(%s %s, %s %s)%s", op, L.kind, lp.cl, kindOf(R), rp.cl, suffix)
	}
	// a pip_list may hold a null element where the cell says a null element
	// ends the comparison
	pipNulls := slices.Contains(cell.ValueRule, spectables.RuleNullElementEnds)
	tp, ok := template(op, L, R, lp.cl, rp.cl)
	if !ok {
		return tpl{}, stat(""), gap(FormGenerator, fmt.Errorf("%s(%s %s, %s %s): no template for a value-dependent cell", op,
			L.kind, lp.cl, kindOf(R), rp.cl))
	}
	if !oddL {
		tp.endOnNull(op, L, R, lp.cl, rp.cl, oddL, oddR, pipNulls)
	}
	rightList := slices.Contains(cell.ValueRule, spectables.RuleRightListScalarOps)
	if rightListOp[op] && R != nil && R.ref != nil && !isRes(R.kind) && !oddR &&
		isListClass(rp.cl) &&
		!rightList {
		// the templates compare such a list element by element, which holds
		// only for a list of at most one value; a cell that names no
		// right_list_scalar_ops has not seen a longer one
		return tpl{}, stat(" without rule " + string(spectables.RuleRightListScalarOps)),
			gap(FormGenerator, fmt.Errorf("%s(%s %s, %s %s): a list on the right without rule %s has no template", op, L.kind,
				lp.cl, kindOf(R), rp.cl, spectables.RuleRightListScalarOps))
	}
	if rightList {
		if err := g.rightListScalarOps(&tp, R, rp); err != nil {
			return tpl{}, stat(" rule " + string(spectables.RuleRightListScalarOps)),
				fmt.Errorf("%s(%s %s, %s %s): %w", op, L.kind, lp.cl, kindOf(R), rp.cl, err)
		}
	}
	if oddL {
		// a null element of a SINGLE_ODD list on the left fails the PIP
		// before the length of the list on the right is read, where a null
		// element of a list in state VALUE ends the comparison only once that
		// length is at most one
		tp.endOnNull(op, L, R, lp.cl, rp.cl, oddL, oddR, pipNulls)
	}
	if slices.Contains(cell.Outcomes, spectables.OutcomeU) && tp.u.isFalse() {
		return tpl{}, stat(" with U"), gap(FormGenerator,
			fmt.Errorf("%s: value-dependent cell with an undefined outcome has no template", op))
	}
	if !tp.u.isFalse() && !slices.Contains(cell.Outcomes, spectables.OutcomeU) {
		return tpl{}, stat(" without U"), gap(FormGenerator,
			fmt.Errorf("%s: the template leaves a value undefined where the cell has no undefined outcome", op))
	}
	if oddL || oddR {
		// the template's expressions read the odd list in its own state, not
		// in VALUE
		tp.t, tp.f = withoutValueFacts(tp.t, L, oddL, R, oddR), withoutValueFacts(tp.f, L, oddL, R, oddR)
		tp.u = withoutValueFacts(tp.u, L, oddL, R, oddR)
	}
	have := slices.Collect(maps.Keys(tp.rules))
	if oddL || oddR {
		have = append(have, spectables.RuleSingleOdd)
	}
	if r, bad := uncovered(cell.ValueRule, have...); bad {
		return tpl{}, stat(" rule " + string(r)), gap(FormGenerator,
			fmt.Errorf("%s(%s %s, %s %s): value rule %s has no template", op, L.kind, lp.cl, kindOf(R), rp.cl, r))
	}
	return tp, "", nil
}

// literalCell answers the value-dependent cell of two values known at
// generation, L and R, at the points lp and rp. It reads each literal that
// stands for a value of the request (the operation, in the copy of the tree
// for one operation) as a reference whose record is the literal's, or L where
// neither does, builds the cell's rows with [gen.cellTemplate], and evaluates
// the group tests of those rows over the records. A row with an expression
// that carries no test, or rows that put the pair on both rails or on
// neither, give no answer, and the cell fails generation.
func (g *gen) literalCell(op spectables.Operator, L, R *side, lp, rp point, cell spectables.Cell) (bool, error) {
	asRef := func(s *side, id string) *side {
		r := &Ref{ID: "\x00" + id, Var: id, Kind: s.kind,
			domain: spectables.Domain{States: []spectables.State{spectables.StateValue}, Classes: []spectables.Class{s.lit.class}}}
		return &side{kind: s.kind, ref: r}
	}
	l, r := L, R
	switch {
	case L.kind == spectables.KindOperation && R.kind == spectables.KindOperation:
		l, r = asRef(L, "left"), asRef(R, "right")
	case R.kind == spectables.KindOperation:
		r = asRef(R, "right")
	default:
		l = asRef(L, "left")
	}
	tp, _, err := g.cellTemplate(op, l, r, lp, rp, false, false, cell)
	if err != nil {
		return false, err
	}
	e := &groupEval{sets: make([]map[string]struct{}, 3)}
	index := map[string]int{}
	for _, s := range []struct{ conv, orig *side }{{l, L}, {r, R}} {
		if s.conv.ref != nil {
			index[s.conv.ref.ID] = len(e.recs)
			e.recs = append(e.recs, literalRecord(s.orig.lit))
			e.loaded = append(e.loaded, 1)
		}
	}
	refIndex := func(id string) int {
		if i, ok := index[id]; ok {
			return i
		}
		return -1
	}
	holds := func(d dnf) (bool, bool) {
		some := false
		for _, c := range d {
			all := true
			for _, x := range c {
				if x.test == nil {
					return false, false
				}
				t := *x.test
				t.refIndex, t.rightRefIndex = refIndex(t.ref), refIndex(t.rightRef)
				t.slot, t.rightSlot = listSlot(t.refIndex), listSlot(t.rightRefIndex)
				if !t.holds(e) {
					all = false
				}
			}
			some = some || all
		}
		return some, true
	}
	t, okT := holds(tp.t)
	f, okF := holds(tp.f)
	if !okT || !okF || t == f {
		return false, gap(FormGenerator, fmt.Errorf("%s(%s, %s): no constant template", op, L.kind, R.kind))
	}
	return t, nil
}

// withoutValueFacts drops the requirement of state VALUE that template
// expressions put on an odd side.
func withoutValueFacts(d dnf, L *side, oddL bool, R *side, oddR bool) dnf {
	out := make(dnf, len(d))
	for i, c := range d {
		nc := make(clause, len(c))
		for j, e := range c {
			if e.fact.field == factValue && (oddL && L.ref != nil && e.fact.ref == L.ref.ID ||
				oddR && R != nil && R.ref != nil && e.fact.ref == R.ref.ID) {
				e.fact = fact{}
			}
			nc[j] = e
		}
		out[i] = nc
	}
	return out
}

// uncovered returns the first rule of the cell that have does not list, and
// whether there is one.
func uncovered(rules []spectables.ValueRule, have ...spectables.ValueRule) (spectables.ValueRule, bool) {
	for _, r := range rules {
		if !slices.Contains(have, r) {
			return r, true
		}
	}
	return "", false
}

// rightListScalarOps adds the rule right_list_scalar_ops to the template of a
// cell that names it: a list of two or more values on the right answers with
// the profile's setting right_list_scalar_ops before the values are compared,
// for the negated operators too, and a shorter list compares as the template
// says. A cell of CONTAINS with a list attribute on the right has no base
// template, so it fails generation before this is reached.
func (g *gen) rightListScalarOps(tp *tpl, R *side, rp point) error {
	if R == nil || R.ref == nil || !isListClass(rp.cl) {
		return fmt.Errorf("value rule %s needs a list attribute on the right", spectables.RuleRightListScalarOps)
	}
	knob, err := g.stringKnob("right_list_scalar_ops")
	if err != nil {
		return err
	}
	// the setting holds a legacy outcome; the agent ends no rule there (an
	// end is false), and an error is ERR, which u carries
	outcome, ok := map[string]spectables.Outcome{"T": spectables.OutcomeT, "F": spectables.OutcomeF,
		"ABORT": spectables.OutcomeF, "ERR": spectables.OutcomeU}[knob]
	if !ok {
		return fmt.Errorf("knob right_list_scalar_ops is %q, not an outcome", knob)
	}
	long := conj(R.bind(), clause{R.check(fieldLength, "%s > 1", vfact(R), nil)})
	short := conj(R.bind(), clause{R.check(fieldLength, "%s <= 1", vfact(R), nil)})
	tp.t = prod(dnf{short}, tp.t)
	tp.f = prod(dnf{short}, tp.f)
	tp.u = prod(dnf{short}, tp.u)
	switch outcome {
	case spectables.OutcomeT:
		tp.t = union(tp.t, dnf{long})
	case spectables.OutcomeF:
		tp.f = union(tp.f, dnf{long})
	default:
		tp.u = union(tp.u, dnf{long})
	}
	if tp.fields[R] == nil {
		tp.fields[R] = map[string]bool{}
	}
	tp.fields[R][fieldLength] = true
	tp.rules[spectables.RuleRightListScalarOps] = true
	return nil
}

// rightListOp lists the operators that answer right_list_scalar_ops for a
// list of two or more values of the subject or a PIP on the right.
var rightListOp = map[spectables.Operator]bool{spectables.OpEQ: true, spectables.OpNE: true,
	spectables.OpContains: true, spectables.OpNotContains: true}

// rowSide builds the side of a resource operand of check/filter, named name
// among the sides of its comparison: the points the path can be at on a row,
// over a reference the request does not carry. Every row is a resource, so the
// whole resource is never ABSENT, and a path that ends in a dot is on every
// row in the state the knob trailing_dot_path gives it. A path the package
// stops as too large is left out: that ERROR is a failure of the row, not of
// the comparison.
func (g *gen) rowSide(o policyir.Resource, name string) (*side, error) {
	r := &Ref{ID: "\x00" + name, Var: "row_" + name}
	if o.TrailingDot {
		v, err := g.stringKnob("trailing_dot_path")
		if err != nil {
			return nil, err
		}
		if v == "DROP" {
			o.TrailingDot = false
		} else {
			r.dotState = spectables.State(v)
		}
	}
	kind, _, _, err := g.operandKind(o)
	if err != nil {
		return nil, err
	}
	r.Kind = kind
	if r.dotState != "" {
		r.domain.States = []spectables.State{r.dotState}
		return &side{kind: kind, ref: r, row: true}, nil
	}
	dom, ok := g.tab.Domain(kind)
	if !ok {
		return nil, fmt.Errorf("kind %s has no domain", kind)
	}
	r.domain = spectables.Domain{Classes: dom.Classes, States: slices.DeleteFunc(slices.Clone(dom.States),
		func(st spectables.State) bool {
			return st == spectables.StateAbsent && kind == spectables.KindResource || st == spectables.StateError
		})}
	return &side{kind: kind, ref: r, row: true}, nil
}

// readsResource reports whether operand o reads the resource of the request.
func readsResource(o policyir.Operand) bool {
	_, ok := o.(policyir.Resource)
	return ok
}
