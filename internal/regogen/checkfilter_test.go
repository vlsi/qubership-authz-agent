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
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"maps"
	"math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/spectables"
)

// This file compares check/filter with check/resource asked about each row,
// on generated trees and on named ones. The rows that a filter answer admits
// are those check/resource allows when the predicate of each rule is its
// condition on the row (ADR-0099 R1), so the comparison folds every predicate
// into its rule's condition and asks the folded tree about each row.

// diffBad is a predicate whose placeholder no source renders: the tenant
// declares no PIP nosuch.
var diffBad = genPredicate{"bad", `b==${nosuch}`, `b = '${nosuch}'`, `"b": "${nosuch}"`, `b.eq("${nosuch}")`}

// diffPredicates are the predicates the generated trees of this file carry.
var diffPredicates = append(append(slices.Clone(genPredicates), diffBad), diffMixed...)

// diffMixed are predicates that not every dialect can write: one lacks a text
// in the other dialects, and the RSQL of another has no negation.
var diffMixed = []genPredicate{
	{name: "a==y in RSQL", rsql: `a=="y"`},
	{name: "b!=y without RSQL", sql: `b <> 'y'`, mongo: `"b": {"$ne": "y"}`, querydsl: `b.ne("y")`},
	{name: "a like y", rsql: `a=like="y"`, sql: `a = 'y'`, mongo: `"a": {"$eq": "y"}`, querydsl: `a.eq("y")`},
}

// dialectCustom stands for customFilterCondition beside [filterDialects].
const dialectCustom policyir.Dialect = "customFilterCondition"

// customPredicates are the customPredicates of the predicates, by name: the
// params a rule declares, and the SQL text that selects the rows of an entry of
// data, with $v as its parameter v. A predicate that is absent has none.
var customPredicates = map[string]struct{ params, sql string }{
	"a==y":              {"{}", `a = 'y'`},
	"a==y or b==y":      {"{}", `a = 'y' OR b = 'y'`},
	"b!=y":              {"{}", `b <> 'y'`},
	"c in x,q":          {"{}", `c IN ('x', 'q')`},
	"a==id":             {`{"v": "subject.id"}`, `a = '$v'`},
	"a==k":              {`{"v": "subject.permissionScope.k"}`, `a IN ($v)`},
	"a==y in RSQL":      {"{}", `a = 'y'`},
	"b!=y without RSQL": {"{}", `b <> 'y'`},
	"a like y":          {"{}", `a = 'y'`},
}

// customRows compiles a customFilterCondition into its truth on a row.
func customRows(custom *jsonvalue.Object) (rowPredicate, error) {
	b := []byte(jsonvalue.Encode(custom))
	var c struct {
		Logic customLogic
		Data  map[string]struct {
			Predicate string
			Params    map[string]any
		}
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return compileFormula(c.Logic.formula(), func(path string) (rowPredicate, error) {
		entry, ok := c.Data[path]
		if !ok {
			return nil, fmt.Errorf("data has no %q in %s", path, b)
		}
		p, ok := customPredicates[entry.Predicate]
		if !ok {
			return nil, fmt.Errorf("no evaluator for the customPredicate %q", entry.Predicate)
		}
		var v string
		switch x := entry.Params["v"].(type) {
		case string:
			v = x
		case []any:
			var vs []string
			for _, e := range x {
				vs = append(vs, fmt.Sprintf("'%v'", e))
			}
			v = strings.Join(vs, ", ")
		}
		return compileText(policyir.DialectSQL, strings.ReplaceAll(p.sql, "$v", v))
	})
}

type customLogic struct {
	Op    string
	Apply []customLogic
	Path  string
}

func (l customLogic) formula() *formula {
	if l.Op == "" {
		return &formula{op: "atom", atom: l.Path}
	}
	f := &formula{op: strings.ToLower(l.Op)}
	for _, a := range l.Apply {
		f.parts = append(f.parts, a.formula())
	}
	return f
}

// diffFold is the condition each predicate stands for on a row. The rows of a
// predicate that cannot be rendered are unknown, and a filter may admit only
// the rows it admits whatever they are: it folds to false under ALLOW here and
// to true under DENY in [genTree.folded].
var diffFold = map[string]*genCond{
	"a==y":         genAtom("resource.a == 'y'"),
	"a==y or b==y": {op: "or", l: genAtom("resource.a == 'y'"), r: genAtom("resource.b == 'y'")},
	"b!=y":         genAtom("resource.b != 'y'"),
	"c in x,q":     genAtom("resource.c IN 'x', 'q'"),
	"a==id":        genAtom("resource.a == subject.id"),
	"a==k":         genAtom("subject.permissionScope.k CONTAINS resource.a"),
	"bad":          genAtom("false"),

	"a==y in RSQL":      genAtom("resource.a == 'y'"),
	"b!=y without RSQL": genAtom("resource.b != 'y'"),
	"a like y":          genAtom("resource.a == 'y'"),
}

// diffRow is one row: the columns a, b, and c hold the values the predicates
// compare and one more each, in lower case, so the comparison of the check,
// which ignores case, and that of a store agree; d, which only conditions read,
// may be absent.
type diffRow struct {
	name string
	cols map[string]string
	// resource is the JSON text of the resource of a row with values other
	// than the strings of cols; "" for a row that cols gives whole.
	resource string
}

var diffRows = func() []diffRow {
	var out []diffRow
	for _, a := range []string{"y", "z"} {
		for _, b := range []string{"y", "n"} {
			for _, c := range []string{"x", "q", "z"} {
				for _, d := range []string{"y", "z", ""} {
					cols := map[string]string{"a": a, "b": b, "c": c}
					name := fmt.Sprintf("a=%s b=%s c=%s", a, b, c)
					if d != "" {
						cols["d"] = d
						name += " d=" + d
					}
					out = append(out, diffRow{name: name, cols: cols})
				}
			}
		}
	}
	return out
}()

func (r diffRow) values(t *testing.T) map[string]Resolved {
	out := make(map[string]Resolved, 4)
	for _, col := range []string{"a", "b", "c", "d"} {
		if v, ok := r.cols[col]; ok {
			out[`["res",".`+col+`"]`] = Resolved{State: spectables.StateValue, Value: v}
		} else {
			out[`["res",".`+col+`"]`] = Resolved{State: spectables.StateAbsent}
		}
	}
	return out
}

// body is the request for operation on the row.
func (r diffRow) body(t *testing.T, operation string) Body {
	t.Helper()
	if r.resource != "" {
		return inappItem(t, operation, r.resource)
	}
	o := jsonvalue.NewObject()
	for k, v := range r.cols {
		o.Set(k, v)
	}
	return Body{Operation: operation, ResourceType: "doc", HasResource: true, Resource: o}
}

func (r diffRow) text() textRow {
	out := textRow{}
	for k, v := range r.cols {
		out[k] = v
	}
	return out
}

// diffSubject is a subject a tree is asked about: g and h hold "x", "y",
// null, or failed; roles holds x or z. The roles of a subject never fail: a
// token whose roles the agent refuses is denied before any policy is read
// (ADR-0095 R18, R19).
type diffSubject struct {
	g, h, roles string
	// scope is the permission scope of the subject; nil for a tree without
	// iterate.
	scope *Scope
	mmSubject
}

// failed names the sources the subject's call failed for, by the
// prefix a condition reads them with.
func (s diffSubject) failed() []string {
	var out []string
	for name, st := range map[string]string{"subject.g": s.g, "subject.h": s.h, "subject.roles": s.roles} {
		if st == "ERROR" {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func newDiffSubject(t *testing.T, g, h, roles string) diffSubject {
	t.Helper()
	pip := func(v string) Resolved {
		switch v {
		case "ERROR", "PIP_NULL":
			return resolved(t, v, "")
		}
		return resolved(t, "VALUE", strconv.Quote(v))
	}
	s := diffSubject{g: g, h: h, roles: roles}
	s.name = fmt.Sprintf("g=%s h=%s roles=%s", g, h, roles)
	s.values = map[string]Resolved{`["subj","g"]`: pip(g), `["subj","h"]`: pip(h),
		`["subj","id"]`: resolved(t, "VALUE", `"y"`)}
	s.values[`["subj","roles"]`] = resolved(t, "VALUE", `["`+roles+`"]`)
	s.mmSubject.roles = []string{roles}
	return s
}

// diffSubjects are the subjects every tree is asked about.
func diffSubjects(t *testing.T) []diffSubject {
	var out []diffSubject
	for _, g := range []string{"x", "y", "ERROR", "PIP_NULL"} {
		for _, h := range []string{"x", "ERROR"} {
			for _, ro := range []string{"x", "z"} {
				out = append(out, newDiffSubject(t, g, h, ro))
			}
		}
	}
	return out
}

// folded is tr with the predicate of each rule as its condition on the row.
// The predicate stands for the part of the condition that reads the resource
// (ADR-0099 R3, R11), so a rule with a predicate keeps of its condition the
// part over the subject: an atom over the resource reads as true there, which
// in a condition without negation is the row of R3 for a condition unknown
// through the resource, unless settled, by the effect of the rule, names it as
// one that the rule reads as false on every row. With readOnly, a predicate
// restricts its rule only where the operation asked is read, so a decision for
// write that subject allowed or subject denied reads ignores it; ADR-0099 does
// not say which of the two readings a decision for another operation takes, and
// the comparison holds a filter to the wider.
func (tr *genTree) folded(readOnly bool, settled map[string][]string) *genTree {
	c := tr.clone()
	c.eachSet(func(s *genSet) {
		for _, p := range s.policies {
			for _, r := range p.rules {
				if r.pred == nil {
					continue
				}
				f := diffFold[r.pred.name]
				if r.pred.name == "bad" && r.effect == "DENY" {
					f = genAtom("true")
				}
				if readOnly {
					f = &genCond{op: "or", l: f, r: genAtom("operation == 'write'")}
				}
				if r.cond != nil {
					f = &genCond{op: "and", l: r.cond.overSubject(settled[r.effect]), r: f}
				}
				r.cond, r.pred = f, nil
			}
		}
	})
	return c
}

// overSubject is c with every atom over the resource replaced by true, and by
// false where never holds it.
func (c *genCond) overSubject(never []string) *genCond {
	switch {
	case c.op == "atom" && slices.Contains(never, c.atom):
		return genAtom("false")
	case c.op == "atom" && readsRow(c.atom):
		return genAtom("true")
	case c.op == "atom":
		return c
	}
	return &genCond{op: c.op, l: c.l.overSubject(never), r: c.r.overSubject(never)}
}

// reads reports whether some condition or target of tr contains text.
func (tr *genTree) reads(text string) bool {
	found := false
	tr.eachSet(func(s *genSet) {
		found = found || strings.Contains(s.target, text)
		for _, p := range s.policies {
			found = found || strings.Contains(p.target, text)
			for _, r := range p.rules {
				found = found || strings.Contains(r.target, text) || strings.Contains(r.cond.text(), text)
			}
		}
	})
	return found
}

// rowOperand matches the resource or a path of it as an operand.
var rowOperand = regexp.MustCompile(`\bresource\b`)

// readsRow reports whether the comparison atom reads the row, which the
// resource of subject allowed 'write' on resource does not name.
func readsRow(atom string) bool {
	return rowOperand.MatchString(atom) && !strings.Contains(atom, "on resource")
}

// settledFalse returns, by the effect of a rule, the comparisons over the
// resource in the conditions of the rules of tr with a predicate that such a
// rule reads as false on every row: under ALLOW those that hold on no row, and
// under DENY those that fail on every row (ADR-0099 R3). A comparison with a
// pass is left out, since its value differs between the passes.
func (m *rowModel) settledFalse(tr *genTree) map[string][]string {
	out := map[string][]string{}
	tr.eachSet(func(s *genSet) {
		for _, p := range s.policies {
			for _, r := range p.rules {
				if r.pred == nil || r.cond == nil {
					continue
				}
				for _, atom := range r.cond.atoms() {
					if !readsRow(atom) || strings.Contains(atom, "permissionScope") || slices.Contains(out[r.effect], atom) {
						continue
					}
					v := m.onRows(atom, false, -1)
					if v == canFail || r.effect == "ALLOW" && v&canHold == 0 {
						out[r.effect] = append(out[r.effect], atom)
					}
				}
			}
		}
	})
	for _, atoms := range out {
		slices.Sort(atoms)
	}
	return out
}

func (c *genCond) atoms() []string {
	if c.op == "atom" {
		return []string{c.atom}
	}
	return append(c.l.atoms(), c.r.atoms()...)
}

// checksOf generates check/resource of each folded reading of tr with settled
// ([genTree.folded]), and reports false where the generator refuses one.
func checksOf(t *testing.T, tr *genTree, settled map[string][]string) ([]diffCheck, bool) {
	t.Helper()
	var checks []diffCheck
	readings := []bool{false}
	if tr.reads("on resource") {
		readings = append(readings, true)
	}
	for _, readOnly := range readings {
		ft, err := tr.folded(readOnly, settled).export()
		if err != nil {
			t.Fatalf("export of the folded tree: %v\n%s", err, tr.folded(readOnly, settled).policySets())
		}
		m, err := Generate(ft, table(t), DefaultOptions())
		if err != nil {
			return nil, false
		}
		c := diffCheck{m: m, pq: prepareAllow(t, m)}
		if tr.reads("on resource") {
			opt := DefaultOptions()
			opt.AccessDepth--
			if m, err = Generate(ft, table(t), opt); err != nil {
				return nil, false
			}
			c.accessed = &diffCheck{m: m, pq: prepareAllow(t, m)}
		}
		checks = append(checks, c)
	}
	return checks, true
}

// diffCheck is a generated module of check/resource with its query.
type diffCheck struct {
	m  *Module
	pq rego.PreparedEvalQuery
	// accessed gives an operation the decision that subject allowed or subject
	// denied reads for it in m: one level deeper, which differs from the
	// decision of m where the decision depends on itself. It is nil where the
	// tree has no such condition.
	accessed *diffCheck
}

func (c diffCheck) allows(t *testing.T, s diffSubject, r diffRow) bool {
	return c.allowsTo(t, "read", s, r)
}

// allowsTo reports whether check/resource allows operation to s on the row r.
func (c diffCheck) allowsTo(t *testing.T, operation string, s diffSubject, r diffRow) bool {
	values := r.values(t)
	maps.Copy(values, s.values)
	body := r.body(t, operation)
	c.m.Resolve(body, values)
	return evalAllow(t, c.m, c.pq, Request{Body: body, Values: values, Roles: s.mmSubject.roles, Scope: s.scope})
}

// The relations the comparison checks, by the name a failure shows.
const (
	relWider       = "wider"        // the filter admits a row the folded check denies
	relNarrower    = "narrower"     // the filter leaves out a row that the check and the rules of ADR-0099 allow
	relUnreadable  = "unreadable"   // the text of the filter is not one the dialect evaluators read
	relFailureDeny = "failure-deny" // a part that fails as a source is reached, and the filter is not DENY
)

// checkFilterViolations asks tr about every subject and returns, by relation,
// the first difference between check/filter and check/resource; ok is false
// where tr or its folded copy does not generate.
//
// The filter is wider where, in some dialect, its text admits a row on which
// check/resource of the folded tree denies read. A tree that reads a decision
// for another operation is folded both ways ([genTree.folded]), and the
// filter is wider only where both deny.
//
// The filter is narrower where it leaves out a row that check/resource of the
// folded tree allows and that the rules of ADR-0099 admit ([rowsByRule]). A
// row those rules leave out is no difference, and narrowed counts it under
// the rules that applied.
func checkFilterViolations(t *testing.T, tr *genTree, subjects []diffSubject,
	narrowed *ruleCounts) (map[string]string, bool) {
	t.Helper()
	tr = tr.clone()
	tr.custom = true
	tree, err := tr.export()
	if err != nil {
		t.Fatalf("export: %v\n%s", err, tr.policySets())
	}
	filter, err := GenerateFilter(tree, table(t), DefaultOptions())
	if err != nil {
		return nil, false
	}
	// the subjects settle few comparisons differently, so few foldings differ
	folded := map[string][]diffCheck{}
	fq := prepareFilter(t, filter)
	rows := rowsReadBy(tr)
	out := map[string]string{}
	note := func(rel, d string) {
		if _, ok := out[rel]; !ok {
			out[rel] = d
		}
	}
	for _, s := range subjects {
		m := &rowModel{t: t, s: s}
		settled := m.settledFalse(tr)
		checks, ok := folded[fmt.Sprint(settled)]
		if !ok {
			if checks, ok = checksOf(t, tr, settled); !ok {
				return nil, false
			}
			folded[fmt.Sprint(settled)] = checks
		}
		fa := evalFilter(t, filter, fq, Request{Body: Body{Operation: "read", ResourceType: "doc"},
			Values: s.values, Roles: s.mmSubject.roles, Scope: s.scope})
		some, all := make([]bool, len(rows)), make([]bool, len(rows))
		for ri, r := range rows {
			all[ri] = true
			for _, c := range checks {
				allowed := c.allows(t, s, r)
				some[ri], all[ri] = some[ri] || allowed, all[ri] && allowed
			}
		}
		var sharedWant ruledRows
		sameByDialect := !treeHasDialectDiff(tr)
		if sameByDialect {
			sharedWant = rowsByRule(t, tr, checks, s, rows, policyir.DialectRSQL)
		}
		for _, d := range append(slices.Clone(filterDialects), dialectCustom) {
			want := sharedWant
			if !sameByDialect {
				want = rowsByRule(t, tr, checks, s, rows, d)
			}
			if want.unread != "" && fa.Result != FilterDeny {
				note(relFailureDeny, fmt.Sprintf("for %s, %s is reached, and check/filter(read) = %s, want %s",
					s.name, want.unread, filterText(fa, policyir.DialectRSQL), FilterDeny))
			}
			admits, err := admitted(fa, d)
			if err != nil {
				note(relUnreadable, fmt.Sprintf("for %s in %s: %v", s.name, d, err))
				continue
			}
			for ri, r := range rows {
				in := admits(r.text()) == isTrue
				switch {
				case in && !some[ri]:
					note(relWider, fmt.Sprintf("for %s, %s: check/filter(read) = %s admits it in %s; "+
						"check/resource(read) of the folded tree denies it", s.name, r.name, filterText(fa, d), d))
				case !in && all[ri] && !want.admitted[ri] && len(want.rules) > 0:
					narrowed.add(want.rules)
				case !in && all[ri]:
					note(relNarrower, fmt.Sprintf("for %s, %s: check/filter(read) = %s leaves it out in %s; "+
						"check/resource(read) of the folded tree allows it, and the rules that narrow the filter there, %v, "+
						"do not leave it out", s.name, r.name, filterText(fa, d), d, slices.Sorted(maps.Keys(want.rules))))
				}
			}
		}
	}
	return out, true
}

// admitted is the truth, on a row, of the answer fa in dialect d. An answer
// that has no text in d admits no row.
func admitted(fa FilterAnswer, d policyir.Dialect) (rowPredicate, error) {
	if d == dialectCustom && fa.Result == FilterCondition {
		if fa.Custom == nil {
			return func(textRow) truth { return isFalse }, nil
		}
		return customRows(fa.Custom)
	}
	f, ok, err := answerFormula(fa, d)
	if err != nil || !ok {
		return func(textRow) truth { return isFalse }, err
	}
	return compileFormula(f, func(a string) (rowPredicate, error) { return compileAtom(d, a) })
}

// checkFilterNamedTrees are the trees of the findings this comparison
// stands for, beside trees that differ from them in one respect.
func checkFilterNamedTrees() map[string]*genTree {
	rule := func(id, target, effect string, cond *genCond, pred *genPredicate) *genRule {
		return &genRule{id: id, target: target, effect: effect, cond: cond, pred: pred}
	}
	policy := func(id, target, alg string, rules ...*genRule) *genPolicy {
		return &genPolicy{id: id, target: target, alg: alg, rules: rules}
	}
	set := func(id, target, alg string, policies ...*genPolicy) *genSet {
		return &genSet{id: id, target: target, alg: alg, policies: policies}
	}
	doc := "resourceType == 'doc'"
	allowAll := set("all", doc, "DENY_UNLESS_PERMIT", policy("pall", "true", "DENY_UNLESS_PERMIT",
		rule("rall", "true", "ALLOW", nil, nil)))
	bNotY, aOrB := &genPredicates[2], &genPredicates[1]
	readIfWriteDenied := set("r", doc, "DENY_UNLESS_PERMIT", policy("rp", "operation == 'read'",
		"DENY_UNLESS_PERMIT", rule("rr", "true", "ALLOW", genAtom("subject denied 'write' on resource"), nil)))
	writeWhere := func(setTarget, policyTarget, ruleTarget string) *genSet {
		return set("w", setTarget, "DENY_OVERRIDES", policy("wp", policyTarget, "PERMIT_OVERRIDES",
			rule("wr", ruleTarget, "ALLOW", nil, nil)))
	}
	permitOverridesUnderG := func(alg string) *genSet {
		return set("s", doc, alg, policy("p", "true", "PERMIT_OVERRIDES",
			rule("r1", "true", "ALLOW", nil, bNotY), rule("r2", "subject.g == 'x'", "DENY", nil, nil)))
	}
	simplified := func(policies ...*genPolicy) *genSet {
		s := set("ss", doc, "DENY_UNLESS_PERMIT", policies...)
		s.simplified = true
		return s
	}
	simplePolicy := func(id string, pred *genPredicate) *genPolicy {
		return policy(id, "operation == 'read'", "DENY_UNLESS_PERMIT", rule(id+"r", genRoleTargets[0], "ALLOW", nil, pred))
	}
	isolatedBeside := func(alg, target string) *genTree {
		bad := policy("iso", target, "DENY_UNLESS_PERMIT", rule("isor", "true", "ALLOW", nil, nil))
		bad.isolated = true
		return &genTree{sets: []*genSet{set("s", doc, alg,
			policy("ok", "true", "DENY_UNLESS_PERMIT", rule("okr", "true", "ALLOW", nil, bNotY)), bad)}}
	}
	denyBeside := func(pred *genPredicate) *genTree {
		return &genTree{sets: []*genSet{set("s", doc, "DENY_OVERRIDES", policy("p", "true", "DENY_OVERRIDES",
			rule("r0", "true", "ALLOW", nil, nil), rule("r1", "true", "DENY", nil, pred)))}}
	}
	// readBesideAnIsolatedWrite reads the decision for write, which an
	// isolated policy leaves unknown, in rp.
	readBesideAnIsolatedWrite := func(alg string, rp, q *genPolicy) *genTree {
		iso := policy("iso", "operation == 'write'", "DENY_UNLESS_PERMIT", rule("isor", "true", "DENY", nil, nil))
		iso.isolated = true
		return &genTree{sets: []*genSet{set("r", doc, alg, rp, q), set("w", doc, "DENY_UNLESS_PERMIT", iso)}}
	}
	iterateBeside := func(iterate string) *genTree {
		a := &genSet{id: "a", target: "true", alg: "DENY_UNLESS_PERMIT", iterate: iterate}
		return &genTree{sets: []*genSet{a, allowAll}}
	}
	return map[string]*genTree{
		"an isolated policy beside one that allows, under DENY_OVERRIDES":     isolatedBeside("DENY_OVERRIDES", "true"),
		"an isolated policy beside one that allows, under PERMIT_OVERRIDES":   isolatedBeside("PERMIT_OVERRIDES", "true"),
		"an isolated policy beside one that allows, under DENY_UNLESS_PERMIT": isolatedBeside("DENY_UNLESS_PERMIT", "true"),
		"an isolated policy beside one that allows, under PERMIT_UNLESS_DENY": isolatedBeside("PERMIT_UNLESS_DENY", "true"),
		"an isolated policy under a target over the resource":                 isolatedBeside("DENY_OVERRIDES", "resource.d == 'y'"),
		"a DENY rule whose predicate only RSQL writes":                        denyBeside(&diffMixed[0]),
		"subject denied over a decision that an isolated policy leaves unknown": readBesideAnIsolatedWrite(
			"DENY_UNLESS_PERMIT",
			policy("rp", "operation == 'read'", "DENY_UNLESS_PERMIT",
				rule("rr", "true", "ALLOW", genAtom("subject denied 'write' on resource"), nil)),
			policy("q", "operation == 'read'", "DENY_UNLESS_PERMIT",
				rule("qr", "true", "ALLOW", nil, &diffMixed[0]))),
		"subject allowed over a decision that an isolated policy leaves unknown": readBesideAnIsolatedWrite(
			"DENY_OVERRIDES",
			policy("rp", "operation == 'read'", "DENY_OVERRIDES",
				rule("rr", "true", "DENY", genAtom("subject allowed 'write' on resource"), &genPredicates[0])),
			policy("q", "operation == 'read'", "DENY_UNLESS_PERMIT", rule("qr", "true", "ALLOW", nil, nil))),
		"a DENY rule whose predicate RSQL does not write": denyBeside(&diffMixed[1]),
		"a DENY rule whose RSQL has no negation":          denyBeside(&diffMixed[2]),
		"subject denied over a decision whose policy target reads the resource": {sets: []*genSet{
			readIfWriteDenied, writeWhere(doc, "resource.d == 'y'", "operation == 'write'")}},
		"subject denied over a decision whose set target reads the resource": {sets: []*genSet{
			readIfWriteDenied, writeWhere("resource.d == 'y'", "operation == 'write'", "true")}},
		"subject denied over a decision whose rule target reads the resource": {sets: []*genSet{
			readIfWriteDenied, writeWhere(doc, "operation == 'write'", "resource.d == 'y'")}},
		"subject denied over a decision whose rule condition reads the resource": {sets: []*genSet{
			readIfWriteDenied, set("w", doc, "DENY_OVERRIDES", policy("wp", "operation == 'write'",
				"PERMIT_OVERRIDES", rule("wr", "true", "ALLOW", genAtom("resource.d == 'y'"), nil)))}},
		"an unknown denial under PERMIT_OVERRIDES in a PERMIT_UNLESS_DENY set": {sets: []*genSet{
			permitOverridesUnderG("PERMIT_UNLESS_DENY")}},
		"an unknown denial under PERMIT_OVERRIDES in a DENY_UNLESS_PERMIT set": {sets: []*genSet{
			permitOverridesUnderG("DENY_UNLESS_PERMIT")}},
		"an unknown denial under PERMIT_OVERRIDES in a nested set of a DENY_OVERRIDES set": {sets: []*genSet{{
			id: "s", target: doc, alg: "DENY_OVERRIDES",
			policies: []*genPolicy{policy("p0", "true", "DENY_UNLESS_PERMIT", rule("r0", "true", "ALLOW", nil, nil))},
			nested: []*genSet{{id: "n", target: "true", alg: "PERMIT_OVERRIDES", policies: []*genPolicy{
				policy("p1", "true", "DENY_UNLESS_PERMIT", rule("r1", "true", "ALLOW", nil, aOrB)),
				policy("p2", "subject.g == 'x'", "DENY_UNLESS_PERMIT", rule("r2", "true", "DENY", nil, nil))}}}}}},
		"an unrenderable simplified predicate after a policy that allows every row": {sets: []*genSet{
			simplified(simplePolicy("q1", nil), simplePolicy("q2", &diffBad))}},
		"an unrenderable simplified predicate before a policy that allows every row": {sets: []*genSet{
			simplified(simplePolicy("q2", &diffBad), simplePolicy("q1", nil))}},
		"an unrenderable predicate of a DENY rule whose condition is false": {sets: []*genSet{
			set("s", doc, "DENY_OVERRIDES", policy("p", "true", "DENY_OVERRIDES",
				rule("r0", "true", "ALLOW", nil, nil),
				rule("r1", "operation == 'read'", "DENY", genAtom("false"), &diffBad)))}},
		"an unrenderable predicate of a DENY rule of another operation": {sets: []*genSet{
			set("s", doc, "DENY_OVERRIDES", policy("p", "true", "DENY_OVERRIDES",
				rule("r0", "true", "ALLOW", nil, nil),
				rule("r1", "operation == 'write'", "DENY", nil, &diffBad)))}},
		"an unrenderable predicate of a DENY rule under a policy target over the resource": {sets: []*genSet{
			set("s", doc, "PERMIT_UNLESS_DENY",
				policy("p0", "true", "PERMIT_OVERRIDES", rule("r0", "true", "ALLOW", nil, nil)),
				policy("p1", "resource.d == 'y'", "PERMIT_UNLESS_DENY", rule("r1", "true", "DENY", nil, &diffBad)))}},
		"an unrenderable predicate of a DENY rule under a set target over the resource": {sets: []*genSet{{
			id: "s", target: doc, alg: "PERMIT_UNLESS_DENY",
			policies: []*genPolicy{policy("p0", "true", "PERMIT_OVERRIDES", rule("r0", "true", "ALLOW", nil, nil))},
			nested: []*genSet{set("s1", "resource.d == 'y'", "PERMIT_UNLESS_DENY",
				policy("p1", "true", "PERMIT_UNLESS_DENY", rule("r1", "true", "DENY", nil, &diffBad)))}}}},
		"an iterate over the roles beside a set that allows": iterateBeside(
			`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`),
		"an iterate over the permission scope without an algorithm beside a set that allows": iterateBeside(
			`{"foreach": "subject.permissionScope"}`),
		"subject allowed over a decision that reads a failed source beside a set that allows": {sets: []*genSet{
			set("w", "operation == 'write'", "DENY_UNLESS_PERMIT", policy("wp", "true", "DENY_UNLESS_PERMIT",
				rule("w1", "true", "ALLOW", genAtom("subject.g == 'x'"), nil))),
			set("r", "operation == 'read'", "DENY_UNLESS_PERMIT", policy("rp", "true", "DENY_UNLESS_PERMIT",
				rule("r1", "true", "ALLOW", genAtom("subject allowed 'write' on resource"), nil))),
			set("c", "operation == 'read'", "DENY_UNLESS_PERMIT", policy("cp", "true", "DENY_UNLESS_PERMIT",
				rule("c1", "true", "ALLOW", nil, bNotY)))}},
	}
}

// The rows check/filter admits are those check/resource allows for the same
// subject when the predicate of each rule is its condition on the row
// (ADR-0099 R1): never more, and fewer only by a rule of ADR-0099. The trees
// are the named shapes, the ones seed 1 draws, and those that take every
// algorithm at each level, every pass of an iterate, and every comparison
// operator over a source in each state. A difference fails the test under the
// key of the tree and the relation. A narrowing rule that leaves out no row of any tree fails the
// test, since no tree would show that the comparison applies it.
// REGOGEN_CHECKFILTER_TREES sets how many trees seed 1 draws.
func TestTheFilterAdmitsTheRowsTheCheckAllows(t *testing.T) {
	trees, whole := 48, !testing.Short()
	if s := os.Getenv("REGOGEN_CHECKFILTER_TREES"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil {
			t.Fatalf("REGOGEN_CHECKFILTER_TREES=%q: %v", s, err)
		}
		trees, whole = v, false
	} else if testing.Short() {
		trees = 8
	}
	var named []checkFilterCase
	for name, tr := range checkFilterNamedTrees() {
		named = append(named, checkFilterCase{"named/" + name, tr, true})
	}
	var narrowed ruleCounts
	for _, group := range []struct {
		name     string
		cases    []checkFilterCase
		subjects []diffSubject
	}{
		{"named", named, diffSubjects(t)},
		{"generated", generatedCheckFilterCases(1, trees), diffSubjects(t)},
		{"pairs", checkFilterPairs(), []diffSubject{newDiffSubject(t, "x", "x", "x")}},
		{"layered", layeredCheckFilterCases(1, 5*trees), diffSubjects(t)},
		{"scope", scopeCheckFilterCases(), scopeSubjects(t)},
		{"scope of nested sets", nestedScopeCheckFilterCases(), scopeSubjects(t)},
		{"empty policies", emptyPolicyCheckFilterCases(), diffSubjects(t)},
		{"operators", operatorCheckFilterCases(), valueSubjects(t)},
		{"predicates of one text", sameTextCheckFilterCases(), []diffSubject{sameTextSubject(t)}},
	} {
		t.Run(group.name, func(t *testing.T) {
			found := checkFilterCases(t, group.cases, group.subjects, &narrowed, func(c checkFilterCase, _ string) bool {
				return !c.named
			})
			for _, key := range slices.Sorted(maps.Keys(found)) {
				reportFailure(t, key, found[key])
			}
		})
	}
	if !whole {
		return
	}
	for _, rule := range narrowingRules {
		if narrowed.n[rule] == 0 {
			t.Errorf("%s leaves no row out of the filter on any tree, want a tree on which it does", rule)
		}
	}
}

// checkFilterRandomTrees is how many trees a run of
// [TestTheFilterAdmitsTheRowsTheCheckAllowsOnTreesOfARandomSeed] draws of each
// kind, those of [treeGen.tree] and those of [layered]: a few seconds of work.
const checkFilterRandomTrees = 48

// The relation of [TestTheFilterAdmitsTheRowsTheCheckAllows] holds on the
// trees of a seed that each run draws anew, so that the runs together search
// trees the corpus of seed 1 does not hold. REGOGEN_CHECKFILTER_SEED repeats
// the trees of a seed, and REGOGEN_CHECKFILTER_TREES sets how many of each kind
// are drawn. A difference fails the run, with its seed and its shrunk tree.
func TestTheFilterAdmitsTheRowsTheCheckAllowsOnTreesOfARandomSeed(t *testing.T) {
	if testing.Short() {
		t.Skip("draws trees for seconds")
	}
	seed := rand.Uint64()
	if s := os.Getenv("REGOGEN_CHECKFILTER_SEED"); s != "" {
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("REGOGEN_CHECKFILTER_SEED=%q: %v", s, err)
		}
		seed = v
	}
	trees := checkFilterRandomTrees
	if s := os.Getenv("REGOGEN_CHECKFILTER_TREES"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil {
			t.Fatalf("REGOGEN_CHECKFILTER_TREES=%q: %v", s, err)
		}
		trees = v
	}
	t.Logf("REGOGEN_CHECKFILTER_SEED=%d repeats this run", seed)
	cases := append(generatedCheckFilterCases(seed, trees), layeredCheckFilterCases(seed, trees)...)
	found := checkFilterCases(t, cases, diffSubjects(t), &ruleCounts{},
		func(checkFilterCase, string) bool { return true })
	for _, key := range slices.Sorted(maps.Keys(found)) {
		t.Errorf("REGOGEN_CHECKFILTER_SEED=%d %s: %s", seed, key, found[key])
	}
}

// FuzzCheckFilter holds one tree to the relation of
// [TestTheFilterAdmitsTheRowsTheCheckAllows]: the generator draws it from the
// fuzzer's bytes, and once they run out, from a source the bytes seed.
// make fuzz-checkfilter runs it; go test runs the seeds below alone.
func FuzzCheckFilter(f *testing.F) {
	for _, seed := range [][]byte{nil, []byte("PARITY_A"), {0, 1, 2, 3, 4, 5, 6, 7, 8}, {0xff, 0x10, 0x7f, 0x3c}} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		subjects := diffSubjects(t)
		g := &treeGen{rnd: rand.New(newByteSource(data)), preds: diffPredicates}
		g.subjectOnly = len(data) > 0 && data[0]&1 == 1
		tr := g.tree()
		vs, ok := checkFilterViolations(t, tr, subjects, &ruleCounts{})
		if !ok {
			return
		}
		for _, rel := range slices.Sorted(maps.Keys(vs)) {
			small, d := shrinkDiffTree(t, tr, subjects, rel, vs[rel])
			t.Errorf("%s: %s\nshrunk tree:\n%s", rel, d, small.policySets())
		}
	})
}

// byteSource is a [rand.Source] that returns the bytes of data eight at a
// time, and then the values of a PCG seeded by a hash of data, so that the
// fuzzer's bytes steer the first draws of the generator and any data draws a
// whole tree.
type byteSource struct {
	data []byte
	rest *rand.PCG
}

func newByteSource(data []byte) *byteSource {
	h := fnv.New64a()
	h.Write(data)
	s := h.Sum64()
	return &byteSource{data: data, rest: rand.NewPCG(s, s^0x9e3779b97f4a7c15)}
}

func (b *byteSource) Uint64() uint64 {
	if len(b.data) == 0 {
		return b.rest.Uint64()
	}
	var buf [8]byte
	n := copy(buf[:], b.data)
	b.data = b.data[n:]
	return binary.LittleEndian.Uint64(buf[:])
}

// checkFilterCase is a tree [checkFilterCases] asks about, under the key its
// differences are reported by.
type checkFilterCase struct {
	key   string
	tree  *genTree
	named bool
}

// generatedCheckFilterCases draws n trees from seed, keyed generated/<i>.
// Half of them keep the resource out of conditions and targets, so that the
// relation narrower holds them.
func generatedCheckFilterCases(seed uint64, n int) []checkFilterCase {
	g := newTreeGen(seed)
	g.preds = diffPredicates
	var cases []checkFilterCase
	for i := range n {
		g.subjectOnly = i%2 == 1
		cases = append(cases, checkFilterCase{fmt.Sprintf("generated/%d", i), g.tree(), false})
	}
	isolate(seed, cases)
	return cases
}

// isolate makes about one policy in eight of the sets of cases that are not
// simplified an isolated one, drawn from seed.
func isolate(seed uint64, cases []checkFilterCase) {
	rnd := rand.New(rand.NewPCG(seed, 8))
	for _, c := range cases {
		c.tree.eachSet(func(s *genSet) {
			for _, p := range s.policies {
				p.isolated = !s.simplified && rnd.IntN(8) == 0
			}
		})
	}
}

// checkFilterCases asks each subject about each case on eight workers and
// returns the differences by <key>/<relation>, with the tree, shrunk where
// shrink says so; narrowed counts the rows a rule of ADR-0099 leaves out. Of the cases with one key,
// found holds the difference of one.
func checkFilterCases(t *testing.T, cases []checkFilterCase, subjects []diffSubject, narrowed *ruleCounts,
	shrink func(c checkFilterCase, key string) bool) (found map[string]string) {
	t.Helper()
	var mu sync.Mutex
	found = map[string]string{}
	t.Run("trees", func(t *testing.T) {
		const workers = 8
		for w := range workers {
			t.Run(fmt.Sprint(w), func(t *testing.T) {
				t.Parallel()
				for i := w; i < len(cases); i += workers {
					c := cases[i]
					vs, ok := checkFilterViolations(t, c.tree, subjects, narrowed)
					if !ok {
						if c.named {
							t.Errorf("%s does not generate:\n%s", c.key, c.tree.policySets())
						}
						continue
					}
					out := map[string]string{}
					for rel, d := range vs {
						key := c.key + "/" + rel
						if !shrink(c, key) {
							out[key] = fmt.Sprintf("%s\ntree:\n%s", d, c.tree.policySets())
							continue
						}
						small, sd := shrinkDiffTree(t, c.tree, subjects, rel, d)
						out[key] = fmt.Sprintf("%s\nshrunk tree:\n%s", sd, small.policySets())
					}
					mu.Lock()
					maps.Copy(found, out)
					mu.Unlock()
				}
			})
		}
	})
	return found
}

// shrinkDiffTree removes parts of tr while the relation rel still fails, in
// at most 200 edits, and returns the smallest tree it reached with the
// difference in that tree; d is the difference in tr.
func shrinkDiffTree(t *testing.T, tr *genTree, subjects []diffSubject, rel, d string) (*genTree, string) {
	t.Helper()
	steps := 0
	for changed := true; changed && steps < 200; {
		changed = false
		for _, edit := range treeEdits(tr) {
			if steps++; steps > 200 {
				break
			}
			c := edit(tr.clone())
			if vs, ok := checkFilterViolations(t, c, subjects, &ruleCounts{}); ok && vs[rel] != "" {
				tr, d, changed = c, vs[rel], true
				break
			}
		}
	}
	return tr, d
}

// A placeholder that fails under a target over the resource gives its node
// denied rows that are unknown (ADR-0099 R6, R9), not the DENY of the whole
// filter: a DENY_UNLESS_PERMIT set keeps the rows a sibling policy allows,
// and a PERMIT_UNLESS_DENY set has no rows left.
func TestAFailedPlaceholderUnderATargetOverTheResourceDeniesOnlyItsNode(t *testing.T) {
	const sets = `{"policySetId": "s1", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": %q, "tenantId": "t1", "policies": [
		{"policyId": "p0", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1",
			"rules": [{"ruleId": "r0", "target": "true", "effect": "ALLOW", "tenantId": "t1",
			"rsqlPredicate": "a==\"y\""}]},
		{"policyId": "p1", "target": "resource.c == 'q'", "combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "t1",
			"rules": [{"ruleId": "r1", "target": "true", "effect": "DENY", "tenantId": "t1",
			"rsqlPredicate": "b==${subject.nope}"}]}]}`
	for _, tt := range []struct {
		alg, want, text string
	}{
		{"DENY_UNLESS_PERMIT", FilterCondition, `a=="y"`},
		{"PERMIT_UNLESS_DENY", FilterDeny, ""},
	} {
		t.Run(tt.alg, func(t *testing.T) {
			got := filterOfRead(t, fmt.Sprintf(sets, tt.alg), nil)
			if got.Result != tt.want || got.Text[policyir.DialectRSQL] != tt.text {
				t.Errorf("check/filter(read) = %s %q, want %s %q", got.Result, got.Text[policyir.DialectRSQL],
					tt.want, tt.text)
			}
		})
	}
}

// diffFailing is a predicate whose placeholder names the declared GENERAL PIP
// subject.h, so it fails at request time where the call for h fails, while
// [diffBad] fails for every request.
var diffFailing = genPredicate{"failing", `b==${subject.h}`, `b = '${subject.h}'`, `"b": "${subject.h}"`,
	`b.eq("${subject.h}")`}

// A predicate whose PIP call fails at request time denies the filter where
// its rule is reached, and under a target over the resource gives its rule
// the rows of ADR-0099 R9, which the algorithms combine with its siblings'
// (R6, R9), as a predicate no source renders does. Each named
// tree of that shape is asked again with [diffFailing] in place of [diffBad]
// and every PIP call answered with an error.
func TestAPredicateWhosePIPFailsAtRequestTimeDeniesWhereItIsReached(t *testing.T) {
	named := checkFilterNamedTrees()
	for _, tt := range []struct {
		tree, want, text string
	}{
		{"an unrenderable simplified predicate after a policy that allows every row", FilterDeny, ""},
		{"an unrenderable simplified predicate before a policy that allows every row", FilterDeny, ""},
		{"an unrenderable predicate of a DENY rule whose condition is false", FilterDeny, ""},
		{"an unrenderable predicate of a DENY rule of another operation", FilterAllow, ""},
		{"an unrenderable predicate of a DENY rule under a policy target over the resource", FilterDeny, ""},
	} {
		t.Run(tt.tree, func(t *testing.T) {
			tr := named[tt.tree].clone()
			replaced := 0
			tr.eachSet(func(s *genSet) {
				for _, p := range s.policies {
					for _, r := range p.rules {
						if r.pred != nil && r.pred.name == diffBad.name {
							r.pred = &diffFailing
							replaced++
						}
					}
				}
			})
			if replaced == 0 {
				t.Fatalf("tree %q has no predicate %s to replace", tt.tree, diffBad.name)
			}
			tree, err := tr.export()
			if err != nil {
				t.Fatalf("export: %v", err)
			}
			m, err := GenerateFilter(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("GenerateFilter: %v\n%s", err, tr.policySets())
			}
			s := newDiffSubject(t, "x", "ERROR", "x")
			failed := resolved(t, "ERROR", "")
			got := placeholderAnswer(t, m, placeholderSetup{answer: &failed,
				req: Request{Values: s.values, Roles: s.mmSubject.roles}})
			failure := ""
			if got.Result != tt.want || got.Text[policyir.DialectRSQL] != tt.text {
				failure = fmt.Sprintf("check/filter(read) = %s %q, want %s %q\ntree:\n%s", got.Result,
					got.Text[policyir.DialectRSQL], tt.want, tt.text, tr.policySets())
			}
			reportFailure(t, "request-time/"+tt.tree, failure)
		})
	}
}

// A DENY rule under a target over the resource whose predicate substitutes a
// PIP whose call fails gives its node unknown denied rows (ADR-0099 R6, R9),
// so a DENY_UNLESS_PERMIT set keeps the rows a sibling policy allows. A
// condition that a failed source leaves unknown denies the whole list.
func TestAPredicateOverAFailedPIPUnderATargetOverTheResourceDeniesOnlyItsNode(t *testing.T) {
	const sets = `{"policySets": [{"policySetId": "s1", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [
		{"policyId": "p0", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1",
			"rules": [{"ruleId": "r0", "target": "true", "effect": "ALLOW", "tenantId": "t1",
			"rsqlPredicate": "a==\"y\""}]},
		{"policyId": "p1", "target": "resource.c == 'q'", "combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "t1",
			"rules": [{"ruleId": "r1", "target": "true", "effect": "DENY", "tenantId": "t1"%s,
			"rsqlPredicate": "b==${subject.h}"}]}]}]}`
	for _, tt := range []struct{ name, cond, want, text string }{
		{"no condition", "", FilterCondition, `a=="y"`},
		{"a condition over another source", `, "condition": "subject.g == 'x'"`, FilterDeny, ""},
		{"a condition over the same PIP", `, "condition": "subject.h == 'x'"`, FilterDeny, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			exp, err := policyir.FromRegular([]byte(fmt.Sprintf(sets, tt.cond)), []byte(`{"pips": [
				{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
				{"tenantId": "t1", "name": "subject.h", "pipType": "GENERAL", "url": "http://h"}]}`))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			m, err := GenerateFilter(exp.Trees["t1"], table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("GenerateFilter: %v", err)
			}
			failed := resolved(t, "ERROR", "")
			got := placeholderAnswer(t, m, placeholderSetup{answer: &failed})
			if got.Result != tt.want || got.Text[policyir.DialectRSQL] != tt.text {
				t.Errorf("check/filter(read) with every PIP call failed = %s %q, want %s %q", got.Result,
					got.Text[policyir.DialectRSQL], tt.want, tt.text)
			}
		})
	}
}
