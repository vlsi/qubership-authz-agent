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
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// comparedLists are lists whose elements equal one another in every way
// IS SUBSET and == tell apart: by text ignoring case, a number by its value
// against a numeric string, a list or an object against its structure text,
// two spellings of one number, duplicates, null, objects, and nested lists
// of numbers and numeric strings.
var comparedLists = []string{
	`[]`,
	`["a"]`,
	`["A", "b"]`,
	`["a", "a"]`,
	`[5]`,
	`["5.0"]`,
	`["5.00", 5]`,
	`["5.0", "5.00"]`,
	`[1e1, "10"]`,
	`[true, "TRUE"]`,
	`[true]`,
	`["true"]`,
	`[null]`,
	`[null, "a"]`,
	`[[1]]`,
	`["[1]"]`,
	`[[1.0], "x"]`,
	`[{"k": "v"}]`,
	`["{k=v}"]`,
	`[{"k": "V"}, "a"]`,
	`[["a", "b"], "[a, b]"]`,
	`[["1", "2", "3", "4"]]`,
	`[["1.0", "2", "3", "4"], [1, 2, 3, 4]]`,
	`[["1.0", 2, 3, 4]]`,
}

// comparedElements are elements of every kind a list comparison tells apart:
// strings in two cases, numbers and numeric strings in several spellings,
// booleans and their texts, lists and objects and their structure texts,
// and null.
var comparedElements = []string{
	`"a"`, `"A"`, `"b"`, `1`, `1.0`, `"1"`, `"1.0"`, `"01"`, `10e-1`, `2`, `"2"`,
	`true`, `"TRUE"`, `[1]`, `["1"]`, `"[1]"`, `["a", "b"]`, `"[a, b]"`,
	`{"k": "v"}`, `{"k": "1.0"}`, `"{k=v}"`, `null`, `["1", "2", "3", "4"]`, `[1, "2.0", 3, "4"]`,
}

// randomLists returns n lists of up to five elements of comparedElements,
// drawn by a generator with a fixed seed.
func randomLists(t *testing.T, n int) []jsonvalue.Value {
	t.Helper()
	r := rand.New(rand.NewPCG(205, 4))
	out := make([]jsonvalue.Value, n)
	for i := range out {
		elems := make([]string, r.IntN(6))
		for j := range elems {
			elems[j] = comparedElements[r.IntN(len(comparedElements))]
		}
		out[i] = decode(t, "["+strings.Join(elems, ", ")+"]")
	}
	return out
}

// sameElement reports whether two elements are equal by ADR-0083 R2 to R8:
// null equals nothing; two structures, that is lists or objects, are equal
// exactly; a structure equals a string of its structure text; a number equals
// a string BigDecimal reads as its value; other scalars are equal by their
// texts, ignoring case.
func sameElement(a, b jsonvalue.Value) bool {
	if a == nil || b == nil {
		return false
	}
	structure := func(v jsonvalue.Value) bool {
		switch v.(type) {
		case []jsonvalue.Value, *jsonvalue.Object:
			return true
		}
		return false
	}
	if structure(b) {
		a, b = b, a
	}
	if structure(a) {
		if s, ok := b.(string); ok {
			return legacyvalue.Fold(legacyvalue.StructureText(a)) == legacyvalue.Fold(s)
		}
		return sameExactly(a, b)
	}
	if _, ok := b.(jsonvalue.Number); ok {
		a, b = b, a
	}
	if n, ok := a.(jsonvalue.Number); ok {
		switch x := b.(type) {
		case jsonvalue.Number:
			return inputNumberValue(n) == inputNumberValue(x)
		case string:
			d, ok := jsonvalue.ParseBigDecimal(x)
			return ok && d.String() == inputNumberValue(n)
		}
		return false
	}
	return legacyvalue.Fold(fmt.Sprint(a)) == legacyvalue.Fold(fmt.Sprint(b))
}

// sameExactly reports whether == counts two elements as one (ADR-0083 R6).
func sameExactly(a, b jsonvalue.Value) bool {
	switch x := a.(type) {
	case []jsonvalue.Value:
		y, ok := b.([]jsonvalue.Value)
		return ok && slices.EqualFunc(x, y, sameExactly)
	case *jsonvalue.Object:
		y, ok := b.(*jsonvalue.Object)
		return ok && len(x.Keys()) == len(y.Keys()) && !slices.ContainsFunc(x.Keys(), func(k string) bool {
			v, _ := x.Get(k)
			w, ok := y.Get(k)
			return !ok || !sameExactly(v, w)
		})
	case jsonvalue.Number:
		y, ok := b.(jsonvalue.Number)
		return ok && inputNumberValue(x) == inputNumberValue(y)
	}
	switch b.(type) {
	case []jsonvalue.Value, *jsonvalue.Object:
		return false
	}
	return a == b
}

// comparesByPairs answers each kind of nc.list.compare by comparing every
// element of one list with every element of the other.
var comparesByPairs = map[string]func(a, b []jsonvalue.Value) bool{
	compareSubset: func(a, b []jsonvalue.Value) bool {
		return len(a) > 0 && every(a, func(x jsonvalue.Value) bool {
			return slices.ContainsFunc(b, func(y jsonvalue.Value) bool {
				_, object := y.(*jsonvalue.Object)
				return !object && sameElement(x, y)
			})
		})
	},
	compareAny: func(a, b []jsonvalue.Value) bool {
		return slices.ContainsFunc(a, func(x jsonvalue.Value) bool {
			return slices.ContainsFunc(b, func(y jsonvalue.Value) bool { return sameElement(x, y) })
		})
	},
	compareEq: func(a, b []jsonvalue.Value) bool {
		in := func(l []jsonvalue.Value) func(jsonvalue.Value) bool {
			return func(x jsonvalue.Value) bool {
				return slices.ContainsFunc(l, func(y jsonvalue.Value) bool { return sameExactly(x, y) })
			}
		}
		return every(a, in(b)) && every(b, in(a))
	},
}

func every(l []jsonvalue.Value, holds func(jsonvalue.Value) bool) bool {
	return !slices.ContainsFunc(l, func(x jsonvalue.Value) bool { return !holds(x) })
}

func TestListsCompareAsTheirElementsDoInPairs(t *testing.T) {
	values := randomLists(t, 250)
	for _, s := range comparedLists {
		values = append(values, decode(t, s))
	}
	for kind, want := range comparesByPairs {
		// one table for every pair, as in a request
		table, ls, held := &lists{}, make([]*list, len(values)), 0
		for i, v := range values {
			ls[i] = newList(v)
		}
		for i, v := range values {
			for j, w := range values {
				got, want := compareKinds[kind](table, ls[i], ls[j]), want(asList(v), asList(w))
				if got != want {
					t.Errorf("%s of %s and %s = %v, want %v", kind, jsonvalue.Encode(v), jsonvalue.Encode(w), got, want)
				}
				if want {
					held++
				}
			}
		}
		if held < len(values) {
			t.Errorf("%s holds for %d pairs, want at least %d", kind, held, len(values))
		}
	}
}

func TestAConditionOverTwoListsAnswersAsTheirElementsDoInPairs(t *testing.T) {
	t.Parallel()
	pips := `{"name": "subject.t", "pipType": "TOKEN", "claim": "t"}`
	for _, c := range []struct{ condition, left, kind string }{
		{"subject.t IS SUBSET resource.a", `["subj","t"]`, compareSubset},
		{"resource.b IS SUBSET resource.a", `["res",".b"]`, compareSubset},
		{"subject.t == resource.a", `["subj","t"]`, compareEq},
		{"resource.b == resource.a", `["res",".b"]`, compareEq},
	} {
		tree := tenantWithSetAndPIPs(t, "DENY_UNLESS_PERMIT", "ALLOW", c.condition, pips)
		for _, l := range comparedLists {
			for _, r := range comparedLists {
				left, right := resolved(t, "VALUE", l), resolved(t, "VALUE", r)
				want := comparesByPairs[c.kind](asList(left.Value), asList(right.Value))
				if got := decideValues(t, tree, DefaultOptions(), map[string]Resolved{c.left: left, keyA: right}); got != want {
					t.Errorf("allow(%s) of %s and %s = %v, want %v", c.condition, l, r, got, want)
				}
			}
		}
	}
}

// withListTexts is the input v of in with the JSON text of each list in place
// of its number, which depends on the order the lists were read in.
func withListTexts(in *Input, v ast.Value) ast.Value {
	o, ok := v.(ast.Object)
	if !ok {
		return v
	}
	out := ast.NewObject()
	o.Foreach(func(k, x *ast.Term) {
		switch {
		case k.Equal(strTerm(fieldList)):
			texts := ast.NewObject()
			x.Value.(ast.Object).Foreach(func(id, n *ast.Term) {
				i, _ := n.Value.(ast.Number).Int()
				texts.Insert(id, ast.StringTerm(jsonvalue.Encode(asList(in.records.lists.get(i).v))))
			})
			x = ast.NewTerm(texts)
		case k.Equal(strTerm(memberScopePasses)):
			var passes []*ast.Term
			x.Value.(*ast.Array).Foreach(func(p *ast.Term) { passes = append(passes, ast.NewTerm(withListTexts(in, p.Value))) })
			x = ast.ArrayTerm(passes...)
		}
		out.Insert(k, x)
	})
	return out
}

func isCrowded(v jsonvalue.Value) bool {
	_, over := crowded(v)
	return over
}

func TestAListIsCrowdedByMaxLookupSpellingsOfOneNumber(t *testing.T) {
	spellings := func(n int) []jsonvalue.Value {
		l := []jsonvalue.Value{"1"}
		for i := range n - 1 {
			l = append(l, "1."+strings.Repeat("0", i+1))
		}
		// a list of the number is equal to no number
		return append(l, []jsonvalue.Value{"1", "1.0"})
	}
	for _, tc := range []struct {
		n    int
		want bool
	}{{maxLookup - 1, false}, {maxLookup, true}} {
		if got := isCrowded(spellings(tc.n)); got != tc.want {
			t.Errorf("crowded(%d spellings of 1) = %v, want %v", tc.n, got, tc.want)
		}
		// the number 1 written as a number in place of one string
		mixed := append(spellings(tc.n-1), jsonvalue.Number("1"))
		if got := isCrowded(mixed); got != tc.want {
			t.Errorf("crowded(%d spellings of 1, one of them the number 1) = %v, want %v",
				tc.n, got, tc.want)
		}
	}
}

func TestSpellingsOfANumberThatDifferInCaseCrowdAListAsOne(t *testing.T) {
	pairs := make([]jsonvalue.Value, 0, maxLookup)
	for i := range maxLookup / 2 {
		pairs = append(pairs, fmt.Sprintf("0e%d", i), fmt.Sprintf("0E%d", i))
	}
	if isCrowded(pairs) {
		t.Errorf("crowded(%d strings of 0 that differ in pairs only in case) = true, want false", len(pairs))
	}
	distinct := make([]jsonvalue.Value, 0, maxLookup)
	for i := range maxLookup {
		distinct = append(distinct, fmt.Sprintf("0e%d", i))
	}
	if !isCrowded(distinct) {
		t.Errorf("crowded(%d strings of 0 of other texts) = false, want true", len(distinct))
	}
}

func TestAListIsCrowdedByMaxLookupListsThatDifferInCase(t *testing.T) {
	lists := func(n int) []jsonvalue.Value {
		var l []jsonvalue.Value
		for i := range n {
			s := []byte("aaaa")
			for j := range s {
				if i>>j&1 == 1 {
					s[j] = 'A'
				}
			}
			l = append(l, []jsonvalue.Value{string(s)})
		}
		return l
	}
	for _, tc := range []struct {
		n    int
		want bool
	}{{maxLookup - 1, false}, {maxLookup, true}} {
		if got := isCrowded(lists(tc.n)); got != tc.want {
			t.Errorf("crowded(%d lists that differ in case) = %v, want %v", tc.n, got, tc.want)
		}
	}
}

func TestAListIsCrowdedByMaxLookupListsOfOneStructureText(t *testing.T) {
	lists := structureTextPartitions()
	for _, tc := range []struct {
		n    int
		want bool
	}{{maxLookup - 1, false}, {maxLookup, true}} {
		if got := isCrowded(lists[:tc.n]); got != tc.want {
			t.Errorf("crowded(%d lists sharing a structure text) = %v, want %v", tc.n, got, tc.want)
		}
	}
}

// structureTextPartitions returns the 16 lists of strings whose structure
// text is [a, b, c, d, e]: the partitions of "a,b,c,d,e" into parts, joined
// within a part with ", ".
func structureTextPartitions() []jsonvalue.Value {
	parts := []string{"a", "b", "c", "d", "e"}
	var lists []jsonvalue.Value
	for mask := range 1 << (len(parts) - 1) {
		var l []jsonvalue.Value
		cur := parts[0]
		for j := 1; j < len(parts); j++ {
			if mask>>(j-1)&1 == 1 {
				cur += ", " + parts[j]
			} else {
				l = append(l, cur)
				cur = parts[j]
			}
		}
		lists = append(lists, append(l, cur))
	}
	return lists
}

func TestTheErrorOfAListCrowdedByTwoNumbersNamesTheSpellingsOfTheLeastOne(t *testing.T) {
	var elems []string
	for i := range maxLookup {
		elems = append(elems, fmt.Sprintf(`"1.%s"`, strings.Repeat("0", i+1)), fmt.Sprintf(`"0e%d"`, i))
	}
	value := "[" + strings.Join(elems, ", ") + "]"
	m, err := Generate(tenantWithSetAndPIPs(t, "PERMIT_UNLESS_DENY", "DENY", "subject.t IS SUBSET resource.a",
		`{"name": "subject.t", "pipType": "TOKEN", "claim": "t"}`), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	req := Request{Body: Body{Operation: "read", ResourceType: "doc"},
		Values: map[string]Resolved{`["subj","t"]`: resolved(t, "VALUE", value), keyA: resolved(t, "VALUE", `[["z"]]`)}}
	const want = `the value of subject.t, whose elements "0e0", "0e1", "0e2", "0e3", and 12 more compare equal to one value: `
	for range 5 {
		if _, err := Project(m, req); !errors.Is(err, errIndexTooBig) || !strings.HasPrefix(err.Error(), want) {
			t.Fatalf("Project with subject.t = %s:\nerr  = %v\nwant = %s…", value, err, want)
		}
	}
}

func TestTheFieldsOfARecordHoldEachTextInOneTerm(t *testing.T) {
	// OPA interns the integers up to 512 itself, so only the pool shares the
	// numbers past them.
	var v []jsonvalue.Value
	for i := range 600 {
		v = append(v, fmt.Sprintf("s%03d", i))
	}
	rec := sourceRecord((&Ref{}).whole(), Resolved{State: spectables.StateValue, Value: v, PIPList: true}, func() {}, func(refusal) {})
	held, fields := map[string]map[*ast.Term]bool{}, 0
	rec.fields(&lists{}, 0, func(_ string, f *ast.Term) {
		fields++
		ast.WalkTerms(f, func(x *ast.Term) bool {
			switch x.Value.(type) {
			case ast.String, ast.Number:
				k := x.Value.String()
				if held[k] == nil {
					held[k] = map[*ast.Term]bool{}
				}
				held[k][x] = true
			}
			return false
		})
	})
	if len(held) < len(v) {
		t.Fatalf("%d fields hold %d texts, want those of the %d elements", fields, len(held), len(v))
	}
	for text, ts := range held {
		if len(ts) > 1 {
			t.Fatalf("%s is held by %d terms, want 1", text, len(ts))
		}
	}
}

func TestAnAnswerOverTheMemoryOfTheRequestLeavesNoListInItsTable(t *testing.T) {
	// the limit of internal/regobuiltins.maxRequestDecoded
	const limit = 128 << 20
	ctx := (&regobuiltins.HTTP{Token: own, Log: regobuiltins.NewPIPLog(nil)}).Context(regobuiltins.WithCalls(context.Background()))
	if !regobuiltins.Charge(ctx, limit) {
		t.Fatalf("Charge(%d) of an empty request refused", limit)
	}
	b, failed := &records{}, 0
	_, err := b.answer(ctx, "k", "c", "", "subject.g", func() { failed++ }, func(func(), func(refusal)) (Record, error) {
		return Record{State: string(spectables.StateValue), List: newList([]jsonvalue.Value{true})}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if failed != 1 {
		t.Fatalf("readers of the refused answer told that the source failed = %d, want 1", failed)
	}
	if got := len(b.lists.all); got != 0 {
		t.Errorf("lists in the table after the refusal = %d, want 0", got)
	}
}

func TestAScopeRefusedAtItsLastPassLeavesNoListOfItsPassesInTheTable(t *testing.T) {
	m, req, ctx := scopeRequest(t, func(item func(list string) string) string {
		return passesOf(item, 1, 1, maxValueElements+1)
	}, &regobuiltins.HTTP{Token: own, Log: regobuiltins.NewPIPLog(nil)})
	in, err := Project(m, req)
	if err != nil {
		t.Fatal(err)
	}
	in.Context(ctx)
	if !in.ScopeFailed {
		t.Fatalf("ScopeFailed with a pass of %d elements = false, want true", maxValueElements+1)
	}
	passes := 0
	for _, l := range in.records.lists.all {
		if l != nil && l.pass != "" {
			passes++
		}
	}
	if passes != 0 || in.records.lists.passCost != 0 {
		t.Errorf("after the refusal: %d lists of passes of %d bytes, want 0 of 0", passes, in.records.lists.passCost)
	}
}

func TestABulkRequestKeepsNoAnswerForAnItemAndAPass(t *testing.T) {
	const items, passes = 20, 20
	condition := "resource.a IS SUBSET subject.permissionScope.domain"
	m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", condition), table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("Generate(%s): %v", condition, err)
	}
	var domains []string
	for i := range passes {
		domains = append(domains, fmt.Sprintf(`["d%d"]`, i))
	}
	b, err := NewBulk(m, Request{Scope: scopeOf(t, domains...)})
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	pq, ctx := allowQuery(t, m), regobuiltins.WithCalls(context.Background())
	for i := range items {
		evalBulkItem(t, pq, b, ctx, fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"a": ["r%d"]}}`, i))
	}
	if got := len(b.records.lists.answers); got > items+passes {
		t.Errorf("answers kept for %d items and %d passes = %d, want at most %d", items, passes, got, items+passes)
	}
}

func TestTheOperationsOfOneResourceKeepAnAnswerForAPassOnlyWhereTheResourceIsCompared(t *testing.T) {
	const operations, passes = 20, 30
	var ops, domains []string
	for i := range operations {
		ops = append(ops, fmt.Sprintf("read%d", i))
	}
	for i := range passes {
		domains = append(domains, fmt.Sprintf(`["d%d"]`, i))
	}
	for _, tc := range []struct {
		condition string
		want      int
	}{
		{"operation IS SUBSET subject.permissionScope.domain", 0},
		{"subject.permissionScope.domain CONTAINS ANY operation", 0},
		{"resourceType IS SUBSET subject.permissionScope.domain", 0},
		{"resource.a IS SUBSET subject.permissionScope.domain", passes},
		{"subject.permissionScope.domain CONTAINS ANY resource.a", passes},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			m, err := Generate(iterateTree(t, "DENY_UNLESS_PERMIT", tc.condition), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			entry := equivalenceEntry(t, `{"a": ["r"]}`, ops...)
			b, items, err := PrepareBulk(m, Request{Scope: scopeOf(t, domains...)}, []Entry{entry})
			if err != nil {
				t.Fatalf("PrepareBulk: %v", err)
			}
			pq, ctx := allowQuery(t, m), regobuiltins.WithCalls(context.Background())
			for i, item := range items {
				in, err := item.Input()
				if err != nil {
					t.Fatalf("Input of %s: %v", ops[i], err)
				}
				if _, err := pq.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value())); err != nil {
					t.Fatalf("Eval of %s: %v", ops[i], err)
				}
			}
			if got := len(b.records.lists.answers) + len(items[0].view.compared); got != tc.want {
				t.Errorf("answers kept after %d operations over %d passes = %d, want %d", operations, passes, got, tc.want)
			}
		})
	}
}

func TestTheCostOfAnElementCountsEveryKeyThatTheIndexesOfItsListHold(t *testing.T) {
	for _, element := range append([]string{`"[x"`, `"{x"`, `"[X"`, `""`}, comparedElements...) {
		table, l := &lists{}, newList(decode(t, "["+element+"]"))
		l.index(table)
		l.exact(table)
		want := valueCost(asList(l.v)[0]) + placeRoom
		for k := range table.ids {
			want += keyRoom + len(k.text)
		}
		if got := l.elementCost(asList(l.v)[0]); got != want {
			t.Errorf("elementCost(%s) = %d, want %d for the keys %v", element, got, want, table.ids)
		}
	}
}
