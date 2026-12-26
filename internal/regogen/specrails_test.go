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
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// specOperand is one operand of a comparison: how a condition writes it, the
// point of the tables it is on, and what the request holds for it.
type specOperand struct {
	spectables.Point
	text  string
	json  string // the value, "" in a state without one
	value jsonvalue.Value
	put   func(*specRequest)
	// source names what the operand reads. Two operands of one source hold
	// one value.
	source string
}

func (o specOperand) String() string {
	if o.json == "" {
		return fmt.Sprintf("%s in state %s", o.text, o.State)
	}
	if o.State != spectables.StateValue {
		return fmt.Sprintf("%s = %s in state %s", o.text, o.json, o.State)
	}
	return fmt.Sprintf("%s = %s", o.text, o.json)
}

// point names the state and the class of o as the key of a failure does.
func (o specOperand) point() string {
	s := string(o.Kind) + "/" + string(o.State)
	if o.State == spectables.StateValue {
		s = string(o.Kind) + "/" + string(o.Class)
	}
	return s
}

// empty reports whether the value of o is a list without elements.
func (o specOperand) empty() bool {
	v, ok := o.value.([]jsonvalue.Value)
	return ok && len(v) == 0
}

// specRequest is a request and the answers of the sources it calls.
type specRequest struct {
	req      Request
	resource *jsonvalue.Object
	pass     map[string]Resolved
	pips     map[string]string // the body a host answers; "" answers 503
	entitled map[string]string // the resource IDs of a reference; "" answers 503
}

// RoundTrip implements [http.RoundTripper].
func (r *specRequest) RoundTrip(q *http.Request) (*http.Response, error) {
	body, status := r.pips[q.URL.Host], http.StatusOK
	if q.URL.Host == "ent" {
		var refs []string
		body = "x"
		for as, ids := range r.entitled {
			if ids == "" {
				body = ""
				continue
			}
			var list []json.RawMessage
			if err := json.Unmarshal([]byte(ids), &list); err != nil {
				return nil, err
			}
			var resources []string
			for _, id := range list {
				resources = append(resources, `{"resourceId": `+string(id)+`}`)
			}
			refs = append(refs, fmt.Sprintf(`{"name": %q, "resources": [%s]}`, as, strings.Join(resources, ", ")))
		}
		if body != "" {
			body = `{"entitlements": [{"resourceType": "T", "references": [` + strings.Join(refs, ", ") + `]}]}`
		}
	}
	if body == "" {
		status = http.StatusServiceUnavailable
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{},
		Request: q}, nil
}

// specPIPs declares the PIPs of the operands of both sides.
const specPIPs = `{"name": "subject.tokl", "pipType": "TOKEN", "claim": "tokl"},
	{"name": "subject.tokr", "pipType": "TOKEN", "claim": "tokr"},
	{"name": "subject.hdrl", "pipType": "HEADER", "header": "X-L"},
	{"name": "subject.hdrr", "pipType": "HEADER", "header": "X-R"},
	{"name": "subject.genl", "pipType": "GENERAL", "url": "http://genl"},
	{"name": "subject.genr", "pipType": "GENERAL", "url": "http://genr"},
	{"name": "subject.fltl", "pipType": "FILTERED", "url": "http://fltl"},
	{"name": "subject.fltr", "pipType": "FILTERED", "url": "http://fltr"},
	{"name": "subject.map", "pipType": "MAPPING", "customMapping": {}}`

// specStrings are the strings an operand of any kind may hold: a text in two
// cases, numbers written as text, the Java texts of a list and of an object,
// and a path for MATCH.
var specStrings = []string{`"abc"`, `"ABC"`, `"5"`, `"5.0"`, `"x"`, `"true"`, `"/a/b"`, `"[abc]"`, `"[abc, x]"`, `"{k=v}"`,
	`"[null]"`, `"[]"`, `""`}

// specValues are the values of each class that an operand read as JSON may
// hold.
var specValues = map[spectables.Class][]string{
	spectables.ClassString: specStrings,
	spectables.ClassScalar: {`5`, `5.0`, `10`, `true`},
	spectables.ClassList: {`["abc"]`, `["ABC"]`, `["abc", "x"]`, `["x", "abc"]`, `[5]`, `["5.0"]`, `[5, 10]`, `[true]`,
		`["[abc]"]`, `["[abc]", "x"]`, `["{k=v}"]`, `["{k=v}", "x"]`, `["[null]"]`, `["[null]", "x"]`, `["[[\"abc\"]]"]`,
		`["[[\"abc\"]]", "x"]`},
	spectables.ClassNullElement: {`[null]`, `[null, "abc"]`, `["abc", "x", null]`, `[5, null]`, `["[abc]", null]`,
		`["{k=v}", null]`, `["[[\"abc\"]]", null]`, `["[null]", null]`, `["true", null]`},
	spectables.ClassNested: {`[["abc"]]`, `[{"k": "v"}]`, `["abc", "x", ["x"]]`, `[5, ["x"]]`, `["[abc]", ["x"]]`,
		`["{k=v}", ["x"]]`, `["[[\"abc\"]]", ["x"]]`, `["[null]", ["x"]]`, `["true", ["x"]]`},
	spectables.ClassObject: {`{"k": "v"}`, `{"k": "V"}`, `{}`},
	spectables.ClassNull:   {`null`},
}

// specStringLists are the values of a list that holds strings alone.
var specStringLists = []string{`["abc"]`, `["ABC"]`, `["abc", "x"]`, `["5"]`, `["5.0"]`, `["true"]`, `["true", "x"]`,
	`["[abc]"]`, `["[abc]", "x"]`, `["{k=v}"]`, `["{k=v}", "x"]`, `["[null]"]`, `["[null]", "x"]`, `["[[\"abc\"]]"]`,
	`["[[\"abc\"]]", "x"]`, `["5", "x"]`}

// specGeneral are the bodies of a GENERAL or FILTERED PIP by the state and
// the class they give, each with the value it gives. A body that repeats one
// value, a list included, gives that value.
var specGeneral = map[string][][2]string{
	"VALUE string": {{`["abc"]`, `"abc"`}, {`["ABC"]`, `"ABC"`}, {`["5"]`, `"5"`}, {`["5.0"]`, `"5.0"`}, {`["x"]`, `"x"`},
		{`["true"]`, `"true"`}, {`["/a/b"]`, `"/a/b"`}, {`["[abc]"]`, `"[abc]"`}, {`["[abc, x]"]`, `"[abc, x]"`},
		{`["{k=v}"]`, `"{k=v}"`}, {`["[null]"]`, `"[null]"`}, {`["[]"]`, `"[]"`}},
	"VALUE scalar": {{`5`, `5`}, {`10`, `10`}, {`true`, `true`}, {`[5, 5]`, `5`}, {`[5, 5.0]`, `5`}, {`[true, true]`, `true`}},
	"VALUE pip_list": {{`["abc", "x"]`, ``}, {`["ABC", "5"]`, ``}, {`[5, 10]`, ``}, {`[true, "x"]`, ``}, {`["true", "x"]`, ``},
		{`[null, "abc"]`, ``}, {`["abc", null]`, ``}, {`[5, null]`, ``}, {`["[abc]", "x"]`, ``}, {`["{k=v}", "x"]`, ``},
		{`["[null]", "x"]`, ``}, {`["[[\"abc\"]]", "x"]`, ``}, {`[["abc"], "x"]`, ``}, {`[{"k": "v"}, "x"]`, ``},
	},
	"VALUE list": {{`[["abc"], ["abc"]]`, `["abc"]`}, {`[["abc", "x"], ["abc", "x"]]`, `["abc", "x"]`}, {`[[5], [5]]`, `[5]`},
		{`[[true], [true]]`, `[true]`}, {`[["{k=v}"], ["{k=v}"]]`, `["{k=v}"]`}, {`[["[abc]"], ["[abc]"]]`, `["[abc]"]`},
		{`[["[null]"], ["[null]"]]`, `["[null]"]`}, {`[["true"], ["true"]]`, `["true"]`}, {`[["[[\"abc\"]]"], ["[[\"abc\"]]"]]`, `["[[\"abc\"]]"]`},
		{`[[], []]`, `[]`}},
	"VALUE list_with_null": {{`[[null], [null]]`, `[null]`}},
	"VALUE nested_list":    {{`[[["abc"]], [["abc"]]]`, `[["abc"]]`}, {`[[{"k": "v"}], [{"k": "v"}]]`, `[{"k": "v"}]`}},
	"VALUE object":         {{`[{"k": "v"}, {"k": "v"}]`, `{"k": "v"}`}, {`[{}, {}]`, `{}`}},
	"VALUE null":           {{`[null, null]`, `null`}},
	"PIP_EMPTY":            {{`[]`, ``}},
	"PIP_NULL":             {{`null`, ``}},
	"ERROR":                {{``, ``}},
	"SINGLE_ODD":           {{`[null]`, `[null]`}, {`[true]`, `[true]`}, {`[{"k": "v"}]`, `[{"k": "v"}]`}, {`[5]`, `[5]`}},
}

// specLiterals are the texts of the literal kinds and the value of each.
var specLiterals = map[spectables.Kind][][2]string{
	spectables.KindLitStr: {{`'abc'`, `"abc"`}, {`'ABC'`, `"ABC"`}, {`'5'`, `"5"`}, {`'5.0'`, `"5.0"`}, {`'true'`, `"true"`},
		{`'[abc]'`, `"[abc]"`}, {`'{k=v}'`, `"{k=v}"`}, {`'[null]'`, `"[null]"`}, {`'[["abc"]]'`, `"[[\"abc\"]]"`}},
	spectables.KindLitNum:  {{`5`, `5`}, {`5.0`, `5.0`}, {`10`, `10`}},
	spectables.KindLitBool: {{`true`, `true`}, {`false`, `false`}},
	spectables.KindListStr1: {{`'abc'`, `["abc"]`}, {`'5'`, `["5"]`}, {`'true'`, `["true"]`}, {`'[abc]'`, `["[abc]"]`},
		{`'{k=v}'`, `["{k=v}"]`}, {`'[null]'`, `["[null]"]`}, {`'[["abc"]]'`, `["[[\"abc\"]]"]`}},
	spectables.KindListStrN: {{`'abc', 'x'`, `["abc", "x"]`}, {`'5', 'true'`, `["5", "true"]`}, {`'[abc]', '{k=v}'`, `["[abc]", "{k=v}"]`},
		{`'[null]', '[["abc"]]'`, `["[null]", "[[\"abc\"]]"]`}},
	spectables.KindListNum1: {{`5`, `[5]`}, {`10`, `[10]`}},
	spectables.KindListNumN: {{`5, 10`, `[5, 10]`}, {`7, 8`, `[7, 8]`}},
	spectables.KindPattern:  {{`/a/*`, `"/a/*"`}, {`abc`, `"abc"`}},
}

// specOperands returns the operands of kind on the side given, l or r, that
// represent every state and every class of its domain. A state, a class, or a
// kind of the tables without a representative fails the test.
func specOperands(t *testing.T, kind spectables.Kind, side string) []specOperand {
	t.Helper()
	dom, ok := table(t).Domain(kind)
	if !ok {
		t.Fatalf("the tables hold no domain of kind %s", kind)
	}
	if lits, ok := specLiterals[kind]; ok {
		var out []specOperand
		for _, l := range lits {
			out = append(out, specOperand{Point: spectables.Point{Kind: kind, State: spectables.StateValue, Class: dom.Classes[0]},
				text: l[0], json: l[1], value: mustDecode(t, l[1]), put: func(*specRequest) {}, source: "literal " + l[0]})
		}
		return out
	}
	// at returns the values of a state and a class
	at := func(s spectables.State, c spectables.Class) []string {
		switch {
		case s != spectables.StateValue:
			return []string{""}
		case kind == spectables.KindSubjScopes || kind == spectables.KindSubjPermissions,
			kind == spectables.KindSubjPermissionScope && c == spectables.ClassList:
			return specStringLists
		case c == spectables.ClassPIPList:
			return []string{`["abc", "x"]`, `["ABC", "5"]`, `["5", "5.0"]`, `["true", "x"]`, `["[abc]", "x"]`, `["{k=v}", "x"]`,
				`["[null]", "x"]`, `["[[\"abc\"]]", "x"]`}
		}
		return specValues[c]
	}
	name := map[spectables.Kind]string{
		spectables.KindOperation: "operation", spectables.KindResourceType: "resourceType", spectables.KindResource: "resource",
		spectables.KindResPath: "resource." + side, spectables.KindResNested: "resource." + side + ".n",
		spectables.KindResJSONPath: "resource.j" + side + "[0]", spectables.KindSubjID: "subject.id",
		spectables.KindSubjName: "subject.name", spectables.KindSubjType: "subject.type",
		spectables.KindSubjServiceAccount: "subject.serviceAccount", spectables.KindSubjRoles: "subject.roles",
		spectables.KindSubjScopes: "subject.scopes", spectables.KindSubjPermissions: "subject.permissions",
		spectables.KindSubjPermissionScope: "subject.permissionScope." + side, spectables.KindSubjIsM2M: "subject.isM2M",
		spectables.KindPIPToken: "subject.tok" + side, spectables.KindPIPHeader: "subject.hdr" + side,
		spectables.KindPIPGeneral: "subject.gen" + side, spectables.KindPIPFiltered: "subject.flt" + side,
		spectables.KindPIPMapping: "subject.map", spectables.KindEntitled: "subject.entitledResources.of('T').as('" + side + "')",
		spectables.KindNull: "null",
	}[kind]
	if name == "" {
		t.Fatalf("no operand represents kind %s: add its text and its values", kind)
	}
	var out []specOperand
	add := func(s spectables.State, c spectables.Class, text, value string, put func(*specRequest, Resolved)) {
		o := specOperand{Point: spectables.Point{Kind: kind, State: s, Class: c}, text: text, json: value, source: name}
		r := Resolved{State: s, PIPList: c == spectables.ClassPIPList}
		if value != "" {
			o.value = mustDecode(t, value)
			r.Value = o.value
		}
		o.put = func(q *specRequest) { put(q, r) }
		out = append(out, o)
	}
	for _, s := range dom.States {
		classes := dom.Classes
		if s != spectables.StateValue {
			classes = []spectables.Class{""}
		}
		for _, c := range classes {
			before := len(out)
			switch kind {
			case spectables.KindPIPGeneral, spectables.KindPIPFiltered:
				host := strings.TrimPrefix(name, "subject.")
				if s == spectables.StateAbsent {
					// only the request of an anonymous subject makes no call
					add(s, c, name, "", func(q *specRequest, _ Resolved) { q.req.Anonymous = true })
				}
				for _, b := range specGeneral[strings.TrimSpace(string(s)+" "+string(c))] {
					body, value := b[0], b[1]
					if c == spectables.ClassPIPList && value == "" {
						value = body
					}
					add(s, c, name, value, func(q *specRequest, _ Resolved) { q.pips[host] = body })
				}
			case spectables.KindEntitled:
				if s == spectables.StateAbsent {
					// entCall gives the state to no subject: it calls the
					// service for each that has an id, and fails for the others
					continue
				}
				values := at(s, c)
				if s == spectables.StateEmptyColl {
					values = []string{`[]`}
				}
				for _, v := range values {
					add(s, c, name, v, func(q *specRequest, _ Resolved) { q.entitled[side] = v })
				}
			case spectables.KindResJSONPath:
				key := "j" + side
				set := func(v string) func(*specRequest, Resolved) {
					return func(q *specRequest, _ Resolved) { q.resource.Set(key, mustDecode(t, v)) }
				}
				switch s {
				case spectables.StateValue:
					for _, v := range at(s, c) {
						add(s, c, name, v, set("["+v+"]"))
					}
				case spectables.StateAbsent:
					add(s, c, name, "", func(*specRequest, Resolved) {})
				case spectables.StateNull:
					add(s, c, name, "", set(`[null]`))
				case spectables.StateEmptyColl:
					add(s, c, name, "", set(`[[]]`))
				case spectables.StateIndexOOB:
					add(s, c, name, "", set(`[]`))
				case spectables.StateEmptySel:
					add(s, c, "resource."+key+"[*].id", "", set(`[]`))
				case spectables.StateError:
					add(s, c, name+".", "", func(q *specRequest, r Resolved) { q.req.Values[specKey("res", "."+key+"[0].")] = r })
				}
			case spectables.KindSubjPermissionScope:
				key := specKey("subj", "permissionScope."+side)
				for _, v := range at(s, c) {
					add(s, c, name, v, func(q *specRequest, r Resolved) { q.pass[key] = r })
				}
			default:
				text, key := name, ""
				switch kind {
				case spectables.KindOperation, spectables.KindResourceType:
				case spectables.KindResource:
					key = specKey("res", "")
				case spectables.KindNull:
					key = specKey("null")
				case spectables.KindResPath, spectables.KindResNested:
					if s == spectables.StateError {
						if kind == spectables.KindResPath {
							// a path that ends in a dot has two steps, so it is of kind
							// res:nested
							continue
						}
						text = "resource." + side + "."
					}
					key = specKey("res", strings.TrimPrefix(text, "resource"))
				default:
					key = specKey("subj", strings.TrimPrefix(name, "subject."))
				}
				for _, v := range at(s, c) {
					add(s, c, text, v, func(q *specRequest, r Resolved) {
						switch kind {
						case spectables.KindOperation:
							q.req.Body.Operation = r.Value
						case spectables.KindResourceType:
							q.req.Body.ResourceType = r.Value
						default:
							q.req.Values[key] = r
						}
					})
				}
			}
			if len(out) == before {
				t.Fatalf("no operand represents state %s, class %q of kind %s: add a value", s, c, kind)
			}
		}
	}
	return out
}

// specAborts is the outcome of a comparison that ends its rule in legacy. The
// agent reads it as false whether or not the operator is negated.
const specAborts spectables.Outcome = "ABORT"

// specOutcome is what the specification gives l op r: the outcome of the
// tables where they give one, the rules of ADR-0083 and ADR-0098 over the
// values where the tables leave the outcome to the values, and unknown over a
// source that failed (ADR-0098 R1), unless every value the source could give
// has one outcome (R2).
func specOutcome(t *testing.T, op spectables.Operator, l specOperand, r *specOperand, settled map[spectables.Key]specCell) specCell {
	t.Helper()
	k := spectables.Key{Op: op, Left: l.Point}
	if r != nil {
		k.Right = r.Point
	}
	c, ok := settled[k]
	if !ok {
		c = specPointOutcome(t, op, l, r)
		settled[k] = c
	}
	if c.outcome == spectables.OutcomeByValue {
		c.outcome = specValueOutcome(t, op, l, r)
	}
	return c
}

// specCell is an outcome beside the cell of the tables it comes from.
type specCell struct {
	outcome spectables.Outcome
	cell    spectables.Cell
}

// specLookup is the cell of the tables for op over the points l and r in the
// condition of an ALLOW rule.
func specLookup(t *testing.T, op spectables.Operator, l, r spectables.Point) spectables.Cell {
	t.Helper()
	inIterate := func(p spectables.Point) bool {
		return p.Kind == spectables.KindSubjPermissionScope && p.State != spectables.StateScopeOutside
	}
	c, err := table(t).Lookup(spectables.Key{Op: op, Left: l, Right: r,
		Context: spectables.Context{Place: spectables.PlaceRuleCondition, Effect: spectables.EffectAllow,
			InIterate: inIterate(l) || inIterate(r)}})
	if err != nil {
		t.Fatalf("Lookup(%s, %v, %v): %v", op, l, r, err)
	}
	return c
}

// specPointOutcome is the outcome of [specOutcome] where the points of the
// operands settle it, and by_value where their values do.
func specPointOutcome(t *testing.T, op spectables.Operator, l specOperand, r *specOperand) specCell {
	t.Helper()
	lookup := func(l, r spectables.Point) spectables.Cell { return specLookup(t, op, l, r) }
	var rp spectables.Point
	if r != nil {
		rp = r.Point
	}
	c := lookup(l.Point, rp)
	lf, rf := specFailed(l), r != nil && specFailed(*r)
	if (lf || rf) && c.Outcome != spectables.OutcomeUnsupported {
		if lf && rf || c.Outcome == spectables.OutcomeU {
			return specCell{spectables.OutcomeU, c}
		}
		kind := l.Kind
		if rf {
			kind = rp.Kind
		}
		var settled spectables.Outcome
		for _, p := range specPoints(t, kind) {
			o := lookup(p, rp).Outcome
			if rf {
				o = lookup(l.Point, p).Outcome
			}
			if p.State == spectables.StateError {
				continue
			}
			if o != spectables.OutcomeT && o != spectables.OutcomeF || settled != "" && o != settled {
				return specCell{spectables.OutcomeU, c}
			}
			settled = o
		}
		return specCell{settled, c}
	}
	return specCell{c.Outcome, c}
}

// specValueOutcome is the outcome of a cell that depends on the values, by
// the rules of ADR-0083 and ADR-0098.
func specValueOutcome(t *testing.T, op spectables.Operator, l specOperand, r *specOperand) spectables.Outcome {
	t.Helper()
	var rp spectables.Point
	if r != nil {
		rp = r.Point
	}
	positive, negated := spectables.Negations[op]
	if !negated {
		positive = op
	}
	o := specOddList(positive, l, r)
	if o == "" {
		// a list of one element that the operator reads is a value like the
		// list of an answer of several values
		asList := func(p spectables.Point) spectables.Point {
			if p.State == spectables.StateSingleOdd {
				p.State, p.Class = spectables.StateValue, spectables.ClassPIPList
			}
			return p
		}
		if d := specLookup(t, op, asList(l.Point), asList(rp)); d.Outcome != spectables.OutcomeByValue {
			return d.Outcome
		}
		o = specByValue(positive, l, r)
	}
	switch {
	case o == specAborts:
		o = spectables.OutcomeF
	case negated && o == spectables.OutcomeT:
		o = spectables.OutcomeF
	case negated && o == spectables.OutcomeF:
		o = spectables.OutcomeT
	}
	return o
}

// specFailed reports whether the source of o failed. The state ERROR of a
// path of the resource is the path written with a dot at its end, which is not
// a source.
func specFailed(o specOperand) bool {
	return o.State == spectables.StateError && !strings.HasPrefix(o.text, "resource.")
}

func specPoints(t *testing.T, kind spectables.Kind) []spectables.Point {
	t.Helper()
	dom, _ := table(t).Domain(kind)
	var out []spectables.Point
	for _, s := range dom.States {
		if s != spectables.StateValue {
			out = append(out, spectables.Point{Kind: kind, State: s})
			continue
		}
		for _, c := range dom.Classes {
			out = append(out, spectables.Point{Kind: kind, State: s, Class: c})
		}
	}
	return out
}

func boolOutcome(b bool) spectables.Outcome {
	if b {
		return spectables.OutcomeT
	}
	return spectables.OutcomeF
}

// specOddList is the outcome of a comparison that a PIP body of one element
// that is null, a boolean, a number, or an object decides without its value,
// or "" where it does not. Such a body is a list for an operator that reads a
// collection on its side, and a failure for any other; a null element also
// fails IN on the right, and CONTAINS and CONTAINS ANY on the left.
func specOddList(op spectables.Operator, l specOperand, r *specOperand) spectables.Outcome {
	null := func(o specOperand) bool { return slices.Contains(o.value.([]jsonvalue.Value), nil) }
	if l.State == spectables.StateSingleOdd {
		switch op {
		case spectables.OpIsEmpty, spectables.OpIsSubset:
		case spectables.OpContains, spectables.OpContainsAny:
			if !null(l) {
				break
			}
			if slices.Contains(specResourceKinds, r.Kind) {
				// an attribute without a value decides before the null element
				switch {
				case r.State == spectables.StateAbsent:
					return specAborts
				case r.State == spectables.StateNull,
					r.State == spectables.StateEmptyColl && op == spectables.OpContainsAny:
					return spectables.OutcomeF
				}
			}
			return spectables.OutcomeU
		default:
			return spectables.OutcomeU
		}
	}
	if r != nil && r.State == spectables.StateSingleOdd {
		switch op {
		case spectables.OpIsSubset, spectables.OpContainsAny:
		case spectables.OpIn:
			if null(*r) {
				return spectables.OutcomeU
			}
		default:
			return spectables.OutcomeU
		}
	}
	return ""
}

// specResourceKinds are the kinds of an attribute of the resource but null,
// the attribute resource.null.
var specResourceKinds = []spectables.Kind{spectables.KindResource, spectables.KindResPath, spectables.KindResNested,
	spectables.KindResJSONPath}

// specByValue is the outcome of the positive operator op over the values of l
// and r. A negated operator swaps T and F.
func specByValue(op spectables.Operator, l specOperand, r *specOperand) spectables.Outcome {
	list := func(v jsonvalue.Value) ([]jsonvalue.Value, bool) {
		x, ok := v.([]jsonvalue.Value)
		return x, ok
	}
	// items reads a scalar as a list of it
	items := func(v jsonvalue.Value) []jsonvalue.Value {
		if x, ok := list(v); ok {
			return x
		}
		return []jsonvalue.Value{v}
	}
	hasNull := func(v jsonvalue.Value) bool {
		x, _ := list(v)
		return slices.Contains(x, nil)
	}
	if r == nil {
		x, ok := list(l.value)
		return boolOutcome(ok && len(x) == 0)
	}
	if op == spectables.OpMatch {
		s, ok := l.value.(string)
		if !ok {
			return specAborts
		}
		// every pattern of specLiterals is a path.Match pattern of the same meaning
		m, _ := path.Match(strings.ToLower(r.value.(string)), strings.ToLower(s))
		return boolOutcome(m)
	}
	hasValue := r.State == spectables.StateValue || r.State == spectables.StateSingleOdd
	// a state without a value compares as an empty list
	var rv jsonvalue.Value = []jsonvalue.Value{}
	if hasValue {
		rv = r.value
	}
	attribute := slices.Contains(specResourceKinds, r.Kind)
	_, literal := specLiterals[r.Kind]
	rl, rIsList := list(rv)
	if (op == spectables.OpEQ || op == spectables.OpContains) && len(rl) > 1 && !literal && !attribute {
		return specAborts
	}
	if hasValue {
		// a null element ends the comparison before the values are compared
		if op == spectables.OpIn && hasNull(rv) || op == spectables.OpContains && hasNull(l.value) ||
			op == spectables.OpContainsAny && hasNull(l.value) && !hasNull(rv) {
			return spectables.OutcomeU
		}
	}
	any2 := func(ls, rs []jsonvalue.Value) bool {
		return slices.ContainsFunc(ls, func(a jsonvalue.Value) bool {
			return slices.ContainsFunc(rs, func(b jsonvalue.Value) bool { return specEqual(a, b) })
		})
	}
	ll, lIsList := list(l.value)
	switch op {
	case spectables.OpEQ:
		if lIsList && rIsList {
			// two lists compare as Set.equals
			in := func(xs, ys []jsonvalue.Value) bool {
				return !slices.ContainsFunc(xs, func(x jsonvalue.Value) bool {
					return !slices.ContainsFunc(ys, func(y jsonvalue.Value) bool { return specSame(x, y) })
				})
			}
			return boolOutcome(in(ll, rl) && in(rl, ll))
		}
		return boolOutcome(specEqual(l.value, rv))
	case spectables.OpLT, spectables.OpLE, spectables.OpGT, spectables.OpGE:
		a, aok := specNumber(l.value, true)
		b, bok := specNumber(rv, true)
		if !aok || !bok {
			return spectables.OutcomeF
		}
		c := a.Compare(b)
		return boolOutcome(op == spectables.OpLT && c < 0 || op == spectables.OpLE && c <= 0 ||
			op == spectables.OpGT && c > 0 || op == spectables.OpGE && c >= 0)
	case spectables.OpIn, spectables.OpContains:
		_, object := l.value.(*jsonvalue.Object)
		if object && op == spectables.OpContains && rIsList {
			// an object contains its Java text or an equal object, never a list
			return spectables.OutcomeF
		}
		if object || op == spectables.OpIn {
			return boolOutcome(specHolds(l.value, rv))
		}
		if attribute && rIsList {
			// an attribute that is a list is one value, which no element equals
			return spectables.OutcomeF
		}
		return boolOutcome(any2(items(l.value), items(rv)))
	case spectables.OpContainsAny:
		return boolOutcome(any2(items(l.value), items(rv)))
	case spectables.OpIsSubset:
		// an object on the right holds nothing, and a string on the left does
		// not equal a boolean
		has := func(x jsonvalue.Value) bool {
			return slices.ContainsFunc(items(rv), func(y jsonvalue.Value) bool {
				_, text := x.(string)
				_, flag := y.(bool)
				_, object := y.(*jsonvalue.Object)
				return !object && (!text || !flag) && specEqual(x, y)
			})
		}
		return boolOutcome(len(items(l.value)) > 0 && !slices.ContainsFunc(items(l.value),
			func(x jsonvalue.Value) bool { return !has(x) }))
	}
	return ""
}

// specHolds is x IN y: a list or an object equals a string that is its Java
// text, an object also an equal object, and a scalar an equal element.
func specHolds(x, y jsonvalue.Value) bool {
	ys, ok := y.([]jsonvalue.Value)
	if !ok {
		ys = []jsonvalue.Value{y}
	}
	text := false
	switch x.(type) {
	case *jsonvalue.Object:
		if _, ok := y.(*jsonvalue.Object); ok {
			return specSame(x, y)
		}
		text = true
	case []jsonvalue.Value:
		text = true
	}
	return slices.ContainsFunc(ys, func(y jsonvalue.Value) bool {
		_, isText := y.(string)
		return (isText || !text) && specEqual(x, y)
	})
}

// specEqual is == between two operands that are not both lists (ADR-0083): a
// number equals a number or a string by value, a list or an object equals a
// string that is its Java text in any case, two objects and two lists as
// elements are equal as Map.equals and List.equals find them, and any two
// other values have equal texts in any case. null equals nothing.
func specEqual(a, b jsonvalue.Value) bool {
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
	text := func(v jsonvalue.Value) string {
		switch v := v.(type) {
		case string:
			return v
		case bool:
			return fmt.Sprint(v)
		}
		return legacyvalue.StructureText(v)
	}
	_, an := a.(jsonvalue.Number)
	_, bn := b.(jsonvalue.Number)
	_, as := a.(string)
	_, bs := b.(string)
	switch {
	case structure(a) && structure(b):
		return specSame(a, b)
	case structure(a) && !bs || structure(b) && !as:
		return false
	case !structure(a) && !structure(b) && (an || bn):
		x, xok := specNumber(a, true)
		y, yok := specNumber(b, true)
		return xok && yok && x.Compare(y) == 0
	}
	return strings.EqualFold(text(a), text(b))
}

// specSame is whether two elements of a list or two members of an object are
// equal: with the type and the case, a number by its value, and a list inside
// in order.
func specSame(a, b jsonvalue.Value) bool {
	switch x := a.(type) {
	case []jsonvalue.Value:
		y, ok := b.([]jsonvalue.Value)
		return ok && slices.EqualFunc(x, y, specSame)
	case *jsonvalue.Object:
		y, ok := b.(*jsonvalue.Object)
		if !ok || len(x.Keys()) != len(y.Keys()) {
			return false
		}
		for _, k := range x.Keys() {
			v, _ := x.Get(k)
			w, has := y.Get(k)
			if !has || !specSame(v, w) {
				return false
			}
		}
		return true
	case jsonvalue.Number:
		n, nok := specNumber(a, false)
		m, mok := specNumber(b, false)
		return nok && mok && n.Compare(m) == 0
	}
	if _, ok := b.([]jsonvalue.Value); ok {
		return false
	}
	return a == b
}

// specNumber reads v as BigDecimal does: a number, and a string where strings
// is set.
func specNumber(v jsonvalue.Value, strings bool) (jsonvalue.Decimal, bool) {
	switch v := v.(type) {
	case jsonvalue.Number:
		return jsonvalue.ParseDecimal(string(v))
	case string:
		if strings {
			return jsonvalue.ParseDecimal(v)
		}
	}
	return jsonvalue.Decimal{}, false
}

// specCase is one comparison of a module, by its text, by whether it stands in
// a set with an iterate over the permission scope, and by whether some request
// makes it unknown.
type specCase struct {
	op      spectables.Operator
	l, r    string
	iterate bool
	unknown bool
}

func (c specCase) String() string {
	if c.r == "" {
		return c.l + " " + specWords(c.op)
	}
	return c.l + " " + specWords(c.op) + " " + c.r
}

// specWords is the operator as a condition writes it.
func specWords(op spectables.Operator) string {
	if s, ok := map[spectables.Operator]string{spectables.OpEQ: "==", spectables.OpNE: "!=", spectables.OpLT: "<",
		spectables.OpLE: "<=", spectables.OpGT: ">", spectables.OpGE: ">="}[op]; ok {
		return s
	}
	return strings.ReplaceAll(string(op), "_", " ")
}

// specTree returns the tree that decides each case three ways, for the
// selector "<index>t", "<index>f", and "<index>c": an ALLOW rule of the
// comparison, which allows where it is true; a DENY rule of it under
// PERMIT_UNLESS_DENY, which allows where it is false; and an ALLOW rule of it
// beside one without a condition, which allows unless a source failed
// (ADR-0098 R11). A case no request makes unknown has the first two alone.
func specTree(t *testing.T, cases []specCase, perItem bool, selector string) *policyir.Tree {
	t.Helper()
	var sets []string
	for i, c := range cases {
		sets = append(sets, specSets(i, c, selector)...)
	}
	return specLoad(t, sets, specPIPsOf(perItem))
}

// specPIPsOf returns the PIPs of tenant t1. With perItem, the call of a
// GENERAL PIP sends the id of the resource.
func specPIPsOf(perItem bool) string {
	pips := strings.ReplaceAll(specPIPs, `{"name"`, `{"tenantId": "t1", "name"`)
	if perItem {
		pips = strings.ReplaceAll(pips, `"GENERAL",`, `"GENERAL", "requestAttributes": {"id": "${resource.id}"},`)
	}
	return pips
}

// specSets returns the policy sets of the case c, the i-th of [specTree].
func specSets(i int, c specCase, selector string) []string {
	var sets []string
	for _, way := range []struct{ id, algorithm, effect, beside string }{
		{"t", "DENY_UNLESS_PERMIT", "ALLOW", ""}, {"f", "PERMIT_UNLESS_DENY", "DENY", ""},
		{"c", "DENY_UNLESS_PERMIT", "ALLOW", `, {"ruleId": "any", "target": "true", "effect": "ALLOW", "tenantId": "t1"}`},
	} {
		if way.id == "c" && !c.unknown {
			continue
		}
		iterate := ""
		if c.iterate {
			iterate = fmt.Sprintf(`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": %q},`, way.algorithm)
		}
		id := fmt.Sprintf("%d%s", i, way.id)
		sets = append(sets, fmt.Sprintf(`{"policySetId": "s%[1]s", "status": "ACTIVE", "target": "%[2]s == '%[1]s'",
				"combiningAlgorithm": %[3]q, "tenantId": "t1", %[4]s "policies": [{"policyId": "p", "target": "true",
				"combiningAlgorithm": %[3]q, "tenantId": "t1", "rules": [{"ruleId": "r", "target": "true", "condition": %[5]s,
				"effect": %[6]q, "tenantId": "t1"}%[7]s]}]}`, id, selector, way.algorithm, iterate, genJSON(c.String()),
			way.effect, way.beside))
	}
	return sets
}

// specLoad returns the tree of tenant t1 over the policy sets and the PIPs.
func specLoad(t *testing.T, sets []string, pips string) *policyir.Tree {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(sets, ",")+`]}`), []byte(`{"pips": [`+pips+`]}`))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	if exp.Trees["t1"] == nil || len(exp.Failed)+len(exp.Dropped) > 0 {
		t.Fatalf("FromRegular: failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	return exp.Trees["t1"]
}

// specExample is one request of a pair of kinds and the comparisons of a
// module it decides.
type specExample struct {
	l     specOperand
	r     *specOperand
	cases []int // indexes into the cases of the module
	want  []spectables.Outcome
}

func (e specExample) String() string {
	if e.r == nil {
		return e.l.String()
	}
	return e.l.String() + ", " + e.r.String()
}

// specTogether reports whether one request can hold l on the left and r on
// the right.
func specTogether(l, r specOperand) bool {
	if l.source == r.source && (l.State != r.State || l.json != r.json) {
		return false
	}
	pip := func(k spectables.Kind) bool { return k == spectables.KindPIPGeneral || k == spectables.KindPIPFiltered }
	for _, o := range [][2]specOperand{{l, r}, {r, l}} {
		// an anonymous subject has neither an answer of a GENERAL PIP nor
		// entitled resources, and the call for the entitled resources of a
		// subject needs its id
		if pip(o[0].Kind) && o[0].State == spectables.StateAbsent &&
			(pip(o[1].Kind) && o[1].State != spectables.StateAbsent || o[1].Kind == spectables.KindEntitled) {
			return false
		}
		if o[0].Kind == spectables.KindSubjID && o[1].Kind == spectables.KindEntitled && o[0].json != `"abc"` {
			return false
		}
		if o[0].Kind == spectables.KindSubjPermissionScope && o[1].Kind == spectables.KindSubjPermissionScope &&
			(o[0].State == spectables.StateScopeOutside) != (o[1].State == spectables.StateScopeOutside) {
			return false
		}
	}
	// one call answers both references of the entitled resources
	return l.Kind != spectables.KindEntitled || r.Kind != spectables.KindEntitled ||
		(l.State == spectables.StateError) == (r.State == spectables.StateError)
}

// specPair is a kind on each side of the operators that take both, or a kind
// alone.
type specPair struct {
	left, right spectables.Kind
	ops         []spectables.Operator
	// perItem makes the call of a GENERAL PIP read the resource, so its value
	// differs per item of a bulk request
	perItem bool
}

func (p specPair) String() string {
	s := fmt.Sprintf("%s %s %s", p.left, p.ops[0], p.right)
	if p.perItem {
		s += " with a call per item"
	}
	return s
}

var specAliasesOnce = sync.OnceValues(func() (map[spectables.Kind]spectables.Kind, error) {
	text, err := os.ReadFile("agent-tables.json")
	if err != nil {
		return nil, err
	}
	var tables struct {
		Aliases map[spectables.Kind]spectables.Kind `json:"aliases"`
	}
	if err := json.Unmarshal(text, &tables); err != nil {
		return nil, err
	}
	return tables.Aliases, nil
})

// specAliases returns the kinds that the tables answer as another kind, each
// with that kind.
func specAliases(t *testing.T) map[spectables.Kind]spectables.Kind {
	t.Helper()
	aliases, err := specAliasesOnce()
	if err != nil {
		t.Fatal(err)
	}
	return aliases
}

// specPairs returns every pair of kinds the operators take. An alias of the
// tables stands only beside itself, the kind it answers as, and a literal.
func specPairs(t *testing.T) []specPair {
	t.Helper()
	var unary, match, binary []spectables.Operator
	for _, op := range spectables.Operators {
		switch {
		case op.Unary():
			unary = append(unary, op)
		case op == spectables.OpMatch || op == spectables.OpNotMatch:
			match = append(match, op)
		default:
			binary = append(binary, op)
		}
	}
	aliases := specAliases(t)
	var out []specPair
	for _, l := range spectables.Kinds {
		if l == spectables.KindPattern {
			continue
		}
		out = append(out, specPair{left: l, ops: unary}, specPair{left: l, right: spectables.KindPattern, ops: match})
		for _, r := range spectables.Kinds {
			_, literal := specLiterals[r]
			la, ra := cmp.Or(aliases[l], l), cmp.Or(aliases[r], r)
			if r != spectables.KindPattern && (la == l && ra == r || la == ra || literal) {
				out = append(out, specPair{left: l, right: r, ops: binary})
				if l == spectables.KindPIPGeneral || r == spectables.KindPIPGeneral {
					out = append(out, specPair{left: l, right: r, ops: binary, perItem: true})
				}
			}
		}
	}
	return out
}

// specExamples returns the comparisons of the pair and the requests that
// decide them. Where the tables settle an outcome, one request of a pair of
// points asks it. Where the values settle it, a request is kept for its values
// when they give some operator an outcome that no kept values give, and an
// empty list counts apart from the other values.
func specExamples(t *testing.T, p specPair) ([]specCase, []specExample) {
	t.Helper()
	var cases []specCase
	index := map[specCase]int{}
	var examples []specExample
	seen := map[string]bool{}
	settled := map[spectables.Key]specCell{}
	ls := specOperands(t, p.left, "l")
	rs := []*specOperand{nil}
	if p.right != "" {
		rs = nil
		for _, r := range specOperands(t, p.right, "r") {
			rs = append(rs, &r)
		}
	}
	for _, l := range ls {
		for _, r := range rs {
			e := specExample{l: l, r: r}
			at, text := l.point(), ""
			iterate := l.Kind == spectables.KindSubjPermissionScope && l.State != spectables.StateScopeOutside
			if r != nil {
				if !specTogether(l, *r) {
					continue
				}
				at, text = at+" "+r.point(), r.text
				iterate = iterate || r.Kind == spectables.KindSubjPermissionScope && r.State != spectables.StateScopeOutside
			}
			fresh := false
			for _, op := range p.ops {
				c0 := specOutcome(t, op, l, r, settled)
				want, cell := c0.outcome, c0.cell
				if cell.Outcome == spectables.OutcomeUnsupported {
					continue
				}
				if cell.Outcome == spectables.OutcomeByValue && !slices.Contains(cell.Outcomes, want) {
					t.Errorf("%s with %s: the rules of the decision records give %s, which the tables do not list: %v",
						op, e, want, cell.Outcomes)
				}
				key := fmt.Sprintf("%s %s %s", at, op, want)
				if cell.Outcome == spectables.OutcomeByValue {
					key = fmt.Sprint(key, l.empty(), r != nil && r.empty())
				} else if seen[key] {
					continue
				}
				fresh = fresh || !seen[key]
				seen[key] = true
				c := specCase{op: op, l: l.text, r: text, iterate: iterate}
				i, ok := index[c]
				if !ok {
					i = len(cases)
					index[c], cases = i, append(cases, c)
				}
				cases[i].unknown = cases[i].unknown || want == spectables.OutcomeU
				e.cases, e.want = append(e.cases, i), append(e.want, want)
			}
			if fresh {
				examples = append(examples, e)
			}
		}
	}
	return cases, examples
}

// specQuery is a module that decides each case the input lists under "cases",
// each as its three texts of the selector given ([specTree]). An answer that allows excludes a failed
// source, which denies whatever the rest of the tree gives, so the third
// decision is asked only where neither of the first two allows.
const specQuery = `package spec

rails := [r | some c in input.cases
	t := decide(c.t)
	f := decide(c.f)
	r := [t, f, cause(c, t, f)]]

default cause(_, _, _) := false

cause(c, false, false) if not decide(c.c)

decide(name) := v if v := data.gen.allow with input.key[%q] as name
`

// specSelector is the attribute whose value picks the policy set of a case.
const specSelector = "resource.sel"

// specAnswer is what a module decides for a comparison: whether it is true,
// false, and unknown through a failed source.
type specAnswer struct{ t, f, cause bool }

// specFlat joins texts for a message, each run of spaces as one.
func specFlat(texts ...string) string {
	return strings.Join(strings.Fields(strings.Join(texts, ", ")), " ")
}

func (a specAnswer) outcome() string {
	switch a {
	case specAnswer{t: true}:
		return "T"
	case specAnswer{f: true}:
		return "F"
	case specAnswer{cause: true}:
		return "U"
	case specAnswer{}:
		return "neither T nor F"
	}
	return "both T and F"
}

// Every operator is asked over every pair of points of the tables, each by the
// values specOperands gives it.
func TestEveryComparisonDecidesAsTheSpecification(t *testing.T) {
	// the check allocates much and keeps little: fewer collections halve its time
	percent := debug.SetGCPercent(200)
	t.Cleanup(func() { debug.SetGCPercent(percent) })
	var mu sync.Mutex
	decided := 0
	outcomes := map[string]bool{} // the operators beside each outcome one got
	failures := map[string]string{}
	t.Run("kinds", func(t *testing.T) {
		for _, p := range specPairs(t) {
			t.Run(p.String(), func(t *testing.T) {
				t.Parallel()
				cases, examples := specExamples(t, p)
				if len(examples) == 0 {
					return
				}
				tree := specTree(t, cases, p.perItem, specSelector)
				rails := specAnswers(t, tree, cases, examples)
				negated := specAnswersNegated(t, p, cases, examples, rails)
				mu.Lock()
				defer mu.Unlock()
				for x, e := range examples {
					for y, c := range e.cases {
						decided++
						got, want, ans := rails[x][y].outcome(), string(e.want[y]), rails[x][y]
						if got == want {
							got, ans = negated[x][y].outcome(), negated[x][y]
						}
						outcomes[string(cases[c].op)+" "+got] = true
						if got == want {
							continue
						}
						key := fmt.Sprintf("%s %s", cases[c].op, e.l.point())
						if e.r != nil {
							key += " " + e.r.point()
						}
						key += " " + want + "->" + got
						if p.perItem {
							key += " per item"
						}
						if _, dup := failures[key]; !dup {
							failures[key] = fmt.Sprintf("%s is %s with %s, want %s; the policy sets %s allow %+v, the PIPs are %s",
								cases[c], got, e, want, specFlat(specSets(c, cases[c], specSelector)...), ans,
								specFlat(specPIPsOf(p.perItem)))
						}
					}
				}
			})
		}
	})
	for _, k := range slices.Sorted(maps.Keys(failures)) {
		reportFailure(t, k, failures[k])
	}
	for _, op := range spectables.Operators {
		for _, o := range []string{"T", "F"} {
			if !outcomes[string(op)+" "+o] {
				t.Errorf("no operands give %s the outcome %s", op, o)
			}
		}
	}
	t.Logf("%d comparisons decided", decided)
}

func specPrepare(t *testing.T, query string, modules ...string) rego.PreparedEvalQuery {
	t.Helper()
	opts := append(Builtins(), rego.Query(query))
	for i, m := range modules {
		opts = append(opts, rego.Module(fmt.Sprintf("m%d.rego", i), m))
	}
	pq, err := rego.New(opts...).PrepareForEval(context.Background())
	if err != nil {
		t.Fatalf("PrepareForEval: %v", err)
	}
	return pq
}

// specAsk is the request of m in which l and r, which may be nil, hold their
// values.
func specAsk(m *Module, l specOperand, r *specOperand) *specRequest {
	q := &specRequest{resource: jsonvalue.NewObject(), pass: map[string]Resolved{}, pips: map[string]string{},
		entitled: map[string]string{}}
	q.resource.Set("id", "r1")
	q.req = Request{Body: Body{Operation: "read", ResourceType: "doc", HasResource: true, Resource: q.resource},
		Entitlements: "http://ent", Values: map[string]Resolved{
			keySubjID:              {State: spectables.StateValue, Value: "u1"},
			specKey("res", ".sel"): {State: spectables.StateValue, Value: "none"},
			specKey("res", ".id"):  {State: spectables.StateValue, Value: "r1"}}}
	put := func() {
		l.put(q)
		if r != nil {
			r.put(q)
		}
	}
	put()
	q.req.Scope = &Scope{Passes: []map[string]Resolved{q.pass}}
	// Resolve reads the resource and may replace a state an operand has put
	m.Resolve(q.req.Body, q.req.Values)
	put()
	m.ResolveSubject(&q.req)
	return q
}

// context is a context in which the module calls the sources of r.
func (r *specRequest) context() context.Context {
	h := &regobuiltins.HTTP{Transport: r, Token: func() (string, error) { return "own", nil }}
	return regobuiltins.WithCalls(h.Context(context.Background()))
}

// specQueryF decides only the f rail for cases evaluated with Options.negateNotF.
const specQueryF = `package spec

rails := [decide(c) | some c in input.cases]

decide(name) := v if v := data.gen.allow with input.key[%q] as name
`

// specAnswers decides the examples with the module of the cases, reading where
// a three-valued comparison is not false from the rails of its leaves.
func specAnswers(t *testing.T, tree *policyir.Tree, cases []specCase, examples []specExample) [][]specAnswer {
	t.Helper()
	opt := agentOptions()
	opt.negateNotF, opt.Decision = false, false
	m, err := Generate(tree, table(t), opt)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	pq := specPrepare(t, "data.spec.rails", m.Text, fmt.Sprintf(specQuery, specSelector))
	selectors := make([]*ast.Term, len(cases))
	for c := range cases {
		var ways [][2]*ast.Term
		for _, way := range []string{"t", "f", "c"} {
			if way == "c" && !cases[c].unknown {
				continue
			}
			ways = append(ways, ast.Item(ast.StringTerm(way), ast.StringTerm(fmt.Sprintf("%d%s", c, way))))
		}
		selectors[c] = ast.ObjectTerm(ways...)
	}
	out := make([][]specAnswer, len(examples))
	for x, e := range examples {
		out[x] = make([]specAnswer, len(e.cases))
		q := specAsk(m, e.l, e.r)
		in, err := Project(m, q.req)
		if err != nil {
			t.Errorf("Project with %s: %v", e, err)
			continue
		}
		obj := in.Value().(ast.Object)
		ids := make([]*ast.Term, len(e.cases))
		for i, c := range e.cases {
			ids[i] = selectors[c]
		}
		obj.Insert(ast.StringTerm("cases"), ast.ArrayTerm(ids...))
		rs, err := pq.Eval(in.Context(q.context()), rego.EvalParsedInput(obj))
		if err != nil || len(rs) != 1 {
			t.Errorf("Eval with %s: %v, %d results", e, err, len(rs))
			continue
		}
		for i, v := range rs[0].Expressions[0].Value.([]any) {
			v := v.([]any)
			out[x][i] = specAnswer{v[0] == true, v[1] == true, v[2] == true}
		}
	}
	return out
}

// specAnswersNegated decides the DENY rail of every case under
// Options.negateNotF, reusing rails for the ALLOW rails.
func specAnswersNegated(t *testing.T, p specPair, cases []specCase, examples []specExample, rails [][]specAnswer) [][]specAnswer {
	t.Helper()
	sets := make([]string, len(cases))
	for i, c := range cases {
		sets[i] = specSets(i, c, specSelector)[1]
	}
	if len(sets) == 0 {
		return rails
	}
	opt := agentOptions()
	opt.negateNotF, opt.Decision = true, false
	m, err := Generate(specLoad(t, sets, specPIPsOf(p.perItem)), table(t), opt)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	pq := specPrepare(t, "data.spec.rails", m.Text, fmt.Sprintf(specQueryF, specSelector))
	selectors := make([]*ast.Term, len(cases))
	for c := range cases {
		selectors[c] = ast.StringTerm(fmt.Sprintf("%df", c))
	}
	out := make([][]specAnswer, len(examples))
	for x, e := range examples {
		out[x] = slices.Clone(rails[x])
		ids := make([]*ast.Term, len(e.cases))
		for i, c := range e.cases {
			ids[i] = selectors[c]
		}
		q := specAsk(m, e.l, e.r)
		in, err := Project(m, q.req)
		if err != nil {
			t.Errorf("Project with %s: %v", e, err)
			continue
		}
		obj := in.Value().(ast.Object)
		obj.Insert(ast.StringTerm("cases"), ast.ArrayTerm(ids...))
		rs, err := pq.Eval(in.Context(q.context()), rego.EvalParsedInput(obj))
		if err != nil || len(rs) != 1 {
			t.Errorf("Eval with %s: %v, %d results", e, err, len(rs))
			continue
		}
		for j, v := range rs[0].Expressions[0].Value.([]any) {
			out[x][j].f = v == true
		}
	}
	return out
}

// specFilter answers check/filter for q with the module m of the query pq.
func specFilter(t *testing.T, m *Module, pq rego.PreparedEvalQuery, q *specRequest) string {
	t.Helper()
	in, err := Project(m, q.req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	ctx := q.context()
	rs, err := pq.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	st, err := ReadStatuses(rs[0].Expressions[0].Value)
	if err != nil {
		t.Fatalf("ReadStatuses: %v", err)
	}
	fa, err := m.Filter(ctx, st, &q.req)
	if err != nil {
		t.Fatalf("Filter: %v", err)
	}
	return fa.Result
}

// The filter knows no row, so an ALLOW rule without a predicate admits every
// row, and one whose condition is unknown on every row through a failed value
// admits none (ADR-0098 R11). A comparison that is unknown on some rows alone
// is left out: which rows the filter then admits is a property of the
// predicate, not of the comparison.
func TestTheFilterFindsAComparisonUnknownOnEveryRow(t *testing.T) {
	aliases := specAliases(t)
	var mu sync.Mutex
	decided, mixed := 0, 0
	t.Run("kinds", func(t *testing.T) {
		for _, kind := range spectables.Kinds {
			if aliases[kind] != "" || kind == spectables.KindPattern || slices.Contains(specResourceKinds, kind) ||
				kind == spectables.KindNull {
				continue
			}
			for _, rowKind := range []spectables.Kind{spectables.KindResource, spectables.KindResPath} {
				t.Run(fmt.Sprintf("%s %s", rowKind, kind), func(t *testing.T) {
					t.Parallel()
					n, x := specFilterPair(t, rowKind, kind)
					mu.Lock()
					defer mu.Unlock()
					decided, mixed = decided+n, mixed+x
				})
			}
		}
	})
	t.Logf("%d comparisons decided, %d unknown on some rows alone left out", decided, mixed)
}

// specFilterPair asks check/filter about every binary operator between a
// resource path of kind rowKind and each operand of kind, on either side. It
// returns the numbers of the comparisons asked and of those left out.
func specFilterPair(t *testing.T, rowKind, kind spectables.Kind) (decided, mixed int) {
	t.Helper()
	selector := "operation"
	if kind == spectables.KindOperation {
		selector = "resourceType"
	}
	type asked struct {
		op       spectables.Operator
		rowRight bool
		text     string
		row      specOperand
	}
	var cases []asked
	index := map[string]int{}
	type question struct {
		c     int
		other specOperand
		want  string
	}
	var questions []question
	seen := map[string]bool{}
	settled := map[spectables.Key]specCell{}
	for _, op := range spectables.Operators {
		if op.Unary() || op == spectables.OpMatch || op == spectables.OpNotMatch {
			continue
		}
		for _, rowRight := range []bool{false, true} {
			rowSide, side := "l", "r"
			if rowRight {
				rowSide, side = side, rowSide
			}
			rows := specOperands(t, rowKind, rowSide)
			for _, o := range specOperands(t, kind, side) {
				if kind == spectables.KindSubjPermissionScope && o.State != spectables.StateScopeOutside {
					continue // it takes an iterate, whose passes are nodes of their own
				}
				unknown, supported, anyUnknown := true, true, false
				for _, row := range rows {
					l, r := row, o
					if rowRight {
						l, r = o, row
					}
					want := specOutcome(t, op, l, &r, settled)
					supported = supported && want.cell.Outcome != spectables.OutcomeUnsupported
					anyUnknown = anyUnknown || want.outcome == spectables.OutcomeU
					if row.State == spectables.StateValue {
						unknown = unknown && want.outcome == spectables.OutcomeU
					}
				}
				want := FilterAllow
				switch {
				case !supported:
					continue
				case unknown:
					want = FilterDeny
				case anyUnknown:
					mixed++
					continue
				}
				row := rows[0]
				text := row.text + " " + specWords(op) + " " + o.text
				if rowRight {
					text = o.text + " " + specWords(op) + " " + row.text
				}
				if key := text + "\x00" + o.point() + "\x00" + want; seen[key] {
					continue
				} else {
					seen[key] = true
				}
				c, ok := index[text]
				if !ok {
					c = len(cases)
					index[text], cases = c, append(cases, asked{op, rowRight, text, row})
				}
				questions = append(questions, question{c, o, want})
			}
		}
	}
	if len(cases) == 0 {
		return 0, mixed
	}
	sets := make([]string, len(cases))
	for i, c := range cases {
		sets[i] = fmt.Sprintf(`{"policySetId": "s%[1]d", "status": "ACTIVE", "target": "%[2]s == '%[1]d'",
			"combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "t1", "policies": [{"policyId": "p", "target": "true",
			"combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "t1", "rules": [{"ruleId": "r", "target": "true",
			"condition": %[3]s, "effect": "ALLOW", "tenantId": "t1"}]}]}`, i, selector, genJSON(c.text))
	}
	m, err := GenerateFilter(specLoad(t, sets, specPIPsOf(false)), table(t), agentOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	pq := prepareFilter(t, m)
	for _, x := range questions {
		c := cases[x.c]
		q := specAsk(m, x.other, nil)
		if selector == "operation" {
			q.req.Body.Operation = fmt.Sprint(x.c)
		} else {
			q.req.Body.ResourceType = fmt.Sprint(x.c)
		}
		q.req.Body.HasResource, q.req.Body.Resource = false, nil
		key := fmt.Sprintf("check/filter %s %s %s", c.op, rowKind, x.other.point())
		if c.rowRight {
			key = fmt.Sprintf("check/filter %s %s %s", c.op, x.other.point(), rowKind)
		}
		key += " " + x.want
		failure := ""
		if got := specFilter(t, m, pq, q); got != x.want {
			failure = fmt.Sprintf("an ALLOW rule on %s gives %s with %s, want %s; the policy set is %s", c.text, got,
				x.other, x.want, specFlat(sets[x.c]))
		}
		reportFailure(t, key, failure)
	}
	return len(questions), mixed
}

// A comparison of the permission scope outside an iterate is false in a
// target, and the rest of the target keeps its value (ADR-0098 R21). The
// target stands on a node of a DENY rule beside a policy that allows
// everything, under DENY_OVERRIDES. A set with iterate over the permission
// scope does not enclose its own target.
func TestAScopeComparisonLeavesTheRestOfATargetItsValue(t *testing.T) {
	t.Parallel()
	comparisons := map[spectables.Operator][]string{}
	for _, op := range spectables.Operators {
		const scope = "subject.permissionScope.region"
		switch {
		case op.Unary():
			comparisons[op] = []string{scope + " " + specWords(op)}
		case op == spectables.OpMatch || op == spectables.OpNotMatch:
			comparisons[op] = []string{scope + " " + specWords(op) + " /a/*"}
		default:
			comparisons[op] = []string{scope + " " + specWords(op) + " 'r1'", "resource.b " + specWords(op) + " " + scope}
		}
	}
	const failedPIP, resourceText = "subject.genr == 'x'", "resource.a == 'y'"
	// The filter has no row, so a target over resource.a may hold and the DENY
	// below it leaves no row.
	rests := []struct {
		name, rest, body, a string // body is what subject.genr answers, and "" a failure
		allow               bool
		filter              string
	}{
		{"replaced by a PIP that failed", "%.0s" + failedPIP, "", "z", false, FilterDeny},
		{"replaced by an attribute that makes it true", "%.0s" + resourceText, `["z"]`, "y", false, FilterDeny},
		{"OR a PIP that makes it true", "%s OR " + failedPIP, `["x"]`, "z", false, FilterDeny},
		{"a PIP that makes it true OR", failedPIP + " OR %s", `["x"]`, "z", false, FilterDeny},
		{"OR a PIP that makes it false", "%s OR " + failedPIP, `["z"]`, "z", true, FilterAllow},
		{"OR a PIP that failed", "%s OR " + failedPIP, "", "z", false, FilterDeny},
		{"a PIP that failed OR", failedPIP + " OR %s", "", "z", false, FilterDeny},
		{"AND a PIP that failed", "%s AND " + failedPIP, "", "z", true, FilterAllow},
		{"OR an attribute that makes it true", "%s OR " + resourceText, `["z"]`, "y", false, FilterDeny},
		{"an attribute that makes it true OR", resourceText + " OR %s", `["z"]`, "y", false, FilterDeny},
		{"OR an attribute that makes it false", "%s OR " + resourceText, `["z"]`, "z", true, FilterDeny},
		{"AND an attribute that makes it true", "%s AND " + resourceText, `["z"]`, "y", true, FilterAllow},
	}
	const iterating = "set with iterate"
	places := []string{"rule", "policy", "set", iterating}
	type asked struct {
		place, text string
		rest        int
	}
	var cases []asked
	var sets []string
	for _, place := range places {
		for x, r := range rests {
			for _, op := range spectables.Operators {
				for _, cmp := range comparisons[op] {
					text := fmt.Sprintf(r.rest, cmp)
					targets := map[string]string{"rule": "true", "policy": "true", "set": "true", place: text}
					iterate := ""
					if place == iterating {
						targets["set"] = text
						iterate = `"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"},`
					}
					sets = append(sets, fmt.Sprintf(`{"policySetId": "s%[1]d", "status": "ACTIVE", "target": "operation == '%[1]d'",
						"combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1", "policies": [{"policyId": "any%[1]d", "target": "true",
						"combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1",
						"rules": [{"ruleId": "any", "target": "true", "effect": "ALLOW", "tenantId": "t1"}]}],
						"policySets": [{"policySetId": "n%[1]d", "status": "ACTIVE", "target": %[2]s,
						"combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1", %[5]s "policies": [{"policyId": "p%[1]d", "target": %[3]s,
						"combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1",
						"rules": [{"ruleId": "r", "target": %[4]s, "effect": "DENY", "tenantId": "t1"}]}]}]}`,
						len(cases), genJSON(targets["set"]), genJSON(targets["policy"]), genJSON(targets["rule"]), iterate))
					cases = append(cases, asked{place, text, x})
				}
			}
		}
	}
	tree := specLoad(t, sets, specPIPsOf(false))
	check, err := Generate(tree, table(t), agentOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	filter, err := GenerateFilter(tree, table(t), agentOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	checkQuery := specPrepare(t, "data.gen.allow", check.Text)
	filterQuery := prepareFilter(t, filter)
	failures := map[string]string{}
	add := func(route string, i int, got, want string) {
		c := cases[i]
		r := rests[c.rest]
		key := fmt.Sprintf("a scope comparison in the target of a %s %s, %s", c.place, r.name, route)
		if got == want {
			if _, ok := failures[key]; !ok {
				failures[key] = ""
			}
			return
		}
		if failures[key] == "" {
			failures[key] = fmt.Sprintf("%s answers %s with the target %s of a DENY, subject.genr answering %q, and "+
				"resource.a = %q, want %s; the policy set is %s", route, got, c.text, r.body, r.a, want, specFlat(sets[i]))
		}
	}
	verdict := map[bool]string{true: "allowed", false: "denied"}
	for i, c := range cases {
		r := rests[c.rest]
		value := specOperand{put: func(q *specRequest) {
			q.req.Body.Operation = fmt.Sprint(i)
			q.pips["genr"] = r.body
			q.resource.Set("a", r.a)
			q.resource.Set("b", "b")
		}}
		q := specAsk(check, value, nil)
		in, err := Project(check, q.req)
		if err != nil {
			t.Fatalf("Project: %v", err)
		}
		rs, err := checkQuery.Eval(in.Context(q.context()), rego.EvalParsedInput(in.Value()))
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		add("check/resource", i, verdict[rs.Allowed()], verdict[r.allow])
		q = specAsk(filter, value, nil)
		q.req.Body.HasResource, q.req.Body.Resource = false, nil
		add("check/filter", i, specFilter(t, filter, filterQuery, q), r.filter)
	}
	for _, k := range slices.Sorted(maps.Keys(failures)) {
		reportFailure(t, k, failures[k])
	}
	t.Logf("%d targets decided on both routes", len(cases))
}
