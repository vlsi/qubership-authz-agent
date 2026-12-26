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
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
)

// A placeholder ${…} of a predicate is replaced by the value of its source,
// as legacy renders it: without escaping, a scalar as its text, a list as its
// items in the dialect's quotes. Only the placeholders written in the
// template are replaced, in one pass: the text of a value is final and is
// never read for placeholders, where legacy substitutes it again.
// $${x} is the text ${x}. A source without a value takes the form that
// [noValue] gives for a filter: the empty form, the placeholder as written,
// or DENY of the whole filter. A placeholder of an undeclared PIP and one of
// the resource deny the filter too, except at or below a target whose
// status is unknown. There the rule gets the rows of ADR-0099 R9, and the
// algorithms combine them with the rows of its siblings
// ([filterEval.policy]).
//
// The knobs of the agent profile this follows, the template idiom aside:
// idiom_render_number_text=java, idiom_render_quote=none,
// list_order=sorted, dedupe_lists=true,
// mongo_uuid_for_mapping=true, mongo_uuid_for_untyped=true,
// mongo_uuid_for_regular=false, object_placeholder=EMPTY,
// scalar_body_placeholder=KEEP, null_body_keeps_placeholder=true,
// empty_header_is_empty_value=true, token_error_placeholder=deny_all,
// unresolved_placeholder=DENY_ALL, resource_type_text=request,
// custom_param_source=FIRST_WORD, custom_param_resource=TEXT_BARE,
// custom_param_non_string=VALUE.
//
// The values of a permission scope key and the permissions follow neither
// list_order=sorted nor permissions_order=hashset: they go in in the order
// the grant or the MAPPING PIP gives them. The legacy service writes them in
// the order a java.util.HashSet of them iterates, which depends on how Java
// hashes each value; the agent does not reproduce it.

// maxFilterBytes allows 1 MiB (1048576 bytes) for each dialect of the answer
// and for the compact JSON of customFilterCondition, measured separately in
// UTF-8 (ADR-0099 R12). A predicate that the answer leaves out is not measured.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxFilterBytes = 1 << 20

// errFilterTooLong denies the whole filter: its answer is [tooLongFilter].
var errFilterTooLong = fmt.Errorf("the filter text exceeds %d MiB (%d bytes)", maxFilterBytes>>20, maxFilterBytes)

// tooLongFilter is the answer to a filter over maxFilterBytes.
var tooLongFilter = FilterAnswer{Result: FilterDeny, Reason: errFilterTooLong.Error()}

// valueKind is how a source's value renders.
type valueKind int

const (
	valScalar valueKind = iota // its text
	valList                    // items in quotes
	valUUID                    // items in quotes, in MongoDB as {"$uuid": …}
	valKeep                    // the placeholder as written
	valEmpty                   // no value
)

type sourceValue struct {
	kind valueKind
	text string    // valScalar, valKeep
	list *itemList // valList, valUUID
}

// itemList is the items of a list, without repeats.
type itemList struct {
	vals []jsonvalue.Value
	// unsorted marks a list that [itemList.items] has yet to order by text.
	unsorted bool
}

// items returns the items in the order they are written in, or errFilterTooLong
// for an unsorted list too long for an answer, which it does not sort. The
// caller must not modify them.
func (l *itemList) items() ([]jsonvalue.Value, error) {
	if !l.unsorted {
		return l.vals, nil
	}
	size := len(l.vals) - 1 // a separator takes a byte or more
	for _, v := range l.vals {
		if s, ok := v.(string); ok {
			size += len(s)
		}
	}
	if size > maxFilterBytes {
		return nil, errFilterTooLong
	}
	l.vals, l.unsorted = sortedItems(l.vals), false
	return l.vals, nil
}

// substituter renders the predicates of one filter request.
type substituter struct {
	m   *Module
	ctx context.Context
	req *Request
	// general caches the value of each GENERAL or FILTERED PIP: one call per
	// filter. permissions caches subject.permissions, which the mapping
	// tables give: one lookup per filter, whatever the number of
	// placeholders that read it.
	general     map[string]sourceValue
	permissions *Resolved
	// values caches the value of each placeholder that reads no permission
	// scope key, which every pass gives alike, and scoped that of each other
	// one.
	values map[string]sourceValue
	scoped map[scopedSource]*scopedValue
	// firsts holds, for each placeholder and digest of its value, the first
	// pass that gives it.
	firsts map[scopedDigest]int
	// Substitutions that read no pass are shared even in a predicate that
	// also reads a permission scope key.
	texts  map[placeholderKey]string
	params map[string]jsonvalue.Value
	terms  map[fterm]*fexpr
	// checked holds the result of [substituter.check] for each template that
	// reads no pass.
	checked map[*predTemplate]error
	// passes holds, for each template that reads the pass and the values its
	// scope keys have there, the first pass that gives them.
	passes map[passValues]int
}

// scopedSource is the placeholder name, which reads a permission scope key, in
// a pass.
type scopedSource struct {
	name string
	pass int
}

type scopedValue struct {
	sourceValue
	// first is the first pass that gives name this value, -1 where
	// [substituter.firstPass] has not looked for it.
	first int
}

type scopedDigest struct {
	name   string
	digest [sha256.Size]byte
}

// passValues are the values of the scope keys of a template in a pass, as
// [substituter.firstPasses] gives them.
type passValues struct {
	tmpl   *predTemplate
	firsts string
}

type placeholderKey struct {
	d    policyir.Dialect
	name string
}

// term is the predicate t of the rule key in pass (-1 outside an iterate),
// once [substituter.check] has read its sources: one expression for one
// template, key, and values.
func (s *substituter) term(t *predTemplate, key string, pass int) *fexpr {
	k := fterm{key: key, tmpl: t, pass: s.passOf(t, pass), sub: s}
	x, ok := s.terms[k]
	if !ok {
		if s.terms == nil {
			s.terms = map[fterm]*fexpr{}
		}
		x = &fexpr{kind: "leaf", term: &k}
		s.terms[k] = x
	}
	return x
}

// passOf is the first pass that gives the scope keys of t the values pass
// does, or -1 where t reads none. It reads the values of those keys alone, so
// its cost follows the grants and not the values every pass shares.
func (s *substituter) passOf(t *predTemplate, pass int) int {
	if len(t.scopeKeys) == 0 {
		return -1
	}
	firsts, err := s.firstPasses(t.scopeKeys, pass)
	if err != nil {
		return pass
	}
	k := passValues{t, firsts}
	first, ok := s.passes[k]
	if !ok {
		if s.passes == nil {
			s.passes = map[passValues]int{}
		}
		first, s.passes[k] = pass, pass
	}
	return first
}

// firstPasses identifies the values pass gives the placeholders names: for each
// name, the first pass that gives it the same value.
func (s *substituter) firstPasses(names []string, pass int) (string, error) {
	var firsts []byte
	for _, name := range names {
		n, err := s.firstPass(name, pass)
		if err != nil {
			return "", err
		}
		firsts = append(strconv.AppendInt(firsts, int64(n), 10), ' ')
	}
	return string(firsts), nil
}

// firstPass is the first pass that gives the placeholder name, which reads a
// scope key, the value pass does.
func (s *substituter) firstPass(name string, pass int) (int, error) {
	if _, err := s.source(name, pass); err != nil {
		return 0, err
	}
	v := s.scoped[scopedSource{name, pass}]
	if v.first < 0 {
		parts := []jsonvalue.Value{strconv.Itoa(int(v.kind)), v.text}
		if v.list != nil {
			parts = append(parts, v.list.vals)
		}
		k := scopedDigest{name, sha256.Sum256([]byte(jsonvalue.Encode(parts)))}
		first, ok := s.firsts[k]
		if !ok {
			if s.firsts == nil {
				s.firsts = map[scopedDigest]int{}
			}
			first, s.firsts[k] = pass, pass
		}
		v.first = first
	}
	return v.first, nil
}

// check resolves the sources that the predicate t reads in pass and writes
// none of them: a source that fails denies the filter, whether the rule gives
// rows or not, except at or below a target whose status is unknown, where the
// rule gets the rows of ADR-0099 R9 ([filterEval.policy]).
func (s *substituter) check(t *predTemplate, pass int) error {
	if len(t.scopeKeys) > 0 {
		return s.checkSources(t, pass)
	}
	err, ok := s.checked[t]
	if !ok {
		err = s.checkSources(t, pass)
		if s.checked == nil {
			s.checked = map[*predTemplate]error{}
		}
		s.checked[t] = err
	}
	return err
}

func (s *substituter) checkSources(t *predTemplate, pass int) error {
	for _, name := range t.sources {
		if _, err := s.source(name, pass); err != nil {
			return err
		}
	}
	return t.fault
}

// text is the value of the placeholder name in dialect d. A list that would
// take more than left bytes fails before it is written whole; any other value
// may be longer than left, so the caller checks the length. A value no pass
// changes is rendered once, so every pass shares one string.
func (s *substituter) text(name string, d policyir.Dialect, pass, left int) (string, error) {
	k := placeholderKey{d, name}
	if out, ok := s.texts[k]; ok {
		return out, nil
	}
	v, err := s.source(name, pass)
	if err != nil {
		return "", err
	}
	out, err := renderValue(v, d, left)
	if err == nil && !readsScopeKey(name) {
		if s.texts == nil {
			s.texts = map[placeholderKey]string{}
		}
		s.texts[k] = out
	}
	return out, err
}

// source returns the value of the placeholder expr. A source that fails the
// filter is a [failedSource].
func (s *substituter) source(expr string, pass int) (sourceValue, error) {
	if v, ok := s.values[expr]; ok {
		return v, nil
	}
	k := scopedSource{expr, pass}
	if v, ok := s.scoped[k]; ok {
		return v.sourceValue, nil
	}
	v, err := s.resolve(expr, pass)
	switch {
	case errors.Is(err, errDenyAll):
		err = failedSource(expr)
	case err != nil:
	case readsScopeKey(expr):
		if s.scoped == nil {
			s.scoped = map[scopedSource]*scopedValue{}
		}
		s.scoped[k] = &scopedValue{v, -1}
	default:
		if s.values == nil {
			s.values = map[string]sourceValue{}
		}
		s.values[expr] = v
	}
	return v, err
}

// resolve is [substituter.source] without the cache. What the declarations
// decide about the source of expr is [placeholderSource]'s; a source they
// leave to the request is read from it.
func (s *substituter) resolve(expr string, pass int) (sourceValue, error) {
	fit, kind := placeholderSource(expr, pass >= 0, len(s.m.mappings) > 0, s.m.pips)
	if fit.state != "" {
		return filterValue(fit.src, Resolved{State: fit.state}, kind, expr)
	}
	switch fit.src {
	case nvResourceType:
		return sourceValue{kind: valScalar, text: legacyvalue.FilterText(s.req.Body.ResourceType)}, nil
	case nvPermissions:
		if s.permissions == nil {
			v := s.m.permissions(s.req)
			s.permissions = &v
		}
		return filterValue(nvPermissions, *s.permissions, kind, expr)
	case nvScopeKey:
		return filterValue(nvScopeKey, s.req.Scope.key(pass, strings.TrimPrefix(expr, "subject.permissionScope.")),
			kind, expr)
	case nvHeader, nvToken:
		return filterValue(fit.src, s.m.locals.read(fit.decl, s.req), kind, expr)
	case nvRemote:
		return s.generalValue(fit.decl, expr)
	}
	// an attribute of the subject itself
	return filterValue(fit.src, s.req.Values[specKey("subj", strings.TrimPrefix(expr, "subject."))], kind, expr)
}

// filterValue is the value of the placeholder expr, whose source src the
// request resolved to v, rendered as kind (valScalar, valList, or valUUID).
// A value renders as its text for valScalar, and otherwise a list as its
// items and any other value as one item. A state without a value takes the
// form that [noValue] gives for a filter, and fails the filter with
// errDenyAll where that form is formFail.
func filterValue(src nvSource, v Resolved, kind valueKind, expr string) (sourceValue, error) {
	f := noValue(src, v.State, inFilter)
	if f != formValue {
		return filterForm(f, expr)
	}
	if kind == valScalar {
		return sourceValue{kind: valScalar, text: legacyvalue.FilterText(v.Value)}, nil
	}
	l, ok := v.Value.([]jsonvalue.Value)
	if !ok {
		l = []jsonvalue.Value{v.Value}
	}
	if src == nvPermissions || src == nvScopeKey {
		if d := dedupe(l); len(d) < len(l) {
			l = d
		}
	}
	return sourceValue{kind: kind, list: &itemList{vals: l}}, nil
}

// filterForm is the value of the placeholder expr in the form f that
// [noValue] gives a source without a value; errDenyAll for formFail.
func filterForm(f nvForm, expr string) (sourceValue, error) {
	switch f {
	case formEmpty:
		return sourceValue{kind: valEmpty}, nil
	case formKeep:
		return sourceValue{kind: valKeep, text: expr}, nil
	}
	return sourceValue{}, errDenyAll
}

// generalValue calls the GENERAL or FILTERED PIP decl, once per filter.
func (s *substituter) generalValue(decl *policyir.PIP, expr string) (sourceValue, error) {
	if v, ok := s.general[decl.Name]; ok {
		if v.kind < 0 {
			return sourceValue{}, errDenyAll
		}
		return v, nil
	}
	v, err := s.callGeneral(decl, expr)
	if err != nil {
		s.general[decl.Name] = sourceValue{kind: -1}
		return sourceValue{}, err
	}
	s.general[decl.Name] = v
	return v, nil
}

// callGeneral calls the GENERAL or FILTERED PIP decl and renders its value. A
// call the agent does not make, and an answer without a value, take the form
// that [noValue] gives the state of the record for a filter. A call the agent
// does not make that fails the filter is noted as a failed call, as the check
// path notes one ([noteFailedCall]): an anonymous request, a refused url, a
// value of requestAttributes that a limit refuses, and a subject the agent does
// not send to a PIP, such as a service account.
func (s *substituter) callGeneral(decl *policyir.PIP, expr string) (sourceValue, error) {
	kind := valUUID
	if decl.ReturnType == "JSON" || decl.ReturnType == "REGULAR" {
		kind = valList
	}
	plan := s.m.plans[decl]
	// Keep any prepared body local to this filter call.
	req := *s.req
	q := pipCall(&Ref{pip: decl, plan: plan}, &req)
	if st, ok, err := callState(q); err != nil {
		return sourceValue{}, errDenyAll
	} else if ok {
		v, err := filterForm(noValue(nvRemote, st, inFilter), expr)
		if err != nil {
			noteFailedCall(s.ctx, q)
		}
		return v, err
	}
	resp, err := regobuiltins.Send(s.ctx, q)
	if err != nil {
		return sourceValue{}, errDenyAll
	}
	if plan.replyErr != nil {
		return sourceValue{}, errDenyAll
	}
	selected, st, err := selectPIPValue(rego.BuiltinContext{Context: s.ctx}, resp, plan.reply)
	if err != nil {
		return sourceValue{}, errDenyAll
	}
	if st != "" {
		return filterForm(noValue(nvRemote, st, inFilter), expr)
	}
	switch selected.(type) {
	case bool, jsonvalue.Number:
		if decl.JSONPath == "" && decl.ReturnType != "JSON" {
			// a number or a boolean as the whole body of a declaration
			// without jsonPath and of a type other than JSON: the
			// placeholder stays (scalar_body_placeholder=KEEP)
			return sourceValue{kind: valKeep, text: expr}, nil
		}
	}
	r := readPIPValue(selected, 0)
	if f := noValue(nvRemote, r.State, inFilter); f != formValue {
		return filterForm(f, expr)
	}
	switch x := r.Value.(type) {
	case *jsonvalue.Object:
		return sourceValue{kind: valEmpty}, nil
	case []jsonvalue.Value:
		if !r.PIPList {
			// readPIPValue dropped the repeats among the values of the answer,
			// not those inside a list that is one value
			x = dedupe(x)
		}
		return sourceValue{kind: kind, list: &itemList{vals: x, unsorted: true}}, nil
	}
	return sourceValue{kind: kind, list: &itemList{vals: []jsonvalue.Value{r.Value}}}, nil
}

// param is the value of a customPredicate parameter that reads the placeholder
// word.
func (s *substituter) param(word string, pass int) (jsonvalue.Value, error) {
	if got, ok := s.params[word]; ok {
		return got, nil
	}
	sv, err := s.source(word, pass)
	if err != nil {
		return nil, err
	}
	v, err := paramValue(sv)
	if err != nil {
		return nil, err
	}
	if !readsScopeKey(word) {
		if s.params == nil {
			s.params = map[string]jsonvalue.Value{}
		}
		s.params[word] = v
	}
	return v, nil
}

func paramValue(sv sourceValue) (jsonvalue.Value, error) {
	switch sv.kind {
	case valScalar, valKeep:
		return sv.text, nil
	case valEmpty:
		return []jsonvalue.Value{}, nil
	}
	items, err := sv.list.items()
	if err != nil {
		return nil, err
	}
	items = slices.Clone(items)
	for i, x := range items {
		// a number beyond the range of a double goes in as the text Java's
		// Double gives it (custom_param_infinite=TEXT); an integer is read
		// as a BigInteger, which has no such limit
		if n, ok := x.(jsonvalue.Number); ok && strings.ContainsAny(string(n), ".eE") {
			if f, err := strconv.ParseFloat(string(n), 64); err != nil && math.IsInf(f, 0) {
				items[i] = jsonvalue.DoubleText(f)
			}
		}
	}
	return items, nil
}

// renderValue is the text of v in dialect d.
func renderValue(v sourceValue, d policyir.Dialect, left int) (string, error) {
	if v.list != nil && len(v.list.vals) == 0 {
		v.kind = valEmpty
	}
	switch v.kind {
	case valScalar:
		return v.text, nil
	case valKeep:
		if len(v.text)+3 > left {
			return "", errFilterTooLong
		}
		return "${" + v.text + "}", nil
	case valEmpty:
		switch d {
		case policyir.DialectSQL:
			return "NULL", nil
		case policyir.DialectQueryDSL:
			return `""`, nil
		case policyir.DialectMongoDB:
			return "[  ]", nil
		}
		return "", nil
	}
	items, err := v.list.items()
	if err != nil {
		return "", err
	}
	start, sep, end := `"`, `", "`, `"`
	switch d {
	case policyir.DialectSQL:
		start, sep, end = "'", "', '", "'"
	case policyir.DialectMongoDB:
		if v.kind == valUUID {
			start, sep, end = `[ { "$uuid": "`, `" }, { "$uuid": "`, `" } ]`
		} else {
			start, end = `[ "`, `" ]`
		}
	}
	left -= len(start) + len(end)
	if left < 0 {
		return "", errFilterTooLong
	}
	var b strings.Builder
	b.WriteString(start)
	for i, x := range items {
		if i > 0 {
			if len(sep) > left {
				return "", errFilterTooLong
			}
			left -= len(sep)
			b.WriteString(sep)
		}
		text := legacyvalue.FilterText(x)
		if len(text) > left {
			return "", errFilterTooLong
		}
		left -= len(text)
		b.WriteString(text)
	}
	b.WriteString(end)
	return b.String(), nil
}

// sortedItems returns vals ordered by their text.
func sortedItems(vals []jsonvalue.Value) []jsonvalue.Value {
	type item struct {
		v    jsonvalue.Value
		text string
	}
	items := make([]item, 0, len(vals))
	for _, v := range vals {
		items = append(items, item{v, legacyvalue.FilterText(v)})
	}
	slices.SortStableFunc(items, func(a, b item) int { return strings.Compare(a.text, b.text) })
	out := make([]jsonvalue.Value, len(items))
	for i, it := range items {
		out[i] = it.v
	}
	return out
}

func sortedKeys[K ~string, V any](m map[K]V) []K { return slices.Sorted(maps.Keys(m)) }
