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
	"slices"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/badrequest"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// Resolved is the value of one operand on a request, as the specification's
// Ctx.resolve gives it: a state and, in state VALUE, the value.
type Resolved struct {
	// The default fits the value limits but is too crowded for the left of
	// IS SUBSET ([crowded]).
	indexRefused bool
	State        spectables.State
	Value        jsonvalue.Value
	// PIPList marks the list of a PIP with several values: two or more
	// elements that differ, strings alone for a HEADER PIP. It has class
	// pip_list whatever its elements are. A list that is one value of a PIP,
	// such as the answer [["a", "b"], ["a", "b"]], has no mark.
	PIPList bool
	// refusedBy is the limit that stopped the read of a value in state ERROR,
	// and the zero value for a value the agent does not have. A call whose
	// requestAttributes read such a value is not made ([bodyValue]).
	refusedBy readRefusal
}

// readRefusal is a limit that refused the read of a value. It names at most a key of a
// declaration, and no value of the caller.
type readRefusal struct {
	kind refusalKind
	// words says which limit a defaultValue is over, after the name of the
	// value ([localSource]); "" for another kind.
	words string
	// key is the mapping key whose value was refused, "" where the value was
	// not read as one.
	key string
}

// refusalKind is the kind of a limit that refuses a value, "" for no refusal.
// A warning about a call not made is written once per PIP and kind.
type refusalKind string

const (
	// refusedWork is a jsonPath selection that stopped at the work limit
	// ([jsonpath.KindTooLarge]).
	refusedWork refusalKind = "jsonpath_work"
	// refusedDefault is a defaultValue over a value limit.
	refusedDefault refusalKind = "default_value"
)

// text says why r refused the value. Only the key is cut, so the text names
// the kind however long the key is.
func (r readRefusal) text() policyir.Text {
	why := policyir.Textf("its jsonPath selection stopped at the work limit")
	if r.kind == refusedDefault {
		why = policyir.Textf("its defaultValue %s", policyir.Excerpt(r.words))
	}
	if r.key != "" {
		return policyir.Textf("the mapping key %s: %s", r.key, why)
	}
	return why
}

// Request is what the projection reads of a check/resource request: the
// body, which gives the operation, the resource type, and the document a
// lazily read resource path reads, and the resolved values of the other
// operands. [Module.Resolve] resolves the operands of the resource.
type Request struct {
	// preparedBodies shares equal request bodies across PIPs of one resource.
	preparedBodies map[string]*ast.Term
	Body           Body
	Roles          []string
	M2M            bool
	// Values holds the resolved value of each operand but the operation, the
	// resource type, the pass values, and the lazily read resource paths, by
	// [Ref.Key].
	Values map[string]Resolved
	// Scope is the subject's permission scope that an iterate runs over,
	// read when the module iterates ([Module.Iterates]).
	Scope *Scope
	// LoadScope supplies a missing scope after projection checks the
	// client's values. Use [PrepareBulk] to check all items before the call.
	LoadScope func() *Scope
	// Tenant, Anonymous, Claims, and Headers are what the call of a
	// GENERAL or FILTERED PIP reads besides Values and Body: the tenant of
	// the request, which goes into the header Tenant; whether the request
	// names an anonymous subject; the claims of the subject's token, nil
	// for none; and the request's headers by lower-case name, which a
	// declaration forwards and a HEADER placeholder reads.
	Tenant    string
	Anonymous bool
	Claims    *jsonvalue.Object
	Headers   map[string]string
	// IncomingToken is the Incoming-Token header of the request as sent,
	// which a declaration that names it forwards; "" for none. Headers
	// leaves it out, so no HEADER PIP reads it.
	IncomingToken string
	// Entitlements is the base URL of the entitlements service, which
	// subject.entitledResources calls; empty fails such an operand.
	Entitlements string
}

// Scope is the permission scope of a request's subject as the passes of an
// iterate read it.
type Scope struct {
	// Failed is set when the permission scope cannot be read.
	Failed bool
	// Passes holds, for each assignment of the scope in order, the resolved
	// value of each subject.permissionScope.<key> operand in that pass, by
	// [Ref.Key]. In a scope [Module.ReadScope] returns, [Project] sets a pass
	// to nil once it has built the record of the pass, so only the number of
	// passes is left to read.
	Passes []map[string]Resolved
	// grants holds each pass's values by scope key, which a placeholder of
	// a filter predicate reads. A module of [Generate] has no predicate, so
	// [Module.ReadScope] of one leaves it nil.
	grants []map[string][]jsonvalue.Value
	// charge counts n bytes of the records of the pass values against the
	// memory of the answers of the decision request ([regobuiltins.Charge])
	// and reports whether they fit; release gives n bytes back. A scope
	// without them, one not read from a call, admits every record.
	charge  func(n int) bool
	release func(n int)
	// passCost is what ReadScope reserved for the map of each pass, and
	// grantCost for grants; both are 0 in a scope not read from a call.
	passCost, grantCost int
}

// admit counts the n bytes of a record of a pass value against the memory of
// the decision request of s, and reports whether they fit.
func (s *Scope) admit(n int) bool { return s.charge == nil || s.charge(n) }

// giveBack returns the n bytes admit counted for the records of passes the
// input dropped.
func (s *Scope) giveBack(n int) {
	if s.release != nil {
		s.release(n)
	}
}

// dropPass lets go of the values of pass i, whose record [Project] has built,
// and gives back what [Module.ReadScope] reserved for their map. A scope with
// no reservation keeps them.
func (s *Scope) dropPass(i int) {
	if s.passCost == 0 {
		return
	}
	s.Passes[i] = nil
	s.giveBack(s.passCost)
}

// drop gives back all that [Module.ReadScope] reserved and [Scope.dropPass]
// has not, for a scope that fails at pass i: the maps of that pass and the
// later ones, and the grants.
func (s *Scope) drop(i int) {
	if s.passCost == 0 {
		return
	}
	for ; i < len(s.Passes); i++ {
		s.dropPass(i)
	}
	s.grants = nil
	s.giveBack(s.grantCost)
}

// Record is the value record of a reference, as the module reads it.
// ElementKeys, ElementStringKeys, TextKey, and List are set only where the
// module reads them ([Read.reads]).
type Record struct {
	State string
	Class string
	// Key, ValueKey, and MatchKey are the tokens two scalars are equal by
	// (scalarTokens): Key is the folded text of a string or a boolean and N
	// followed by the value of a number, ValueKey is set for a string, and
	// MatchKey for a number and a string that BigDecimal reads. The ValueKey
	// of a string that BigDecimal does not read is the bare prefix S, which
	// no token equals.
	Key, ValueKey, MatchKey *string
	// ElementKeys holds the distinct match tokens of the non-null elements
	// of a list or of a value read as a list of one. A list or object among
	// them contributes its folded [legacyvalue.StructureText].
	ElementKeys []string
	// ElementStringKeys holds the distinct folded texts of the string elements
	// of a list or of a value read as a list of one: the keys a list or an object
	// on the left of IN is matched against by its TextKey. An element that is
	// a list or an object is not among them, though ElementKeys holds its
	// text, since legacy matches a structure only by a string's text.
	ElementStringKeys []string
	Text              *string
	Segments          []string
	// HasNull is set for a list that holds a null element; its keys leave the
	// null out.
	HasNull bool
	// TextKey is the key of the text a string equals a list or an object by
	// ([legacyvalue.StructureText]).
	TextKey *string
	// Length is the number of elements of a list, null elements included.
	Length *int
	// List is the value as nc.list.compare reads it.
	List *list
	// Number is the number <, <=, >, and >= compare a string or a scalar by,
	// nil for a value they read as no number.
	Number *jsonvalue.Decimal
	// TooBig is set where the value is over a limit of recordLimits
	// ([overLimits]), or where it is on the left of IS SUBSET, compared with
	// many values, and too many of its elements equal one ([crowded]). The
	// record then holds only its state and what
	// [Record.err] names. Where the request carries the value, the request
	// fails with [Record.err]; any other value comes from a source, which then
	// reads as failed ([sourceRecord], and [Input.ScopeFailed] for a pass of
	// the permission scope).
	TooBig bool
	// tooBig tells [Record.err] what made a value TooBig: the limit of
	// [overLimits] it is over, otherwise the value and the key too many of
	// its elements share ([crowded]).
	tooBig struct {
		over  overLimit
		value jsonvalue.Value
		crowd elementKey
	}
	// outsideKind is the kind of an operand whose state lies outside the
	// domain of the kind, or, for an operand of the request body, whose
	// class lies outside it; it is empty otherwise. For a state the record
	// holds the state alone, and for a class it holds the state and the
	// class ([record]).
	outsideKind spectables.Kind
}

// Input is the projection of a request into the input of a module.
type Input struct {
	// plain holds the usable records of sources whose value only the left of
	// IS SUBSET refuses.
	plain  map[string]Record
	module *Module
	// Records holds the record of each reference by its ID, network PIPs
	// included, pass values and lazy paths not. The input of an item of a
	// bulk request holds the item's own records only ([PreparedItem.Input]).
	Records       map[string]Record
	FoldedRoles   []string
	M2M           bool
	SubjectGroups []string
	// Passes holds the maps of the fields read in each scope pass.
	Passes      []*ast.Term
	ScopeFailed bool
	refs        []Read
	// view holds the records of the lazily read paths, so that the queries of
	// allow and maybe, each with its own built-in cache, build each once. The
	// operations of one entry of a bulk request share a view.
	view *resourceView
	// own holds the records of an item of a bulk request, those of its type,
	// its operation, and the operands of its resource; nil elsewhere.
	own []*builtRecord
	// records holds the records of the answers of sources the input of a
	// single request reads ([Project]); an item of a bulk request uses those
	// of its [Bulk] instead.
	records *records
	// calls holds the q of each GENERAL or FILTERED PIP and of each operand
	// of the entitlements service by reference ID, the member pip_requests of
	// the input; nil for a request that reads none.
	// pipValues holds the values [Request.Values] gave those PIPs, by
	// reference ID, for a replay of their calls.
	calls     ast.Object
	pipValues map[string]Resolved
	// bulk is set on the input of an item of a bulk request, whose Records
	// then hold the item's own records only ([PreparedItem.Input]).
	bulk *Bulk
	// failed names the sources whose value failed in the projection
	// ([Input.FailedSources]).
	failed []string
	// refused holds the values of sources the projection refused, which
	// [Input.Context] counts once per decision request; the items of a bulk
	// request share it with the input of their subject.
	refused *refusals
}

// refusals are the sources whose values a projection refused before the ctx
// of their decision request is known, one entry per value, and how many of
// them [refusals.note] counted. A nil *refusals holds none. Only
// [Input.Context] counts them, so where [Project] fails after a refusal,
// such as on a value of the request over a limit, the refusal is never
// counted: no decision reads the source.
type refusals struct {
	mu    sync.Mutex
	list  []refusedSource
	noted int
}

// refusedSource is a source and what the agent refused of a value of it.
type refusedSource struct {
	pip string
	refusal
}

// add adds the refusal r of a value of the source pip; a nil rs, of an input
// that [Project] did not build, drops it.
func (rs *refusals) add(pip string, r refusal) {
	if rs == nil {
		return
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.list = append(rs.list, refusedSource{pip, r})
}

// note counts under ctx each refusal of rs it has not counted yet
// ([refusal.note]).
func (rs *refusals) note(ctx context.Context) {
	if rs == nil {
		return
	}
	rs.mu.Lock()
	todo := rs.list[rs.noted:]
	rs.noted = len(rs.list)
	rs.mu.Unlock()
	for _, r := range todo {
		r.note(ctx, r.pip)
	}
}

// refusal is what the agent refused of an answer of a source after its call
// counted under the outcome ok: the reason of
// authz_agent_pip_answers_refused_total, one of the Refused constants of
// [regobuiltins], and the warning after the name of the source, empty for
// [regobuiltins.RefusedTooBigRecord], whose warning is its own.
type refusal struct {
	reason, why string
}

// note counts r under ctx as a refusal of a value of pip
// ([regobuiltins.NoteRefusedAnswer], [regobuiltins.NoteTooBigRecord]).
func (r refusal) note(ctx context.Context, pip string) {
	if r.reason == regobuiltins.RefusedTooBigRecord {
		regobuiltins.NoteTooBigRecord(ctx, pip)
		return
	}
	why := r.why
	switch r.reason {
	case regobuiltins.RefusedIndex:
		switch pip {
		case "subject.permissions":
			why += refusedIndexEnd + "write equal permissions the same way in the tables of the MAPPING PIP"
		case ScopePIP:
			why += ", so the permission scope fails for this decision request; make the permission scope service " +
				"write equal IDs the same way"
		default:
			why += refusedIndexEnd + "make the source write equal elements the same way"
		}
	case regobuiltins.RefusedTooBigValue:
		switch pip {
		case "subject.permissions":
			why += "change the tables of the MAPPING PIP so the roles of one subject map to fewer or shorter permissions"
		case ScopePIP:
			why += "make the permission scope service return fewer or shorter IDs per scope item"
		default:
			why += "make the source return only the values the policies read"
		}
	}
	regobuiltins.NoteRefusedAnswer(ctx, pip, r.reason, why)
}

// refusal is what makes a [Record.TooBig] rec of a value of a source
// refused: a limit of recordLimits, or an index too big to look up.
func (rec Record) refusal() refusal {
	if why, ok := refusedValue[rec.tooBig.over]; ok {
		return refusal{regobuiltins.RefusedTooBigValue, why}
	}
	return refusal{regobuiltins.RefusedIndex, refusedIndex}
}

// class is the class of a value in state VALUE that is not null: the class
// of legacyvalue, with its one class for an object, a nested list, and a list
// with a null element split three ways.
func class(v jsonvalue.Value, lv legacyvalue.Record) spectables.Class {
	switch {
	case lv.State == legacyvalue.StateNullElement:
		return spectables.ClassNullElement
	case lv.State == legacyvalue.StateEmptyColl:
		// the whole resource can be an empty list in state VALUE
		return spectables.ClassList
	case lv.Class == legacyvalue.ClassString:
		return spectables.ClassString
	case lv.Class == legacyvalue.ClassScalar:
		return spectables.ClassScalar
	case lv.Class == legacyvalue.ClassList:
		return spectables.ClassList
	}
	if _, ok := v.(*jsonvalue.Object); ok {
		return spectables.ClassObject
	}
	return spectables.ClassNested
}

// errIndexTooBig fails a request with a value whose index is too big to look
// up in linear time: a request is untrusted input, and its cost has to stay
// linear in its size. [Record.err] wraps it.
var errIndexTooBig = fmt.Errorf("a list holds too many elements that are equal and written differently, such as "+
	"the numbers \"1\", \"1.0\", and \"01\" written as strings, or a list and the string that spells it, such as "+
	"[\"a\"] and \"[a]\", so looking a value up among its elements would take more than %d steps; the limit "+
	"keeps the cost of a request linear in its size, and writing equal elements the same way, such as \"1\" "+
	"everywhere, stays below it", maxLookup)

// maxValueElements bounds the total number of list elements and object
// members at all levels of one value. A subject's 1200 permissions fit
// well below this limit. [maxTextBytes] and [maxValueText] bound the
// size of the texts in the record.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxValueElements = 10000

// maxTextBytes limits each string, member key and number in a value to
// 64 KiB (65536 bytes). Several indexes may hold a copy of the text,
// such as the exact and case-folded forms of a string.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxTextBytes = 64 << 10

// maxValueText limits all strings, member keys and numbers in one value
// to a total of 1 MiB (1048576 bytes), counting every level of nesting.
// Even a value within [maxValueElements] and [maxTextBytes] can hold
// 10000 strings of 3 KiB. A list of 10000 UUIDs uses about 360 KB.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxValueText = 1 << 20

// errTooManyElements fails a request that carries a value of more than
// maxValueElements elements. [Record.err] wraps it.
var errTooManyElements = fmt.Errorf("holds more than %d elements, counting the "+
	"elements of nested lists and the members of objects; the limit bounds the memory that comparing a value "+
	"takes", maxValueElements)

// errTextTooLong fails a request that carries a value with a string, a member
// key, or a number of more than maxTextBytes bytes. [Record.err] wraps it.
var errTextTooLong = fmt.Errorf("holds a string, a member key, or a number of more "+
	"than %d bytes; the limit bounds the memory that comparing a value takes", maxTextBytes)

// errTooMuchText fails a request that carries a value whose strings, member
// keys, and numbers take more than maxValueText bytes in all. [Record.err]
// wraps it.
var errTooMuchText = fmt.Errorf("holds more than %d MiB (%d bytes) of strings, member keys, "+
	"and numbers in all, counting those of nested lists and objects; the limit bounds the memory that "+
	"comparing a value takes", maxValueText>>20, maxValueText)

// overLimit names the limit of a value that a record is not built of.
type overLimit int

const (
	// withinLimits is a value a record can be built of.
	withinLimits overLimit = iota
	// overElements is a value of more elements than the limit allows.
	overElements
	// overText is a value with a string, a member key, or a number longer
	// than the limit allows.
	overText
	// overTotal is a value whose strings, member keys, and numbers are longer
	// in all than the limit allows.
	overTotal
)

// valueLimits are the limits of a value that a record is built of.
type valueLimits struct {
	// elements bounds the elements of its lists and the members of its
	// objects, text the bytes of each string, member key, and number, and
	// total the bytes of all of them, each counted at every level of nesting.
	elements, text, total int
}

// recordLimits are the limits of every value that a record is built of.
var recordLimits = valueLimits{elements: maxValueElements, text: maxTextBytes, total: maxValueText}

// overLimits reports which of the limits in l the value v is over, checking
// the length of each text before it adds the text to the total. It stops at the first limit it
// finds v over, so its cost is bounded by l.elements and not by the size of
// v.
func overLimits(v jsonvalue.Value, l valueLimits) overLimit {
	n, total := 0, 0
	addText := func(size int) overLimit {
		if size > l.text {
			return overText
		}
		if total += size; total > l.total {
			return overTotal
		}
		return withinLimits
	}
	pending := []jsonvalue.Value{v}
	for len(pending) > 0 {
		x := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch x := x.(type) {
		case string:
			if over := addText(len(x)); over != withinLimits {
				return over
			}
		case jsonvalue.Number:
			if over := addText(len(x)); over != withinLimits {
				return over
			}
		case []jsonvalue.Value:
			if n += len(x); n > l.elements {
				return overElements
			}
			pending = append(pending, x...)
		case *jsonvalue.Object:
			if n += x.Len(); n > l.elements {
				return overElements
			}
			for _, k := range x.Keys() {
				if over := addText(len(k)); over != withinLimits {
					return over
				}
				e, _ := x.Get(k)
				pending = append(pending, e)
			}
		}
	}
	return withinLimits
}

// maxNamedElements is how many of the elements that make a value too big
// [Record.err] names.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxNamedElements = 4

// maxElementText is how many bytes of the JSON text of each element that
// [Record.err] names it quotes.
//
// The Limits section of components/authz-agent/README.md lists this limit.
const maxElementText = 40

// namedElements lists the first maxNamedElements spellings among es as JSON,
// each once, and then "and N more", where N counts the other spellings. An
// index files elements written alike under one entry, so only distinct
// spellings make a value too big. A text over maxElementText bytes keeps its
// first and last halves of that, since spellings of one number differ at
// either end.
func namedElements(es []jsonvalue.Value) string {
	var spellings []string
	seen := map[string]bool{}
	for _, e := range es {
		if text := jsonvalue.Encode(e); !seen[text] {
			seen[text] = true
			spellings = append(spellings, text)
		}
	}
	var names []string
	for _, text := range spellings[:min(len(spellings), maxNamedElements)] {
		if half := maxElementText / 2; len(text) > maxElementText {
			text = strings.ToValidUTF8(text[:half], "") + "…" + strings.ToValidUTF8(text[len(text)-half:], "")
		}
		names = append(names, text)
	}
	if rest := len(spellings) - len(names); rest > 0 {
		names = append(names, fmt.Sprintf("and %d more", rest))
	}
	return strings.Join(names, ", ")
}

// fromSource reports whether a source gives the value of r: the tenant's
// mapping tables give subject.permissions, and the module calls a GENERAL or
// FILTERED PIP and the entitlements service. Such a value over a limit reads
// as the source's failure ([sourceRecord]). The request carries the value of
// any other reference with a record, in its body, its token, or its headers,
// and that value over a limit is the caller's error, a [badrequest.Error].
func fromSource(r *Ref) bool {
	return r.pip != nil || r.ent != nil || r.Kind == spectables.KindSubjPermissions
}

// errOutsideDomain fails a request in which an operand has a state the domain
// of its kind does not hold, or an operand of the request body a class it
// does not hold. The module has a leaf for each point of the domain alone, so
// such an operand would make its leaves neither true, false, nor failed. A
// resolver of the agent gives the state, and the class of every value of the
// request body lies in the domain of its kind.
var errOutsideDomain = errors.New("a resolver of the agent gave an operand a state or a class its kind does not hold; report it as a defect of the agent")

// inDomain reports whether r may hold state s: s is a state of the domain
// of r's kind. A reference the generator did not create may have no domain
// and then holds any state.
func inDomain(r *Ref, s spectables.State) bool {
	return len(r.domain.States) == 0 || slices.Contains(r.domain.States, s)
}

// checkValue applies the state and size checks that need no indexes.
// Bulk preflight and record construction use the same refusal.
func checkValue(r Read, v Resolved) (Record, bool) {
	if !inDomain(r.Ref, v.State) {
		return Record{State: string(v.State), outsideKind: r.Kind}, false
	}
	return checkSize(r, v)
}

// checkSize applies the limits on the size of a value and on the elements
// that one element equals ([maxLookup]).
func checkSize(r Read, v Resolved) (Record, bool) {
	if over := overLimits(v.Value, recordLimits); over != withinLimits {
		big := Record{State: string(v.State), TooBig: true}
		big.tooBig.over = over
		return big, false
	}
	if r.read&fieldsKnown != 0 && r.reads(fieldSubsetLeft) {
		if k, over := crowded(v.Value); over {
			big := Record{State: string(v.State), TooBig: true}
			big.tooBig.value, big.tooBig.crowd = v.Value, k
			return big, false
		}
	}
	return Record{}, true
}

// record returns the record of v as r reads it, or a [Record.TooBig] one. A
// state that r may not hold ([inDomain]), or a class outside the domain of an
// operand the request body holds ([resourceOperand]), gives a record that
// holds the state and the class alone and fails the request ([Record.err]).
// A value over a limit of recordLimits ([overLimits]) is TooBig before any
// of its record is built, so the limits hold the memory of the build too.
func record(r Read, v Resolved) Record {
	if refused, ok := checkValue(r, v); !ok {
		return refused
	}
	rec := buildRecord(r, v)
	if rec.State == string(spectables.StateValue) && resourceOperand(r.Ref) && len(r.domain.Classes) > 0 &&
		!slices.Contains(r.domain.Classes, spectables.Class(rec.Class)) {
		return Record{State: rec.State, Class: rec.Class, outsideKind: r.Kind}
	}
	return rec
}

// shareList makes rec hold the list *shared, and sets *shared to the list of
// rec where it is nil, so that every record of one operand holds one list. The
// caller holds the lock that guards shared.
func (rec *Record) shareList(shared **list) {
	if *shared == nil {
		*shared = rec.List
	}
	rec.List = *shared
}

// err is the error of a request that holds rec, read as name. It is nil for
// a valid rec. For a TooBig rec, a value the request carries, it is a
// [badrequest.Error] that wraps errTooManyElements, errTextTooLong, or
// errTooMuchText, or one that wraps errIndexTooBig and names the elements
// that made the index too big. For a state outside the domain of its kind, or
// the class of an operand of the request body outside it, it wraps
// errOutsideDomain.
func (rec Record) err(name string) error {
	if rec.outsideKind != "" && rec.Class != "" {
		return fmt.Errorf("the value of %s is of class %s, outside the domain of kind %s: %w",
			name, rec.Class, rec.outsideKind, errOutsideDomain)
	}
	if rec.outsideKind != "" {
		return fmt.Errorf("the value of %s is in state %s, outside the domain of kind %s: %w",
			name, rec.State, rec.outsideKind, errOutsideDomain)
	}
	if rec.tooBig.over != withinLimits {
		limit := errTooManyElements
		switch rec.tooBig.over {
		case overText:
			limit = errTextTooLong
		case overTotal:
			limit = errTooMuchText
		}
		err := fmt.Errorf("the value of %s %w", name, limit)
		return &badrequest.Error{Message: err.Error(), Err: err}
	}
	if rec.TooBig {
		err := fmt.Errorf("the value of %s, whose elements %s compare equal to one value: %w",
			name, namedElements(crowd(rec.tooBig.value, rec.tooBig.crowd)), errIndexTooBig)
		return &badrequest.Error{Message: err.Error(), Err: err}
	}
	return nil
}

// checkRoles fails where the roles of the request, which a simplified policy
// reads without a record, are over a limit of recordLimits, as the record of
// subject.roles would be in a condition.
func checkRoles(roles []string) error {
	var rec Record
	rec.tooBig.over = overRoleLimits(roles)
	return rec.err("subject.roles")
}

// overRoleLimits is [overLimits] of the roles of a request as a list of
// strings, counted without building the list.
func overRoleLimits(roles []string) overLimit {
	if len(roles) > recordLimits.elements {
		return overElements
	}
	total := 0
	for _, r := range roles {
		total += len(r)
		switch {
		case len(r) > recordLimits.text:
			return overText
		case total > recordLimits.total:
			return overTotal
		}
	}
	return withinLimits
}

// sourceRecord is the record of a value a source gave: the tenant's mapping
// tables, a GENERAL or FILTERED PIP, the entitlements service, or the
// permission scope. Such a value too big to compare reads as the source's
// failure, the ERROR state of a call that failed, so the answer of a source
// the module calls does not depend on whether evaluation reaches the call,
// and the items of a bulk request that do not read the value are decided as
// usual. Where the record ends in state ERROR, whatever made it so, it calls
// failed, which names the source in the reason of a denial; where the value
// was too big, it calls refused first with what made it so ([Record.refusal]).
func sourceRecord(r Read, v Resolved, failed func(), refused func(refusal)) Record {
	rec := record(r, v)
	if rec.TooBig {
		refused(rec.refusal())
		rec = record(r, Resolved{State: spectables.StateError})
	}
	if rec.State == string(spectables.StateError) {
		failed()
	}
	return rec
}

// indexWords says after the name of a value that its index is too big to look
// up. It names no element: the elements can come from a source, and the log is
// not the place for its data.
var indexWords = fmt.Sprintf("holds a list whose elements are equal and written differently, such as the "+
	"numbers \"1\" and \"1.0\" written as strings, so looking a value up among them would take more than %d steps",
	maxLookup)

// limitWords says after the name of a value which limit of recordLimits it is
// over.
var limitWords = map[overLimit]string{
	overElements: fmt.Sprintf("holds more than %d elements, counting the elements of nested lists and the "+
		"members of objects", maxValueElements),
	overText: fmt.Sprintf("holds a string, a member key, or a number of more than %d bytes", maxTextBytes),
	overTotal: fmt.Sprintf("holds more than %d MiB (%d bytes) of strings, member keys, and numbers in all",
		maxValueText>>20, maxValueText),
}

// aSourceValue names the value in a warning of a value a source gave.
const aSourceValue = "a value of the source "

// refusedIndex begins the warning of a value of a source refused for
// [regobuiltins.RefusedIndex], after the name of the source; [refusal.note]
// adds what fails and the remedy.
var refusedIndex = aSourceValue + indexWords

// refusedIndexEnd says what fails where a value of a source other than the
// permission scope is refused for [regobuiltins.RefusedIndex]: a decision
// that looks nothing up in the list, such as one whose policies read it on the
// right of IS SUBSET, reads the value without its index.
const refusedIndexEnd = ", so the source fails for each decision that needs this lookup, which a list on the left of " +
	"IS SUBSET or IS NOT SUBSET can need; "

// refusedValue is the warning of a value of a source refused for
// [regobuiltins.RefusedTooBigValue] by each limit of recordLimits, after the
// name of the source; [refusal.note] adds the remedy.
var refusedValue = map[overLimit]string{
	overElements: aSourceValue + limitWords[overElements] + refusedValueEnd,
	overText:     aSourceValue + limitWords[overText] + refusedValueEnd,
	overTotal:    aSourceValue + limitWords[overTotal] + refusedValueEnd,
}

// refusedValueEnd ends each warning of refusedValue.
const refusedValueEnd = ", so the source fails for this decision request; the limit bounds the memory that " +
	"comparing a value takes, so "

// projectRecord is the record of r the projection builds before evaluation,
// or the error of a request with a value too big to compare or a state
// outside the domain of r's kind. A source whose record ends in state ERROR
// is added to in's failed sources.
func (in *Input) projectRecord(r Read, v Resolved) (Record, error) {
	var rec Record
	savePlain := func() {
		plain := r
		plain.read &^= fieldBit(fieldSubsetLeft)
		if in.plain == nil {
			in.plain = map[string]Record{}
		}
		in.plain[r.ID] = record(plain, v)
	}
	if v.indexRefused && r.reads(fieldSubsetLeft) {
		savePlain()
		v = Resolved{State: spectables.StateError}
	}
	if fromSource(r.Ref) || r.refusedDefault && v.State == spectables.StateError {
		rec = sourceRecord(r, v, func() { in.failSource(sourceName(r.Ref)) }, func(rf refusal) {
			if rf.reason == regobuiltins.RefusedIndex {
				savePlain()
			}
			in.refused.add(sourceName(r.Ref), rf)
		})
	} else {
		rec = record(r, v)
	}
	return rec, rec.err(r.ID)
}

// sourceName is the name the reason of a denial gives the source of r, a
// reference that reads one ([fromSource]): the name of its PIP, that of the
// entitlements service, or subject.permissions.
func sourceName(r *Ref) string {
	switch {
	case r.pip != nil:
		return r.pip.Name
	case r.ent != nil:
		return entitlementsPIP
	}
	return r.ID
}

// failSource adds name to the sources that failed in the projection of in.
func (in *Input) failSource(name string) {
	if !slices.Contains(in.failed, name) {
		in.failed = append(in.failed, name)
	}
}

// FailedSources returns the names of the sources whose value the projection
// of in read in state ERROR, before evaluation: a value too big to compare
// reads as ERROR, and subject.permissions is also ERROR where the mapping
// tables could not read a key. The permission scope is named where a pass is
// too big to compare or its records do not fit the memory of the answers of
// the decision request ([regobuiltins.Charge]). A source the module calls
// during evaluation is named
// through [regobuiltins.NoteFailed] instead.
func (in *Input) FailedSources() []string {
	return in.failed
}

// pathRecord is the term of rec, the record of the lazily read path name. A
// builtin's plain error leaves its call undefined, which a negation would
// read as false, so a record that fails the request halts the evaluation.
func pathRecord(t *lists, rec Record, name string) (*ast.Term, error) {
	if err := rec.err(name); err != nil {
		return nil, rego.NewHaltError(err)
	}
	return rec.term(t), nil
}

func buildRecord(r Read, v Resolved) Record {
	rec := Record{State: string(v.State)}
	if v.State == spectables.StateSingleOdd {
		// a one-element GENERAL list of anything but a string: the
		// collection operators read it as a list
		lv := legacyvalue.OfParts(v.Value, r.parts())
		rec.elementKeys(r, v.Value, lv)
		rec.HasNull = lv.State == legacyvalue.StateNullElement
		rec.list(r, v.Value)
		return rec
	}
	if v.State != spectables.StateValue {
		return rec
	}
	if v.Value == nil {
		rec.Class = string(spectables.ClassNull)
		return rec
	}
	lv := legacyvalue.OfParts(v.Value, r.parts())
	cl := class(v.Value, lv)
	if v.PIPList {
		cl = spectables.ClassPIPList
	}
	rec.Class = string(cl)
	rec.list(r, v.Value)
	switch cl {
	case spectables.ClassString, spectables.ClassScalar:
		t := scalarTokensOfRecord(v.Value, lv)
		rec.Key = &t.key
		if t.valueKey != "" {
			rec.ValueKey = &t.valueKey
		} else if cl == spectables.ClassString {
			// a negation reads a value_key that is not there as undefined
			// rather than unequal, so every string has one
			noValue := valueTokenPrefix
			rec.ValueKey = &noValue
		}
		if t.matchKey != "" {
			rec.MatchKey = &t.matchKey
		}
		if r.reads(fieldElementKeys) {
			rec.ElementKeys = t.match()
		}
		if r.reads(fieldElementStringKeys) {
			rec.ElementStringKeys = []string{}
			if cl == spectables.ClassString {
				rec.ElementStringKeys = []string{t.key}
			}
		}
		rec.Number = lv.Number
	default:
		rec.elementKeys(r, v.Value, lv)
		rec.HasNull = lv.State == legacyvalue.StateNullElement
		if r.reads(fieldTextKey) {
			rec.TextKey = lv.Key
			if rec.TextKey == nil {
				// the record of an empty list carries its state alone
				tk := legacyvalue.Fold(legacyvalue.StructureText(v.Value))
				rec.TextKey = &tk
			}
		}
		if l, ok := v.Value.([]jsonvalue.Value); ok {
			n := len(l)
			rec.Length = &n
		}
	}
	if s, ok := v.Value.(string); ok {
		rec.Text = &s
		if r.reads(fieldSegments, fieldSegmentsFromEnd, fieldSegmentCount) {
			rec.Segments = strings.Split(s, "/")
		}
	}
	return rec
}

// literalRecord is the record of literal l as a reference would read it, in
// state VALUE, which the domain of every literal kind holds. It holds every
// field a test of a group reads, and reads a number by its own text, as
// [literalSplit] does, where an input reads it as a double.
func literalRecord(l *litVal) Record {
	rec := Record{State: string(spectables.StateValue), Class: string(l.class), ElementKeys: l.keys,
		Number: l.num, List: literalOf(l.value)}
	if isScalar(l.class) {
		t := scalarTokensOf(l.value, literalNumberValue)
		rec.Key = &t.key
		if t.valueKey != "" {
			rec.ValueKey = &t.valueKey
		} else if l.class == spectables.ClassString {
			noValue := valueTokenPrefix
			rec.ValueKey = &noValue
		}
		if t.matchKey != "" {
			rec.MatchKey = &t.matchKey
		}
	}
	if items, ok := l.value.([]jsonvalue.Value); ok {
		n := len(items)
		rec.Length = &n
	}
	if s, ok := l.value.(string); ok {
		rec.Text = &s
		rec.Segments = strings.Split(s, "/")
	}
	return rec
}

// elementKeys sets ElementKeys and ElementStringKeys, where the module reads them, for a list, an object, or a SINGLE_ODD value
// v; lv is its record.
func (rec *Record) elementKeys(r Read, v jsonvalue.Value, lv legacyvalue.Record) {
	if !r.reads(fieldElementKeys, fieldElementStringKeys) {
		return
	}
	l, ok := v.([]jsonvalue.Value)
	if !ok {
		l = []jsonvalue.Value{v}
	}
	if r.reads(fieldElementStringKeys) {
		rec.ElementStringKeys = stringElementKeys(l, lv.Keys)
	}
	match, _ := listTokens(l, lv.Keys)
	if r.reads(fieldElementKeys) {
		rec.ElementKeys = match
	}
}

// stringElementKeys returns the keys of the string elements of l; keys are
// the [legacyvalue.Record.Keys] of l, one for each element that is not null,
// in the order of l.
func stringElementKeys(l []jsonvalue.Value, keys []string) []string {
	out := newMembershipKeys()
	j := 0
	for _, e := range l {
		if e == nil {
			continue
		}
		if _, ok := e.(string); ok {
			out.add(keys[j])
		}
		j++
	}
	return out.keys
}

// list sets List, where the module reads it.
func (rec *Record) list(r Read, v jsonvalue.Value) {
	if r.reads(fieldList) {
		rec.List = newList(v)
		rec.List.owner = ownerOf(r.Ref)
		if r.Pass {
			rec.List.pass = jsonvalue.Encode(v)
		}
	}
}

// Project builds the input of the module for a request. It fails when the
// request lacks the resolved value of an operand the module reads, or the
// permission scope of a module that iterates. A GENERAL or FILTERED PIP
// needs no value, since the module calls it. A value the request carries
// over a limit of recordLimits ([overLimits]), or whose index is
// too big to look up, fails it with a [badrequest.Error], the caller's error
// ([Record.err]).
func Project(m *Module, req Request) (*Input, error) {
	m = m.ForBody(req.Body)
	in := &Input{module: m, Records: map[string]Record{}, M2M: req.M2M, refs: m.Refs,
		view:    newResourceView(req.Body),
		refused: &refusals{},
		records: &records{}}
	if m.readsRoles {
		if err := checkRoles(req.Roles); err != nil {
			return nil, err
		}
		roles := newMembershipKeys()
		for _, r := range req.Roles {
			roles.add(legacyvalue.Fold(r))
		}
		in.FoldedRoles = roles.keys
	}
	for _, r := range m.Refs {
		if r.Pass || r.Path != "" {
			continue
		}
		var v Resolved
		switch r.Kind {
		case spectables.KindOperation:
			v = Resolved{State: spectables.StateValue, Value: req.Body.Operation}
		case spectables.KindResourceType:
			v = Resolved{State: spectables.StateValue, Value: req.Body.ResourceType}
		default:
			var ok bool
			if v, ok = req.Values[r.Key]; !ok {
				if r.pip != nil || r.ent != nil {
					// the module calls the PIP itself
					continue
				}
				return nil, fmt.Errorf("no resolved value of %s (%s)", r.Key, r.ID)
			}
		}
		rec, err := in.projectRecord(r, v)
		if err != nil {
			return nil, err
		}
		in.Records[r.ID] = rec
	}
	if err := in.view.checkPaths(m.Refs); err != nil {
		return nil, err
	}
	if m.Iterates {
		if req.Scope == nil && req.LoadScope != nil {
			req.Scope = req.LoadScope()
		}
		if req.Scope == nil {
			return nil, fmt.Errorf("no permission scope for the iterate of the module")
		}
		in.ScopeFailed = req.Scope.Failed
		// the records of the passes count against the memory of the
		// answers of the request once, here, and the items of a bulk
		// request share them ([PrepareBulk])
		var refs []Read
		for _, r := range m.Refs {
			if r.Pass {
				refs = append(refs, r)
			}
		}
		fields := emittedFields(refs)
		charged, listed := 0, len(in.records.lists.all)
		for i, values := range req.Scope.Passes {
			before := in.records.lists.passCost
			pass, refused, err := projectPass(&in.records.lists, refs, fields, values)
			if err != nil {
				return nil, fmt.Errorf("%w in pass %d", err, i)
			}
			if refused == nil {
				cost := recordElement + termCost(pass) + in.records.lists.passCost - before
				if req.Scope.admit(cost) {
					charged += cost
					in.Passes = append(in.Passes, pass)
					req.Scope.dropPass(i)
					continue
				}
				refused = &refusal{reason: regobuiltins.RefusedTooBigRecord}
			}
			req.Scope.giveBack(charged)
			req.Scope.drop(i)
			in.ScopeFailed, in.Passes = true, nil
			in.records.lists.dropPasses(listed)
			in.failSource(ScopePIP)
			in.refused.add(ScopePIP, *refused)
			break
		}
	}
	if err := in.setCalls(m, &req); err != nil {
		return nil, err
	}
	in.SubjectGroups = EvalGroups(m, in)
	return in, nil
}

// projectPass emits each field once. Only the term survives the pass, so
// the charge includes the field maps even when all their entries are absent.
func projectPass(t *lists, refs []Read, fields []string, values map[string]Resolved) (*ast.Term, *refusal, error) {
	var err error
	var refused *refusal
	o := fieldMaps(t, refs, fields, func(r Read) (Record, bool) {
		if err != nil || refused != nil {
			return Record{}, false
		}
		v, ok := values[r.Key]
		if !ok {
			err = fmt.Errorf("no resolved value of %s (%s)", r.Key, r.ID)
			return Record{}, false
		}
		rec := record(r, v)
		if rec.TooBig {
			rf := rec.refusal()
			refused = &rf
			return Record{}, false
		}
		err = rec.err(r.ID)
		return rec, err == nil
	})
	return ast.NewTerm(o), refused, err
}

// setCalls sets in the q of each GENERAL or FILTERED PIP of m on req
// ([pipCall]) and of each operand of the entitlements service ([entCall]).
// It fails where req lacks the value of a subject's operand a request of
// such a PIP reads.
func (in *Input) setCalls(m *Module, req *Request) error {
	for _, k := range m.placeholders {
		if _, ok := req.Values[k]; !ok {
			return fmt.Errorf("no resolved value of %s, which the request of a PIP reads", k)
		}
	}
	for _, r := range m.Refs {
		if r.pip == nil && r.ent == nil {
			continue
		}
		if in.calls == nil {
			in.calls = ast.NewObject()
			in.pipValues = map[string]Resolved{}
		}
		if r.ent != nil {
			in.calls.Insert(strTerm(r.ID), entCall(req))
			continue
		}
		in.calls.Insert(strTerm(r.ID), pipCall(r.Ref, req))
		if v, ok := req.Values[r.Key]; ok {
			in.pipValues[r.ID] = v
		}
	}
	return nil
}

func strTerm(s string) *ast.Term { return ast.StringTerm(s) }

func stringTerms(ss []string) []*ast.Term {
	ts := make([]*ast.Term, len(ss))
	for i, s := range ss {
		ts[i] = ast.StringTerm(s)
	}
	return ts
}

func (r Record) term(t *lists) *ast.Term {
	o := ast.NewObject()
	r.fields(t, 0, func(field string, value *ast.Term) { o.Insert(strTerm(field), value) })
	return ast.NewTerm(o)
}

// Value returns the input as a Rego value: the maps [recordFields] from a
// reference ID to a field of its record, then folded_roles, m2m,
// subject_groups, scope_passes (only the fields read of the pass values),
// scope_failed, and for a module with a GENERAL or FILTERED PIP
// pip_requests, the requests of its calls. A network PIP's record is not in
// it: its function pip_<Var> returns it. The input of an item of a bulk
// request also holds shared_passes, true, where the module has rules the
// items share ([Bulk.SharePasses]). Without the member the module walks the
// passes itself.
func (in *Input) Value() ast.Value {
	if in.bulk != nil {
		return in.bulk.value(in)
	}
	o := fieldMaps(&in.records.lists, in.refs, recordFields, func(r Read) (Record, bool) {
		rec, ok := in.Records[r.ID]
		return rec, ok && !r.Network && !r.Pass
	})
	for _, kv := range in.subjectMembers() {
		o.Insert(kv[0], kv[1])
	}
	if in.calls != nil {
		o.Insert(strTerm(memberPIPRequests), ast.NewTerm(in.calls))
	}
	return o
}

// subjectMembers returns the members folded_roles, m2m, subject_groups,
// scope_passes, and scope_failed of the input's Value.
func (in *Input) subjectMembers() [][2]*ast.Term {
	return [][2]*ast.Term{
		{strTerm(memberFoldedRoles), ast.SetTerm(stringTerms(in.FoldedRoles)...)},
		{strTerm(memberM2M), ast.BooleanTerm(in.M2M)},
		{strTerm(memberSubjectGroups), ast.SetTerm(stringTerms(in.SubjectGroups)...)},
		{strTerm(memberScopePasses), ast.ArrayTerm(in.Passes...)},
		{strTerm(memberScopeFailed), ast.BooleanTerm(in.ScopeFailed)},
	}
}

// fieldMaps returns the object of the maps named fields from a reference ID
// to a field of its record, for each reference whose record rec gives.
func fieldMaps(t *lists, refs []Read, fields []string, rec func(Read) (Record, bool)) ast.Object {
	o := ast.NewObject()
	for f, v := range fieldObjects(t, refs, fields, rec) {
		o.Insert(strTerm(f), ast.NewTerm(v))
	}
	return o
}

// The names of the fields of a value record, each also the name of the map of
// [fieldMaps] from a reference ID to that field of its record. A module reads
// them as input.<field>, p.<field> in a pass, or p_<Var>.<field>.
const (
	fieldState             = "state"
	fieldClass             = "class"
	fieldKey               = "key"
	fieldValueKey          = "value_key"
	fieldMatchKey          = "match_key"
	fieldElementKeys       = "element_keys"
	fieldList              = "list"
	fieldElementStringKeys = "element_string_keys"
	fieldSegments          = "segments"
	fieldSegmentsFromEnd   = "segments_from_end"
	fieldSegmentCount      = "segment_count"
	fieldHasNull           = "has_null"
	fieldTextKey           = "text_key"
	fieldLength            = "length"
	fieldNumber            = "number"
	// fieldSubsetLeft marks a list on the left of IS SUBSET that is compared
	// with many others ([maxLookup]). No map holds it.
	fieldSubsetLeft = "subset_left"
)

// The names of the members of the input besides the maps of [fieldMaps].
const (
	memberFoldedRoles   = "folded_roles"
	memberM2M           = "m2m"
	memberSubjectGroups = "subject_groups"
	memberScopePasses   = "scope_passes"
	memberScopeFailed   = "scope_failed"
	// memberSharedPasses is true in the input of an item of a bulk request
	// whose module has rules the items share ([sharedPasses]): the item reads
	// each such rule through nc.bulk.pass rather than walking the passes.
	memberSharedPasses = "shared_passes"
	// memberSharedPass names, in the input of the query of the passes the
	// items of a bulk request share, the one rule it decides.
	memberSharedPass  = "shared_pass"
	memberPIPRequests = "pip_requests"
)

// recordFields names the maps of [fieldMaps].
var recordFields = []string{fieldState, fieldClass, fieldKey, fieldElementKeys, fieldSegments,
	fieldSegmentsFromEnd, fieldSegmentCount, fieldHasNull, fieldTextKey, fieldLength, fieldNumber,
	fieldValueKey, fieldMatchKey, fieldList, fieldElementStringKeys,
	fieldSubsetLeft}

// fieldSet holds names of recordFields, one bit each, and fieldsKnown.
type fieldSet uint32

// fieldsKnown marks the fieldSet of a reference the generator created.
const fieldsKnown fieldSet = 1 << 31

func fieldBit(f string) fieldSet {
	i := slices.Index(recordFields, f)
	if i < 0 {
		panic("regogen: no record field " + f)
	}
	return 1 << i
}

// has reports whether fs holds one of the fields f, and is true for the
// fieldSet of a reference the generator did not create.
func (fs fieldSet) has(f ...string) bool {
	if fs&fieldsKnown == 0 {
		return true
	}
	for _, x := range f {
		if fs&fieldBit(x) != 0 {
			return true
		}
	}
	return false
}

// fieldObjects returns the maps of [fieldMaps] by their names.
func fieldObjects(t *lists, refs []Read, fields []string, rec func(Read) (Record, bool)) map[string]ast.Object {
	out := make(map[string]ast.Object, len(fields))
	for _, f := range fields {
		out[f] = ast.NewObject()
	}
	for _, r := range refs {
		if rec, ok := rec(r); ok {
			id := strTerm(r.ID)
			rec.fields(t, r.input, func(f string, v *ast.Term) {
				if o, ok := out[f]; ok {
					o.Insert(id, v)
				}
			})
		}
	}
	return out
}

// emittedFields returns the names of recordFields that the module reads of
// at least one of refs ([Read.input]).
func emittedFields(refs []Read) []string {
	var out []string
	for _, f := range recordFields {
		if slices.ContainsFunc(refs, func(r Read) bool { return r.input.has(f) }) {
			out = append(out, f)
		}
	}
	return out
}

// fields calls put with each entry of the record that goes in a map of
// [fieldMaps] that emit holds: the name of the map and the value to store
// under the reference's ID.
func (rec Record) fields(t *lists, emit fieldSet, put func(field string, v *ast.Term)) {
	p := newTermPool()
	if emit.has(fieldState) {
		put(fieldState, strTerm(rec.State))
	}
	if rec.Class != "" && emit.has(fieldClass) {
		put(fieldClass, strTerm(rec.Class))
	}
	if rec.Key != nil && emit.has(fieldKey) {
		put(fieldKey, strTerm(*rec.Key))
	}
	if rec.ValueKey != nil && emit.has(fieldValueKey) {
		put(fieldValueKey, strTerm(*rec.ValueKey))
	}
	if rec.MatchKey != nil && emit.has(fieldMatchKey) {
		put(fieldMatchKey, strTerm(*rec.MatchKey))
	}
	if rec.ElementKeys != nil && emit.has(fieldElementKeys) {
		put(fieldElementKeys, p.keysTerm(rec.ElementKeys))
	}
	if rec.List != nil && t != nil && emit.has(fieldList) {
		put(fieldList, t.term(rec.List))
	}
	if rec.ElementStringKeys != nil && emit.has(fieldElementStringKeys) {
		put(fieldElementStringKeys, p.keysTerm(rec.ElementStringKeys))
	}
	if rec.HasNull && emit.has(fieldHasNull) {
		put(fieldHasNull, ast.BooleanTerm(true))
	}
	if rec.TextKey != nil && emit.has(fieldTextKey) {
		put(fieldTextKey, strTerm(*rec.TextKey))
	}
	if rec.Length != nil && emit.has(fieldLength) {
		put(fieldLength, p.int(*rec.Length))
	}
	if rec.Number != nil && emit.has(fieldNumber) {
		put(fieldNumber, orderKey(*rec.Number))
	}
	if rec.Segments != nil {
		if emit.has(fieldSegments) {
			put(fieldSegments, p.strsTerm(rec.Segments))
		}
		if emit.has(fieldSegmentsFromEnd) {
			rev := slices.Clone(rec.Segments)
			slices.Reverse(rev)
			put(fieldSegmentsFromEnd, p.strsTerm(rev))
		}
		if emit.has(fieldSegmentCount) {
			put(fieldSegmentCount, ast.IntNumberTerm(len(rec.Segments)))
		}
	}
}
