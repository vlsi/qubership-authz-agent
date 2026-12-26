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
	"io"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// placeholderUnasked lists the states the test does not ask about, with
// the reason: they belong to the resource, which no placeholder of a filter
// predicate reads.
var placeholderUnasked = map[spectables.State]string{
	spectables.StateEmptySel: "a resource state",
	spectables.StateIndexOOB: "a resource state",
}

// placeholderSourceKind maps each source of placeholderSources to the
// source [noValue] knows it as.
var placeholderSourceKind = map[string]nvSource{
	"subj.id": nvSubjectScalar, "subj.name": nvSubjectScalar, "subj.type": nvSubjectScalar,
	"subj.roles": nvSubjectRoles, "subj.scopes": nvSubjectScopes, "subj.permissions": nvPermissions,
	"subj.permissionScope": nvScopeKey, "pip:HEADER": nvHeader, "pip:TOKEN": nvToken,
	"pip:GENERAL": nvRemote, "pip:FILTERED": nvRemote, "pip:MAPPING": nvUndeclared,
}

// placeholderSources lists the subject attributes and PIPs in the
// specification. Only conditions read serviceAccount and isM2M as built-in
// attributes. The permission scope has its own kind, subj.permissionScope.
func placeholderSources(t *testing.T) []string {
	t.Helper()
	var sources []string
	for _, k := range spectables.Kinds {
		if k == spectables.KindSubjServiceAccount || k == spectables.KindSubjIsM2M {
			continue
		}
		if src := string(k); strings.HasPrefix(src, "subj.") || strings.HasPrefix(src, "pip:") {
			sources = append(sources, src)
		}
	}
	slices.Sort(sources)
	if want := slices.Sorted(maps.Keys(placeholderSourceKind)); !slices.Equal(sources, want) {
		t.Errorf("placeholder sources in the specification = %q, test covers %q", sources, want)
	}
	return sources
}

// placeholderSetup is a request in which a source is in one state: the PIP
// declarations the tenant needs, the placeholder that names the source, the
// request, and the response every PIP call gets (nil where the PIP values
// of the request answer them).
type placeholderSetup struct {
	pips, name string
	iterate    bool
	req        Request
	answer     *Resolved
}

// placeholderProducer puts a source in a state: through its producer where
// the producer is cheap to drive, and by setting the state directly
// otherwise. ok is false for a state the test has no way to produce.
type placeholderProducer func(t *testing.T, state spectables.State) (s placeholderSetup, ok bool)

// subjectAttribute sets the value of subject.<name> in the request directly:
// value in state VALUE and no value in any other.
func subjectAttribute(name, value string) placeholderProducer {
	return func(t *testing.T, state spectables.State) (placeholderSetup, bool) {
		v := Resolved{State: state}
		if state == spectables.StateValue {
			v = resolved(t, "VALUE", value)
		}
		return placeholderSetup{name: "subject." + name, req: Request{Values: map[string]Resolved{
			specKey("subj", name): v}}}, true
	}
}

// generalPIP puts a GENERAL or FILTERED PIP in a state through the answer
// of its call, and in ABSENT through an anonymous request, for which the
// agent calls no such PIP.
func generalPIP(pipType string) placeholderProducer {
	return func(t *testing.T, state spectables.State) (placeholderSetup, bool) {
		pips := `{"name": "subject.g", "pipType": "` + pipType + `", "url": "http://g", "requestAttributes": {}}`
		if state == spectables.StateAbsent {
			v := resolved(t, "VALUE", `["x", "q"]`)
			return placeholderSetup{name: "subject.g", answer: &v, pips: pips, req: Request{Anonymous: true}}, true
		}
		v := Resolved{State: state}
		switch state {
		case spectables.StateValue:
			v = asPIPList(resolved(t, "VALUE", `["x", "q"]`))
		case spectables.StateSingleOdd:
			v = resolved(t, "SINGLE_ODD", `[1]`)
		}
		return placeholderSetup{name: "subject.g", answer: &v, pips: pips}, true
	}
}

var placeholderProducers = map[string]placeholderProducer{
	"subj.id":     subjectAttribute("id", `"x"`),
	"subj.name":   subjectAttribute("name", `"x"`),
	"subj.type":   subjectAttribute("type", `"USER"`),
	"subj.roles":  subjectAttribute("roles", `["x", "q"]`),
	"subj.scopes": subjectAttribute("scopes", `["x", "q"]`),
	"subj.permissions": func(t *testing.T, state spectables.State) (placeholderSetup, bool) {
		claims := map[spectables.State]string{spectables.StateValue: roles(`["admin"]`),
			spectables.StateEmptyColl: roles(`["other"]`), spectables.StateError: roles(`"admin"`),
			spectables.StateAbsent: roles(`["admin"]`)}[state]
		if claims == "" {
			return placeholderSetup{}, false
		}
		// no MAPPING PIP gives ABSENT
		pips := ""
		if state != spectables.StateAbsent {
			pips = mapping(`{"subject.roles": {"admin": ["x", "q"]}}`, `null`)
		}
		if got := permissionsOf(t, pips, claims, nil).State; got != state {
			t.Fatalf("subject.permissions for claims %s is %s, want %s", claims, got, state)
		}
		req := Request{Claims: mustDecode(t, claims).(*jsonvalue.Object)}
		SubjectOf(req.Claims, false, DefaultSubjectRules).Apply(&req)
		return placeholderSetup{name: "subject.permissions", req: req, pips: pips}, true
	},
	"subj.permissionScope": func(t *testing.T, state spectables.State) (placeholderSetup, bool) {
		// ABSENT: the grant lacks the key; SCOPE_OUTSIDE: no iterate
		grant := map[spectables.State]map[string][]jsonvalue.Value{spectables.StateValue: {"k": {"x", "q"}},
			spectables.StateEmptyColl: {"k": {}}, spectables.StateAbsent: {"other": {"x"}},
			spectables.StateScopeOutside: {"k": {"x"}}}
		g, ok := grant[state]
		if !ok {
			return placeholderSetup{}, false
		}
		iterate, pass := state != spectables.StateScopeOutside, 0
		if !iterate {
			pass = -1
		}
		scope := &Scope{Passes: []map[string]Resolved{{}}, grants: []map[string][]jsonvalue.Value{g}}
		if got := scope.key(pass, "k").State; got != state {
			t.Fatalf("subject.permissionScope.k of grant %v in pass %d is %s, want %s", g, pass, got, state)
		}
		return placeholderSetup{name: "subject.permissionScope.k", iterate: iterate, req: Request{Scope: scope}}, true
	},
	"pip:TOKEN": func(t *testing.T, state spectables.State) (placeholderSetup, bool) {
		// a blank claim reads as ERROR; a claim outside the jsonPath subset
		// refuses the tenant at load instead
		in, ok := map[spectables.State]struct{ claim, claims string }{
			spectables.StateValue:    {"dept", `{"dept": "x"}`},
			spectables.StatePIPEmpty: {"dept", `{}`},
			spectables.StateError:    {"  ", `{"dept": "x"}`},
		}[state]
		if !ok {
			return placeholderSetup{}, false
		}
		claims := mustDecode(t, in.claims).(*jsonvalue.Object)
		if got := newLocalSource(&policyir.PIP{Type: policyir.PIPToken, Claim: in.claim}).token(claims, false).State; got != state {
			t.Fatalf("the TOKEN PIP of claim %q over %s is %s, want %s", in.claim, in.claims, got, state)
		}
		return placeholderSetup{name: "subject.t", req: Request{Claims: claims},
			pips: `{"name": "subject.t", "pipType": "TOKEN", "claim": ` + strconv.Quote(in.claim) + `}`}, true
	},
	"pip:HEADER": func(t *testing.T, state spectables.State) (placeholderSetup, bool) {
		headers, ok := map[spectables.State]map[string]string{spectables.StateValue: {"x-t": "x"},
			spectables.StatePIPEmpty: {}}[state]
		if !ok {
			return placeholderSetup{}, false
		}
		if got := headerPIP(&policyir.PIP{Header: "X-T"}, headers).State; got != state {
			t.Fatalf("the HEADER PIP over %v is %s, want %s", headers, got, state)
		}
		return placeholderSetup{name: "subject.h", req: Request{Headers: headers},
			pips: `{"name": "subject.h", "pipType": "HEADER", "header": "X-T"}`}, true
	},
	"pip:MAPPING": func(t *testing.T, state spectables.State) (placeholderSetup, bool) {
		// a MAPPING PIP named as itself reads as ABSENT
		if state != spectables.StateAbsent {
			return placeholderSetup{}, false
		}
		return placeholderSetup{name: "subject.m", pips: `{"name": "subject.m", "pipType": "MAPPING",
			"customMapping": {"subject.roles": {"admin": ["x"]}}, "productMapping": null}`}, true
	},
	"pip:GENERAL":  generalPIP("GENERAL"),
	"pip:FILTERED": generalPIP("FILTERED"),
}

// placeholderTree is a tenant with one set of the algorithm that lets an
// unconditional rule of effect decide, the rule's predicate naming
// ${<name>} in every dialect, and the PIPs pips; with iterate, the set
// iterates over the permission scope.
func placeholderTree(t *testing.T, effect, name, pips string, iterate bool) (*policyir.Tree, error) {
	t.Helper()
	p := "${" + name + "}"
	return predicateTree(t, effect, map[string]string{"rsqlPredicate": "c=in=(" + p + ")",
		"sqlPredicate": "c IN (" + p + ")", "mongodbPredicate": `{"c": {"$in": ` + p + `}}`,
		"predicate": "c.in(" + p + ")"}, pips, iterate)
}

// predicateTree is placeholderTree with the rule's predicate fields preds,
// such as rsqlPredicate, as written.
func predicateTree(t *testing.T, effect string, preds map[string]string, pips string,
	iterate bool) (*policyir.Tree, error) {
	t.Helper()
	alg := map[string]string{"ALLOW": "DENY_UNLESS_PERMIT", "DENY": "PERMIT_UNLESS_DENY"}[effect]
	it := ""
	if iterate {
		it = fmt.Sprintf(`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": %q},`, alg)
	}
	rule := map[string]string{"ruleId": "r1", "target": "true", "effect": effect, "tenantId": "t1"}
	maps.Copy(rule, preds)
	sets := fmt.Sprintf(`{"policySets": [{"policySetId": "s1", "name": "s1", "status": "ACTIVE",
		"target": "resourceType == 'doc'", "combiningAlgorithm": %[1]q, "tenantId": "t1", %[2]s
		"policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": %[1]q, "tenantId": "t1",
			"rules": [%[3]s]}]}]}`, alg, it, jsonvalue.Encode(stringObject(rule)))
	if pips != "" {
		pips = strings.ReplaceAll(pips, `{"name"`, `{"tenantId": "t1", "name"`)
	}
	exp, err := policyir.FromRegular([]byte(sets), []byte(`{"pips": [`+pips+`]}`))
	if err != nil {
		return nil, err
	}
	tree, ok := exp.Trees["t1"]
	if !ok {
		return nil, fmt.Errorf("no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	return tree, nil
}

func stringObject(m map[string]string) *jsonvalue.Object {
	o := jsonvalue.NewObject()
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}) {
		o.Set(k, m[k])
	}
	return o
}

// fixedAnswer answers every request with the response a PIP reads back as
// one value.
type fixedAnswer struct {
	status int
	body   string
}

func (a fixedAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: a.status, Body: io.NopCloser(strings.NewReader(a.body)),
		Header: http.Header{}, Request: r}, nil
}

// placeholderAnswer answers check/filter for the request of s.
func placeholderAnswer(t *testing.T, m *Module, s placeholderSetup) FilterAnswer {
	t.Helper()
	req := s.req
	req.Body = Body{Operation: "read", ResourceType: "doc"}
	if req.Values == nil {
		req.Values = map[string]Resolved{}
	}
	if s.answer == nil {
		return evalFilter(t, m, prepareFilter(t, m), req)
	}
	status, body, err := pipAnswer(*s.answer, "")
	if err != nil {
		t.Fatalf("pipAnswer(%v): %v", *s.answer, err)
	}
	in, err := Project(m, req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	h := &regobuiltins.HTTP{Transport: fixedAnswer{status, body},
		Token: func() (string, error) { return "own", nil }}
	ctx := regobuiltins.WithCalls(h.Context(context.Background()))
	rs, err := prepareFilter(t, m).Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	st, err := ReadStatuses(rs[0].Expressions[0].Value)
	if err != nil {
		t.Fatalf("ReadStatuses: %v", err)
	}
	fa, err := m.Filter(ctx, st, &req)
	if err != nil {
		t.Fatalf("Filter: %v", err)
	}
	return fa
}

// For every source a placeholder of a filter predicate can name, every state
// the table lets the source's producer give, and both effects, an
// unconditional rule whose predicate holds the placeholder answers DENY
// where [noValue] fails the source in a filter, and a text otherwise. The
// specification gives both the sources and the states. A new row fails
// until placeholderProducers can put that source in that state.
// TestNoValueAgreesWithLegacy checks noValue itself.
func TestAPlaceholderDeniesExactlyWhereNoValueFailsItsSource(t *testing.T) {
	tab := table(t)
	for _, src := range placeholderSources(t) {
		dom, ok := tab.Domain(spectables.Kind(src))
		if !ok {
			t.Errorf("the placeholder source %s has no domain in the table", src)
			continue
		}
		kind, ok := placeholderSourceKind[src]
		if !ok {
			t.Errorf("the placeholder source %s has no entry in placeholderSourceKind", src)
			continue
		}
		for _, state := range dom.States {
			if _, unasked := placeholderUnasked[state]; unasked {
				continue
			}
			want := FilterCondition
			if noValue(kind, state, inFilter) == formFail {
				want = FilterDeny
			}
			produce, ok := placeholderProducers[src]
			var setup placeholderSetup
			if ok {
				setup, ok = produce(t, state)
			}
			if !ok {
				t.Errorf("no way to put the placeholder source %s in state %s; add one to placeholderProducers",
					src, state)
				continue
			}
			for _, effect := range []string{"ALLOW", "DENY"} {
				short := strings.TrimPrefix(strings.TrimPrefix(src, "subj."), "pip:")
				t.Run(fmt.Sprintf("%s/%s/%s", short, state, effect), func(t *testing.T) {
					tree, err := placeholderTree(t, effect, setup.name, setup.pips, setup.iterate)
					if err != nil {
						t.Fatalf("the tenant does not load: %v", err)
					}
					m, err := GenerateFilter(tree, tab, DefaultOptions())
					if err != nil {
						t.Fatalf("GenerateFilter: %v", err)
					}
					if fa := placeholderAnswer(t, m, setup); fa.Result != want {
						t.Errorf("${%s} in %s under an unconditional %s rule: %s %v, want %s",
							setup.name, state, effect, fa.Result, fa.Text, want)
					}
				})
			}
		}
	}
}

// Concurrent requests share a plan and a prepared query. Each answer
// must contain only the scopes of its own subject.
func TestConcurrentFiltersKeepTheirOwnSubstitutions(t *testing.T) {
	tree, err := predicateTree(t, "ALLOW", map[string]string{"rsqlPredicate": "c=in=(${subject.scopes})"}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	m, err := GenerateFilter(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	query := prepareFilter(t, m)
	m.ReleaseSource()
	for i := range 16 {
		scope := "read" + strconv.Itoa(i)
		t.Run(scope, func(t *testing.T) {
			t.Parallel()
			setup, _ := subjectAttribute("scopes", `["`+scope+`", "list"]`)(t, spectables.StateValue)
			setup.req.Body = Body{Operation: "read", ResourceType: "doc"}
			got := evalFilter(t, m, query, setup.req)
			want := `c=in=("` + scope + `", "list")`
			if got.Result != FilterCondition || got.Text[policyir.DialectRSQL] != want {
				t.Errorf("filter = %s %q, want %s %q", got.Result, got.Text[policyir.DialectRSQL], FilterCondition, want)
			}
		})
	}
}

func TestAScopesPlaceholderWritesTheScopesOfTheSubject(t *testing.T) {
	setup, _ := subjectAttribute("scopes", `["read", "list"]`)(t, spectables.StateValue)
	for _, tc := range []struct{ effect, want string }{
		{"ALLOW", `c=in=("read", "list")`},
		{"DENY", `c=out=("read", "list")`},
	} {
		fa := predicateAnswer(t, tc.effect, map[string]string{"rsqlPredicate": "c=in=(${subject.scopes})"}, setup)
		if got := fa.Text[policyir.DialectRSQL]; fa.Result != FilterCondition || got != tc.want {
			t.Errorf("filter for %s over subject.scopes = %s %q, want %s %q", tc.effect, fa.Result, got, FilterCondition, tc.want)
		}
	}
}

// predicateAnswer answers check/filter for the request of s under one
// unconditional rule of effect whose predicate fields are preds.
func predicateAnswer(t *testing.T, effect string, preds map[string]string, s placeholderSetup) FilterAnswer {
	t.Helper()
	tree, err := predicateTree(t, effect, preds, s.pips, s.iterate)
	if err != nil {
		t.Fatalf("the tenant does not load: %v", err)
	}
	m, err := GenerateFilter(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	return placeholderAnswer(t, m, s)
}

func TestFillTemplateReplacesOnlyThePlaceholdersOfTheTemplate(t *testing.T) {
	values := map[string]string{"x": "${x}${y}", "y": "v"}
	for _, tc := range []struct{ name, tmpl, want string }{
		{"a value that holds placeholders", "a==${x}", "a==${x}${y}"},
		{"an escaped placeholder", "a==$${x}", "a==${x}"},
		{"an escaped placeholder beside the same placeholder", "a==$${y};b==${y}", "a==${y};b==v"},
		{"a dollar before an escaped placeholder", "a==$$${y}", "a==$${y}"},
		{"empty braces", "a==${}", "a==${}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			for _, p := range policyir.PredicateParts(tc.tmpl) {
				got += p.Literal + values[p.Placeholder]
			}
			if got != tc.want {
				t.Errorf("PredicateParts(%q), filled = %q, want %q", tc.tmpl, got, tc.want)
			}
		})
	}
}

// A value a source returns goes into the text as the source returned it, even
// where it holds placeholders the request could resolve.
func TestAPlaceholderValueIsWrittenAsTheSourceReturnedIt(t *testing.T) {
	header := strings.Repeat("${subject.h}", 300)
	headerPIP := func(value string) placeholderSetup {
		return placeholderSetup{name: "subject.h", req: Request{Headers: map[string]string{"x-t": value}},
			pips: `{"name": "subject.h", "pipType": "HEADER", "header": "X-T"}`}
	}
	answer := asPIPList(resolved(t, "VALUE", `["${subject.id}", "q"]`))
	general := placeholderSetup{name: "subject.g", answer: &answer,
		pips: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes": {}}`,
		req:  Request{Values: map[string]Resolved{specKey("subj", "id"): {State: spectables.StateValue, Value: "u1"}}}}
	for _, tc := range []struct {
		name  string
		setup placeholderSetup
		want  string
	}{
		{"a header that repeats its own placeholder", headerPIP(header), `c=in=("` + header + `")`},
		{"a header that names the resource type", headerPIP("${resourceType}"), `c=in=("${resourceType}")`},
		{"a GENERAL PIP answer that names the subject id", general, `c=in=("${subject.id}", "q")`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fa := predicateAnswer(t, "ALLOW", map[string]string{"rsqlPredicate": "c=in=(${" + tc.setup.name + "})"},
				tc.setup)
			if got := fa.Text[policyir.DialectRSQL]; fa.Result != FilterCondition || got != tc.want {
				t.Errorf("rsql text = %s %q, want %s %q", fa.Result, got, FilterCondition, tc.want)
			}
		})
	}
}

func TestAListItemIsWrittenAsItsJavaText(t *testing.T) {
	// a body of one number or boolean reads as SINGLE_ODD
	general := func(body string) placeholderSetup {
		answer := resolved(t, "SINGLE_ODD", body)
		return placeholderSetup{name: "subject.g", answer: &answer,
			pips: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes": {}}`}
	}
	listAnswer := func(body string) placeholderSetup {
		answer := asPIPList(resolved(t, "VALUE", body))
		return placeholderSetup{name: "subject.g", answer: &answer,
			pips: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes": {}}`}
	}
	// the answer holds one value, a list
	oneList := func(body string) placeholderSetup {
		answer := resolved(t, "VALUE", body)
		return placeholderSetup{name: "subject.g", answer: &answer,
			pips: `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g", "requestAttributes": {}}`}
	}
	scope := func(v jsonvalue.Value) placeholderSetup {
		return placeholderSetup{name: "subject.permissionScope.k", iterate: true, req: Request{Scope: &Scope{
			Passes: []map[string]Resolved{{}}, grants: []map[string][]jsonvalue.Value{{"k": {v}}}}}}
	}
	for _, tc := range []struct {
		name  string
		setup placeholderSetup
		want  string
	}{
		{"an exponent of a GENERAL PIP answer", general(`[1e3]`), `c=in=("1000.0")`},
		{"a fraction of a GENERAL PIP answer that ends in zero", general(`[5.0]`), `c=in=("5.0")`},
		{"a fraction of a GENERAL PIP answer with a trailing zero after a digit", general(`[5.50]`), `c=in=("5.5")`},
		{"a small exponent of a GENERAL PIP answer", general(`[1e-5]`), `c=in=("1.0E-5")`},
		{"an integer of a GENERAL PIP answer", general(`[5]`), `c=in=("5")`},
		{"a boolean of a GENERAL PIP answer", general(`[true]`), `c=in=("true")`},
		{"a fraction of a permission scope grant", scope(jsonvalue.Number("2.0")), `c=in=("2.0")`},
		{"a null of a GENERAL PIP answer", listAnswer(`["a", null]`), `c=in=("None", "a")`},
		{"a repeated item of the one list of a GENERAL PIP answer", oneList(`["a", "b", "a"]`), `c=in=("a", "b")`},
		{"a null of a permission scope grant", scope(nil), `c=in=("None")`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fa := predicateAnswer(t, "ALLOW", map[string]string{"rsqlPredicate": "c=in=(${" + tc.setup.name + "})"},
				tc.setup)
			if got := fa.Text[policyir.DialectRSQL]; fa.Result != FilterCondition || got != tc.want {
				t.Errorf("rsql text = %s %q, want %s %q", fa.Result, got, FilterCondition, tc.want)
			}
		})
	}
}

// $${x} in a template is the text ${x} in every dialect, ${resourceType} of
// QueryDSL included, and in the negation a DENY rule writes.
func TestAnEscapedPlaceholderIsItsTextInThePredicateAndItsNegation(t *testing.T) {
	bob := placeholderSetup{req: Request{Values: map[string]Resolved{
		specKey("subj", "name"): {State: spectables.StateValue, Value: "bob"}}}}
	for _, tc := range []struct {
		name, effect string
		preds        map[string]string
		want         map[policyir.Dialect]string
	}{
		{"beside the same placeholder", "DENY", map[string]string{
			"rsqlPredicate":    "a==$${subject.name};b==${subject.name}",
			"mongodbPredicate": `"a": {"$eq": "$${subject.name}"}, "b": {"$eq": "${subject.name}"}`},
			map[policyir.Dialect]string{policyir.DialectRSQL: "a!=${subject.name},b!=bob",
				policyir.DialectMongoDB: `{ "$nor": [ { "a": {"$eq": "${subject.name}"}, "b": {"$eq": "bob"} } ] }`}},
		{"alone", "DENY", map[string]string{
			"rsqlPredicate":    "a==$${subject.name}",
			"mongodbPredicate": `"a": {"$eq": "$${subject.name}"}`},
			map[policyir.Dialect]string{policyir.DialectRSQL: "a!=${subject.name}",
				policyir.DialectMongoDB: `{ "a": {"$ne": "${subject.name}"} }`}},
		{"of the resource type in QueryDSL", "ALLOW", map[string]string{
			"predicate": `a.eq("$${resourceType}").and(b.eq("${resourceType}"))`},
			map[policyir.Dialect]string{
				policyir.DialectQueryDSL: `a.eq("${resourceType}").and(b.eq("doc"))`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fa := predicateAnswer(t, tc.effect, tc.preds, bob)
			for d, want := range tc.want {
				if got := fa.Text[d]; got != want {
					t.Errorf("%s text = %q, want %q", d, got, want)
				}
			}
		})
	}
}

// A customPredicate parameter that names a source reads it through the same
// states as a placeholder: roles in ERROR fail the filter, roles in VALUE go
// in as their list.
func TestACustomParameterFailsTheFilterWhereItsSourceIsInError(t *testing.T) {
	for _, tc := range []struct {
		name    string
		roles   Resolved
		want    jsonvalue.Value
		wantErr error
	}{
		{"roles in ERROR", Resolved{State: spectables.StateError}, nil, errDenyAll},
		{"roles in VALUE", Resolved{State: spectables.StateValue, Value: []jsonvalue.Value{"r"}},
			[]jsonvalue.Value{"r"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &substituter{m: &Module{}, req: &Request{Values: map[string]Resolved{specKey("subj", "roles"): tc.roles}}}
			got, err := s.param("subject.roles", -1)
			if !errors.Is(err, tc.wantErr) || !reflect.DeepEqual(got, tc.want) {
				t.Errorf(`param("subject.roles") = %v, %v, want %v, %v`, got, err, tc.want, tc.wantErr)
			}
		})
	}
}

// The values of a permission scope key go into a predicate once each, the
// number 1 apart from the string "1", and 5 and 5.0 as one, in the order the
// grant lists them: neither sorted nor in the order of a java.util.HashSet,
// which puts r2 before r1.
func TestAPermissionScopeKeyWritesItsValuesInTheOrderOfTheGrant(t *testing.T) {
	scope := func(vals ...jsonvalue.Value) placeholderSetup {
		return placeholderSetup{name: "subject.permissionScope.k", iterate: true, req: Request{Scope: &Scope{
			Passes: []map[string]Resolved{{}}, grants: []map[string][]jsonvalue.Value{{"k": vals}}}}}
	}
	for _, tc := range []struct {
		name        string
		setup       placeholderSetup
		rsql, mongo string
	}{
		{"two values", scope("r1", "r2"), `c=in=("r1", "r2")`, `{ {"c": {"$in": [ "r1", "r2" ]}} }`},
		{"two values the grant lists in the other order", scope("r2", "r1"), `c=in=("r2", "r1")`,
			`{ {"c": {"$in": [ "r2", "r1" ]}} }`},
		{"three values out of text order", scope("r1", "q", "r2"),
			`c=in=("r1", "q", "r2")`, `{ {"c": {"$in": [ "r1", "q", "r2" ]}} }`},
		{"a number and a string of the same text", scope(jsonvalue.Number("1"), "1"),
			`c=in=("1", "1")`, `{ {"c": {"$in": [ "1", "1" ]}} }`},
		{"a value the grant repeats", scope("r1", "r1", jsonvalue.Number("5"), jsonvalue.Number("5.0")),
			`c=in=("r1", "5")`, `{ {"c": {"$in": [ "r1", "5" ]}} }`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fa := predicateAnswer(t, "ALLOW", map[string]string{"rsqlPredicate": "c=in=(${" + tc.setup.name + "})"},
				tc.setup)
			if got := fa.Text[policyir.DialectRSQL]; fa.Result != FilterCondition || got != tc.rsql {
				t.Errorf("rsql text = %s %q, want %s %q", fa.Result, got, FilterCondition, tc.rsql)
			}
			fa = predicateAnswer(t, "ALLOW", map[string]string{"mongodbPredicate": `{"c": {"$in": ${` + tc.setup.name +
				`}}}`}, tc.setup)
			if got := fa.Text[policyir.DialectMongoDB]; got != tc.mongo {
				t.Errorf("mongodb text = %q, want %q", got, tc.mongo)
			}
		})
	}
}

// ${subject.permissions} writes the permissions in the order the MAPPING PIP
// gives them, neither sorted nor in the order of a java.util.HashSet.
func TestThePermissionsAreWrittenInTheOrderOfTheMapping(t *testing.T) {
	for _, tc := range []struct {
		name, granted, want string
	}{
		{"fourteen names",
			`["read", "write", "delete", "list", "export", "import", "approve", "reject", "archive", "restore", "share", "audit", "admin", "view"]`,
			`c=in=("read", "write", "delete", "list", "export", "import", "approve", "reject", "archive", "restore", "share", "audit", "admin", "view")`},
		{"two names", `["r1", "r2"]`, `c=in=("r1", "r2")`},
		{"two names in the other order", `["r2", "r1"]`, `c=in=("r2", "r1")`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := roles(`["admin"]`)
			req := Request{Claims: mustDecode(t, claims).(*jsonvalue.Object)}
			SubjectOf(req.Claims, false, DefaultSubjectRules).Apply(&req)
			setup := placeholderSetup{name: "subject.permissions", req: req,
				pips: mapping(`{"subject.roles": {"admin": `+tc.granted+`}}`, `null`)}
			fa := predicateAnswer(t, "ALLOW", map[string]string{"rsqlPredicate": "c=in=(${subject.permissions})"}, setup)
			if got := fa.Text[policyir.DialectRSQL]; fa.Result != FilterCondition || got != tc.want {
				t.Errorf("rsql text = %s %q, want %s %q", fa.Result, got, FilterCondition, tc.want)
			}
		})
	}
}

// A pass of an iterate evaluates the policies and the nested sets of its
// set, each nested set with its own rules: a policy that allows a==1 and
// nested sets that allow b==2 and c==3 allow the rows of all three.
func TestAnIterateOverASetWithNestedSetsReadsEachSetsOwnRules(t *testing.T) {
	rule := func(id, predicate string) string {
		return `{"ruleId": "` + id + `", "target": "true", "effect": "ALLOW", "tenantId": "t1", "rsqlPredicate": "` +
			predicate + `"}`
	}
	policy := func(id, predicate string) string {
		return `{"policyId": "` + id + `", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"rules": [` + rule("r"+id, predicate) + `]}`
	}
	nested := func(id, predicate string) string {
		return `{"policySetId": "` + id + `", "name": "` + id + `", "status": "ACTIVE", "target": "true",
			"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [` + policy("p"+id, predicate) + `]}`
	}
	for _, tc := range []struct{ name, sets, want string }{
		{"a policy and a nested set", nested("n1", "b==2"), `(a==1),(b==2)`},
		{"a policy and two nested sets", nested("n1", "b==2") + ", " + nested("n2", "c==3"), `(a==1),(b==2),(c==3)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sets := `{"policySets": [{"policySetId": "s1", "name": "s1", "status": "ACTIVE",
				"target": "resourceType == 'doc'", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
				"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"},
				"policies": [` + policy("p1", "a==1") + `], "policySets": [` + tc.sets + `]}]}`
			exp, err := policyir.FromRegular([]byte(sets), []byte(`{"pips": []}`))
			if err != nil {
				t.Fatalf("FromRegular: %v", err)
			}
			tree, ok := exp.Trees["t1"]
			if !ok {
				t.Fatalf("FromRegular: no tree of t1; failed %v, dropped %v", exp.Failed, exp.Dropped)
			}
			m, err := GenerateFilter(tree, table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("GenerateFilter: %v", err)
			}
			fa := placeholderAnswer(t, m, placeholderSetup{iterate: true, req: Request{Scope: &Scope{
				Passes: []map[string]Resolved{{}}, grants: []map[string][]jsonvalue.Value{{"k": {"v"}}}}}})
			if got := fa.Text[policyir.DialectRSQL]; fa.Result != FilterCondition || got != tc.want {
				t.Errorf("rsql text = %s %q, want %s %q", fa.Result, got, FilterCondition, tc.want)
			}
		})
	}
}

// A permission scope key that the grant of a pass does not hold gives the
// placeholder no value, and the filter is DENY; a key the grant holds with no
// value gives an empty list, and the rule writes its predicate.
func TestAPermissionScopeKeyMissingFromThePassDeniesTheFilter(t *testing.T) {
	scope := func(grant map[string][]jsonvalue.Value) placeholderSetup {
		return placeholderSetup{name: "subject.permissionScope.k", iterate: true, req: Request{Scope: &Scope{
			Passes: []map[string]Resolved{{}}, grants: []map[string][]jsonvalue.Value{grant}}}}
	}
	for _, tc := range []struct {
		name  string
		setup placeholderSetup
		want  string
	}{
		{"a grant without the key", scope(map[string][]jsonvalue.Value{"other": {"v"}}), FilterDeny},
		{"a grant with the key and no value", scope(map[string][]jsonvalue.Value{"k": {}}), FilterCondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fa := predicateAnswer(t, "ALLOW", map[string]string{"rsqlPredicate": "c=in=(${subject.permissionScope.k})"},
				tc.setup)
			if fa.Result != tc.want {
				t.Errorf("check/filter(read) = %s, want %s", filterText(fa, policyir.DialectRSQL), tc.want)
			}
		})
	}
}

// A placeholder of a GENERAL PIP the agent does not call renders by the state
// of the call: a PIP without a url keeps the placeholder, as a null body does;
// an anonymous request, for which no remote PIP is called, and a url the agent
// cannot build deny the filter.
func TestAPlaceholderOfAGeneralPIPTheAgentDoesNotCallRendersByTheStateOfTheCall(t *testing.T) {
	preds := map[string]string{"sqlPredicate": "c IN (${subject.g})", "rsqlPredicate": "c=in=(${subject.g})"}
	for _, tc := range []struct {
		name, url       string
		anonymous       bool
		want, sql, rsql string
	}{
		{"an anonymous request", `"url": "http://g", `, true, FilterDeny, ``, ``},
		{"a PIP without a url", ``, false, FilterCondition, `c IN (${subject.g})`, `c=in=(${subject.g})`},
		{"a url over the resource", `"url": "http://g/${resource.a}", `, false, FilterDeny, ``, ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := predicateAnswer(t, "ALLOW", preds, placeholderSetup{
				pips: `{"name": "subject.g", "pipType": "GENERAL", ` + tc.url + `"requestAttributes": {}}`,
				req:  Request{Anonymous: tc.anonymous}})
			if got.Result != tc.want || got.Text[policyir.DialectSQL] != tc.sql ||
				got.Text[policyir.DialectRSQL] != tc.rsql {
				t.Errorf("check/filter(read) = %s sql %q rsql %q, want %s sql %q rsql %q", got.Result,
					got.Text[policyir.DialectSQL], got.Text[policyir.DialectRSQL], tc.want, tc.sql, tc.rsql)
			}
		})
	}
}

// warnings is a regobuiltins.Logger that keeps the warnings it gets.
type warnings []string

func (w *warnings) Infof(string, ...any) {}

func (w *warnings) Warnf(format string, args ...any) { *w = append(*w, fmt.Sprintf(format, args...)) }

// A GENERAL PIP read only through a placeholder of a filter predicate, whose
// url the agent refuses for the value of ${subject.id}, denies the filter,
// is named as a failed source, and writes the warning the check path writes;
// a value the url takes makes the call.
func TestAFilterPlaceholderOverARefusedURLNotesTheRefusal(t *testing.T) {
	preds := map[string]string{"rsqlPredicate": "c=in=(${subject.g})"}
	tree, err := predicateTree(t, "ALLOW", preds,
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g/u/${subject.id}", "requestAttributes": {}}`,
		false)
	if err != nil {
		t.Fatalf("the tenant does not load: %v", err)
	}
	m, err := GenerateFilter(tree, table(t), DefaultOptions())
	if err != nil {
		t.Fatalf("GenerateFilter: %v", err)
	}
	for _, tc := range []struct {
		id, want string
		failed   []string
		warned   int
	}{
		{`"bad?"`, FilterDeny, []string{"subject.g"}, 1},
		{`"u1"`, FilterCondition, nil, 0},
	} {
		t.Run(tc.id, func(t *testing.T) {
			var log warnings
			req := Request{Values: subjectValues(t, tc.id), Body: Body{Operation: "read", ResourceType: "doc"}}
			status, body, err := pipAnswer(resolved(t, "VALUE", `"x"`), "")
			if err != nil {
				t.Fatalf("pipAnswer: %v", err)
			}
			h := &regobuiltins.HTTP{Transport: fixedAnswer{status, body},
				Token: func() (string, error) { return "own", nil }, Log: regobuiltins.NewPIPLog(&log)}
			ctx := regobuiltins.WithCalls(h.Context(context.Background()))
			in, err := Project(m, req)
			if err != nil {
				t.Fatalf("Project: %v", err)
			}
			rs, err := prepareFilter(t, m).Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
			if err != nil {
				t.Fatalf("Eval: %v", err)
			}
			st, err := ReadStatuses(rs[0].Expressions[0].Value)
			if err != nil {
				t.Fatalf("ReadStatuses: %v", err)
			}
			fa, err := m.Filter(ctx, st, &req)
			if err != nil {
				t.Fatalf("Filter: %v", err)
			}
			if fa.Result != tc.want {
				t.Errorf("check/filter with ${subject.id} = %s: %s, want %s", tc.id, fa.Result, tc.want)
			}
			if got := regobuiltins.FailedPIPs(ctx); !slices.Equal(got, tc.failed) {
				t.Errorf("FailedPIPs with ${subject.id} = %s: %q, want %q", tc.id, got, tc.failed)
			}
			if len(log) != tc.warned {
				t.Errorf("warnings with ${subject.id} = %s: %q, want %d", tc.id, log, tc.warned)
			}
		})
	}
}

// An anonymous request calls no GENERAL or FILTERED PIP, and a filter whose
// predicate reads one answers DENY (ADR-0099 R6). Each case also asks the
// same tenant for a subject the PIP answers for, and that answer differs from
// DENY, so the denial comes from the anonymous request alone. A DENY rule
// under DENY_UNLESS_PERMIT denies every request whatever its predicate gives,
// so it has no case.
func TestAnAnonymousRequestDeniesAFilterThatReadsARemotePIP(t *testing.T) {
	answer := resolved(t, "VALUE", `["x", "y"]`)
	for _, kind := range []string{"GENERAL", "FILTERED"} {
		for _, tc := range []struct{ effect, alg, user string }{
			{"ALLOW", "DENY_UNLESS_PERMIT", FilterCondition},
			{"ALLOW", "PERMIT_UNLESS_DENY", FilterAllow},
			{"DENY", "PERMIT_UNLESS_DENY", FilterCondition},
		} {
			t.Run(kind+"/"+tc.effect+"/"+tc.alg, func(t *testing.T) {
				rule := `{"ruleId": "r1", "target": "true", "effect": "` + tc.effect + `", "tenantId": "t1",
					"sqlPredicate": "c IN (${subject.g})", "rsqlPredicate": "c=in=(${subject.g})"}`
				sets := fmt.Sprintf(`{"policySets": [{"policySetId": "s1", "name": "s1", "status": "ACTIVE",
					"target": "resourceType == 'doc'", "combiningAlgorithm": %[1]q, "tenantId": "t1",
					"policies": [{"policyId": "p1", "target": "true", "combiningAlgorithm": %[1]q,
					"tenantId": "t1", "rules": [%[2]s]}]}]}`, tc.alg, rule)
				pips := `{"pips": [{"tenantId": "t1", "name": "subject.g", "pipType": "` + kind +
					`", "url": "http://g", "requestAttributes": {}}]}`
				exp, err := policyir.FromRegular([]byte(sets), []byte(pips))
				if err != nil {
					t.Fatalf("FromRegular: %v", err)
				}
				m, err := GenerateFilter(exp.Trees["t1"], table(t), DefaultOptions())
				if err != nil {
					t.Fatalf("GenerateFilter: %v", err)
				}
				anon := placeholderAnswer(t, m, placeholderSetup{req: Request{Anonymous: true}, answer: &answer})
				if anon.Result != FilterDeny {
					t.Errorf("anonymous check/filter(read) = %s %v, want %s", anon.Result, anon.Text, FilterDeny)
				}
				user := placeholderAnswer(t, m, placeholderSetup{req: Request{Values: subjectValues(t, `"u1"`)},
					answer: &answer})
				if user.Result != tc.user {
					t.Errorf("check/filter(read) of user u1 = %s %v, want %s", user.Result, user.Text, tc.user)
				}
			})
		}
	}
}

// A token without sub, or with sub null, leaves subject.id without a value,
// and one without preferred_username, or with it null, leaves subject.name
// without one; check/filter then answers DENY wherever a predicate or a
// customPredicate parameter reads that member (ADR-0099 R6), under an ALLOW
// rule and under a DENY rule alike. A token that holds both claims writes
// them into the text.
func TestASubjectMemberWithoutAValueDeniesTheFilter(t *testing.T) {
	const sets = `{"policySetId": "s1", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": %[1]q, "tenantId": "t1", "policies": [{"policyId": "p1",
		"target": "true", "combiningAlgorithm": %[1]q, "tenantId": "t1",
		"rules": [{"ruleId": "r1", "target": "true", "effect": %[2]q, "tenantId": "t1", %[3]s}]}]}`
	both := mustDecode(t, `{"sub": "u1", "preferred_username": "n1"}`).(*jsonvalue.Object)
	// claims that leave the member without a value, keyed by member and by
	// how the claim is missing
	without := map[string]map[string]string{
		"id": {"without the claim": `{"preferred_username": "n1"}`,
			"with the claim null": `{"sub": null, "preferred_username": "n1"}`},
		"name": {"without the claim": `{"sub": "u1"}`,
			"with the claim null": `{"sub": "u1", "preferred_username": null}`},
	}
	for _, member := range []string{"id", "name"} {
		preds := map[string]string{
			"predicate":       `"rsqlPredicate": "owner==${subject.` + member + `}"`,
			"customPredicate": `"customPredicate": {"predicate": "own", "params": {"o": "subject.` + member + `"}}`,
		}
		for _, form := range []string{"predicate", "customPredicate"} {
			for _, tc := range []struct{ alg, effect string }{
				{"DENY_UNLESS_PERMIT", "ALLOW"}, {"PERMIT_UNLESS_DENY", "DENY"},
			} {
				t.Run(member+"/"+form+"/"+tc.effect, func(t *testing.T) {
					tree := fmt.Sprintf(sets, tc.alg, tc.effect, preds[form])
					for _, how := range []string{"without the claim", "with the claim null"} {
						claims := without[member][how]
						none := SubjectOf(mustDecode(t, claims).(*jsonvalue.Object), false, DefaultSubjectRules)
						if got := filterOfRead(t, tree, none.Values); got.Result != FilterDeny {
							custom := ""
							if got.Custom != nil {
								custom = jsonvalue.Encode(got.Custom)
							}
							t.Errorf("check/filter(read) %s %s = %s %v %s, want DENY", how, claims, got.Result,
								got.Text, custom)
						}
					}
					got := filterOfRead(t, tree, SubjectOf(both, false, DefaultSubjectRules).Values)
					text := got.Text[policyir.DialectRSQL]
					if got.Custom != nil {
						text += jsonvalue.Encode(got.Custom)
					}
					if want := map[string]string{"id": "u1", "name": "n1"}[member]; got.Result != FilterCondition ||
						!strings.Contains(text, want) {
						t.Errorf("check/filter(read) with sub and preferred_username = %s %q, want %s with %q",
							got.Result, text, FilterCondition, want)
					}
				})
			}
		}
	}
}

// A GENERAL PIP whose call fails denies the filter wherever a later node
// reads it again. The first read, under a target over the resource, leaves
// the failed call in the cache of the filter, and the second, under a target
// that holds, reads the failure from there. Reading the PIP under a target
// that holds alone denies the filter too.
func TestAFailedGeneralPIPDeniesTheFilterWhenAnotherNodeReadsItAgain(t *testing.T) {
	const sets = `{"policySetId": "s1", "status": "ACTIVE", "target": "resourceType == 'doc'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [%s
		{"policyId": "p2", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"rules": [{"ruleId": "r2", "target": "true", "effect": "ALLOW", "tenantId": "t1",
				"rsqlPredicate": "a==${subject.h}"}]}]}`
	const overResource = `{"policyId": "p1", "target": "resource.c == 'q'", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
		"tenantId": "t1", "rules": [{"ruleId": "r1", "target": "true", "effect": "DENY", "tenantId": "t1",
			"rsqlPredicate": "b==${subject.h}"}]},`
	for _, tc := range []struct{ name, first string }{
		{"read first under a target over the resource", overResource},
		{"read only under a target that holds", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := filterOfRead(t, fmt.Sprintf(sets, tc.first), subjectValues(t, `"u1"`))
			if got.Result != FilterDeny {
				t.Errorf("check/filter(read) with every call of subject.h failing = %s %v, want DENY", got.Result,
					got.Text)
			}
		})
	}
}
