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
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/topdown"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// inappSources answers the calls of the sources that inappPIPs declares and
// counts them by URI.
type inappSources struct {
	mu    sync.Mutex
	calls map[string]int
	// entitled is the body of the entitlements answer.
	entitled string
	// answer is the body of the answer of a PIP.
	answer string
	// scope is the values of the key k in the first pass of the scope.
	scope string
}

func (s *inappSources) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		n += c
	}
	return n
}

func (s *inappSources) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.calls[r.URL.RequestURI()]++
	s.mu.Unlock()
	status, body := http.StatusOK, s.answer
	switch {
	case r.URL.Path == "/bad":
		status, body = http.StatusInternalServerError, ""
	case strings.Contains(r.URL.Path, "permission-scope"):
		body = `{"permissionScope": [{"policies": [{"scopeItems": [{"key": "k", "values": ` + cmp.Or(s.scope, `[{"id": "v1"}]`) + `}]}]},
			{"policies": [{"scopeItems": [{"key": "k", "values": [{"id": "v2"}]}]}]}]}`
	case strings.Contains(r.URL.Path, "entitlements"):
		body = s.entitled
	case strings.HasPrefix(r.URL.Path, "/own/"):
		// sources whose bodies are equal share one record
		body = strings.Replace(body, "[", fmt.Sprintf("[%q,", r.URL.Path), 1)
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)),
		Header: http.Header{}, Request: r}, nil
}

// inappPIPs declares one source of each [policyir.PIPType] a policy may name,
// two more GENERAL ones, and subject.bad, whose call fails.
const inappPIPs = `{"pips": [
	{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "httpMethod": "GET", "url": "http://s/g"},
	{"tenantId": "t1", "name": "subject.h", "pipType": "GENERAL", "httpMethod": "GET", "url": "http://s/h"},
	{"tenantId": "t1", "name": "subject.bad", "pipType": "GENERAL", "httpMethod": "GET", "url": "http://s/bad"},
	{"tenantId": "t1", "name": "subject.f", "pipType": "FILTERED", "url": "http://s/f/${resource.id}"},
	{"tenantId": "t1", "name": "subject.tok", "pipType": "TOKEN", "claim": "c"},
	{"tenantId": "t1", "name": "subject.hdr", "pipType": "HEADER", "header": "X-H"},
	{"tenantId": "t1", "name": "subject.map", "pipType": "MAPPING", "customMapping": {"subject.id": {"u1": ["p1", "p2"]}}},
	{"tenantId": "t1", "name": "subject.permissions", "pipType": "MAPPING",
		"customMapping": {"subject.id": {"u1": ["p1", "p2"]}}},
	{"tenantId": "t1", "name": "subject.permissionScope", "pipType": "PERMISSION_SCOPE", "url": "http://s"}]}`

// inappWork counts the expressions OPA evaluates: all of them, those that
// read a member of the input other than the type and the operation, and those
// that go over the passes of an iterate. A selection by the type and the
// operation alone is in the first count only.
type inappWork struct{ all, reads, passes int }

func (*inappWork) Enabled() bool               { return true }
func (*inappWork) Config() topdown.TraceConfig { return topdown.TraceConfig{} }

func (w *inappWork) TraceEvent(e topdown.Event) {
	x, ok := e.Node.(*ast.Expr)
	if !ok || e.Op != topdown.EvalOp && e.Op != topdown.RedoOp {
		return
	}
	w.all++
	reads, passes := false, false
	ast.WalkRefs(x, func(r ast.Ref) bool {
		if len(r) < 2 || !r[0].Equal(ast.InputRootDocument) {
			return false
		}
		passes = passes || r[1].Equal(strTerm(memberScopePasses))
		reads = reads || len(r) == 2 || !inappKeyOperand(r[2])
		return false
	})
	if reads {
		w.reads++
	}
	if passes {
		w.passes++
	}
}

func inappKeyOperand(t *ast.Term) bool {
	return t.Equal(strTerm("operation")) || t.Equal(strTerm("resourceType"))
}

// inappSeen is what a request made the agent answer and do.
type inappSeen struct {
	answers  []string
	calls    map[string]int
	prepared []map[string]string // the members of the input of each item, by member and operand
	inAllow  int                 // the calls before maybe is evaluated
	budget   int                 // the bytes left of the memory for the answers of sources
	statuses int                 // the statuses the module of a filter answers
	work     inappWork
}

// inappInput is the input in by member and operand. It leaves out the fields of
// the type and the operation by which a policy does not apply, and keeps those
// as long as the text, its segments. It leaves out the mark that the items
// share the passes, which a module has or has not whatever the request.
func inappInput(in *Input) map[string]string {
	out := map[string]string{}
	withListTexts(in, in.Value()).(ast.Object).Foreach(func(k, v *ast.Term) {
		member := string(k.Value.(ast.String))
		o, ok := v.Value.(ast.Object)
		switch {
		case member == memberSharedPasses:
		case !ok:
			out[member] = v.String()
		default:
			o.Foreach(func(operand, v *ast.Term) {
				if !inappKeyOperand(operand) || strings.HasPrefix(member, "segment") {
					out[member+"["+operand.String()+"]"] = v.String()
				}
			})
		}
	})
	return out
}

// inappModule holds the modules of one policy set, generating the filter
// module and preparing queries on first use.
type inappModule struct {
	check   *Module
	noIndex bool
	lazy    *inappLazy
}

type inappLazy struct {
	tree      *policyir.Tree
	sets      []string
	opt       Options
	check     *Module
	filterO   sync.Once
	filter    *Module
	filterErr error
	allowO    sync.Once
	allow     rego.PreparedEvalQuery
	allowErr  error
	maybeO    sync.Once
	maybe     rego.PreparedEvalQuery
	maybeErr  error
	statusO   sync.Once
	status    rego.PreparedEvalQuery
	statusErr error
	sharedO   sync.Once
	shared    *rego.PreparedEvalQuery
}

func inappPrepare(query, text string) (rego.PreparedEvalQuery, error) {
	return rego.New(append([]func(*rego.Rego){rego.Query(query), rego.Module("gen.rego", text)},
		Builtins()...)...).PrepareForEval(context.Background())
}

func (m *inappModule) filterModule(t *testing.T) *Module {
	t.Helper()
	m.lazy.filterO.Do(func() {
		m.lazy.filter, m.lazy.filterErr = GenerateFilter(m.lazy.tree, table(t), m.lazy.opt)
	})
	if m.lazy.filterErr != nil {
		t.Fatalf("Generate: %v\n%s", m.lazy.filterErr, strings.Join(m.lazy.sets, "\n"))
	}
	if m.noIndex {
		f := *m.lazy.filter
		f.index = nil
		return &f
	}
	return m.lazy.filter
}

func (m *inappModule) allowQuery(t *testing.T) rego.PreparedEvalQuery {
	t.Helper()
	m.lazy.allowO.Do(func() {
		m.lazy.allow, m.lazy.allowErr = inappPrepare("data."+m.lazy.opt.Package+".allow", m.lazy.check.Text)
	})
	if m.lazy.allowErr != nil {
		t.Fatalf("PrepareForEval(data.%s.allow): %v", m.lazy.opt.Package, m.lazy.allowErr)
	}
	return m.lazy.allow
}

func (m *inappModule) maybeQuery(t *testing.T) rego.PreparedEvalQuery {
	t.Helper()
	m.lazy.maybeO.Do(func() {
		m.lazy.maybe, m.lazy.maybeErr = inappPrepare("data."+m.lazy.opt.Package+"_decision.maybe", m.lazy.check.DecisionText)
	})
	if m.lazy.maybeErr != nil {
		t.Fatalf("PrepareForEval(data.%s_decision.maybe): %v", m.lazy.opt.Package, m.lazy.maybeErr)
	}
	return m.lazy.maybe
}

func (m *inappModule) statusQuery(t *testing.T) rego.PreparedEvalQuery {
	t.Helper()
	f := m.filterModule(t)
	m.lazy.statusO.Do(func() {
		m.lazy.status, m.lazy.statusErr = inappPrepare(FilterQuery(m.lazy.opt.Package), f.Text)
	})
	if m.lazy.statusErr != nil {
		t.Fatalf("PrepareForEval(%s): %v", FilterQuery(m.lazy.opt.Package), m.lazy.statusErr)
	}
	return m.lazy.status
}

func (m *inappModule) sharedQuery(t *testing.T) *rego.PreparedEvalQuery {
	t.Helper()
	m.lazy.sharedO.Do(func() {
		m.lazy.shared = prepareSharedPasses(t, m.lazy.check)
	})
	return m.lazy.shared
}

func (m *inappModule) setAllow(q rego.PreparedEvalQuery) {
	m.lazy.allowO.Do(func() { m.lazy.allow = q })
}

func (m *inappModule) setStatus(q rego.PreparedEvalQuery) {
	m.lazy.statusO.Do(func() { m.lazy.status = q })
}

func (m *inappModule) withoutIndex() *inappModule {
	check := *m.check
	check.index = nil
	return &inappModule{check: &check, noIndex: true, lazy: m.lazy}
}

func inappLoad(t *testing.T, sets []string) *inappModule {
	t.Helper()
	return inappLoadWith(t, inappPIPs, sets)
}

func inappLoadWith(t *testing.T, pips string, sets []string) *inappModule {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(sets, ",\n")+`]}`), []byte(pips))
	if err != nil {
		t.Fatalf("FromRegular: %v\n%s", err, strings.Join(sets, "\n"))
	}
	tree := exp.Trees["t1"]
	if tree == nil {
		t.Fatalf("no tree: %v\n%s", exp.Failed["t1"], strings.Join(sets, "\n"))
	}
	opt := agentOptions()
	check, err := Generate(tree, table(t), opt)
	if err != nil {
		t.Fatalf("Generate: %v\n%s", err, strings.Join(sets, "\n"))
	}
	return &inappModule{check: check, lazy: &inappLazy{tree: tree, sets: sets, opt: opt, check: check}}
}

// inappRequest is a request for the items; a check asks for the first item
// alone, and a filter for the type and the operation of the first item.
type inappRequest struct {
	claims   string
	items    []Body
	entitled string // the entitlements answer, and "" for one with no entitlement
	answer   string // the answer of each PIP, and "" for ["x"]
	scope    string // the values of k in the first pass, and "" for one value
	mayFail  bool   // an evaluation that fails is an answer, not a failure of the test
}

func inappItem(t *testing.T, operation, resource string) Body {
	t.Helper()
	return Body{Operation: operation, ResourceType: "doc", HasResource: true, Resource: mustDecode(t, resource)}
}

// The kinds of a request. A filter has its own module, and the others share
// one. inappOperations asks for the operations of all the items on the resource
// of the first one.
const (
	inappCheck      = "check"
	inappBulk       = "bulk"
	inappOperations = "bulk operations"
	inappFilter     = "filter"
)

var inappModes = []string{inappCheck, inappBulk, inappOperations, inappFilter}

// answer answers r in the steps of the agent: the reads are selected, the
// subject is resolved, the input is projected, and maybe is evaluated only
// for a denial.
func (m *inappModule) answer(t *testing.T, mode string, r inappRequest) inappSeen {
	t.Helper()
	mod, items := m.check, r.items
	switch mode {
	case inappCheck:
		items = items[:1]
	case inappFilter:
		mod, items = m.filterModule(t), []Body{{Operation: items[0].Operation, ResourceType: items[0].ResourceType}}
	}
	entries := entriesOf(items...)
	if mode == inappOperations {
		for _, e := range entries[1:] {
			if !slices.ContainsFunc(entries[0].Ops, func(k *Key) bool { return k.value == e.Ops[0].value }) {
				entries[0].Ops = append(entries[0].Ops, e.Ops[0])
			}
		}
		entries = entries[:1]
	}
	src := &inappSources{calls: map[string]int{}, entitled: cmp.Or(r.entitled, `{"entitlements": []}`),
		answer: cmp.Or(r.answer, `["x"]`), scope: r.scope}
	ctx := regobuiltins.WithCalls((&regobuiltins.HTTP{Transport: src, Token: own}).Context(t.Context()))
	view := mod.ForEntries(entries)
	req := Request{Tenant: "t1", Claims: mustDecode(t, r.claims).(*jsonvalue.Object),
		Headers: map[string]string{"x-h": "hh"}, Entitlements: "http://s"}
	SubjectOf(req.Claims, false, DefaultSubjectRules).Apply(&req)
	view.ResolveSubject(&req)
	req.LoadScope = func() *Scope {
		s := view.ReadScope(ctx, &req)
		if mode == inappFilter {
			req.Scope = s
		}
		return s
	}
	var seen inappSeen
	eval := func(q rego.PreparedEvalQuery, in *Input) (any, error) {
		rs, err := q.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()), rego.EvalQueryTracer(&seen.work))
		if err != nil {
			if !r.mayFail {
				t.Errorf("%s: the evaluation failed: %v", mode, err)
			}
			return nil, err
		}
		return rs[0].Expressions[0].Value, nil
	}
	decide := func(in *Input) error {
		seen.prepared = append(seen.prepared, inappInput(in))
		allowed, err := eval(m.allowQuery(t), in)
		if err != nil {
			return err
		}
		seen.inAllow = src.count()
		if allowed == true {
			seen.answers = append(seen.answers, "allow")
			return nil
		}
		maybe, err := eval(m.maybeQuery(t), in)
		if err != nil {
			return err
		}
		if maybe == true {
			seen.answers = append(seen.answers, fmt.Sprintf("unknown, sources %q", in.FailedSources()))
		} else {
			seen.answers = append(seen.answers, "deny")
		}
		return nil
	}
	project := func() (*Input, error) {
		req.Body = items[0]
		view.Resolve(req.Body, req.Values)
		return Project(view, req)
	}
	err := func() error {
		switch mode {
		case inappBulk, inappOperations:
			b, prepared, err := PrepareBulk(view, req, entries)
			if err != nil {
				return err
			}
			if err := b.SharePasses(m.sharedQuery(t)); err != nil {
				return err
			}
			for _, p := range prepared {
				in, err := p.Input()
				if err != nil {
					return err
				}
				if err := decide(in); err != nil {
					return err
				}
			}
		case inappFilter:
			in, err := project()
			if err != nil {
				return err
			}
			seen.prepared = append(seen.prepared, inappInput(in))
			v, err := eval(m.statusQuery(t), in)
			if err != nil {
				return err
			}
			for _, keys := range v.(map[string]any) {
				seen.statuses += len(keys.([]any))
			}
			st, err := ReadStatuses(v)
			if err != nil {
				return err
			}
			a, err := view.Filter(ctx, st, &req)
			if err != nil {
				return err
			}
			seen.answers = append(seen.answers, fmt.Sprintf("%+v", a))
		default:
			in, err := project()
			if err != nil {
				return err
			}
			return decide(in)
		}
		return nil
	}()
	if err != nil {
		seen.answers = append(seen.answers, "error: "+err.Error())
	}
	seen.answers = append(seen.answers, fmt.Sprintf("failed %q, causes %q", regobuiltins.FailedPIPs(ctx), regobuiltins.FailureCauses(ctx)))
	seen.budget, _ = regobuiltins.RemainingAnswerBudget(ctx)
	seen.calls = src.calls
	return seen
}

// inappChanges names what differs from base, the request without the added
// policies, in one, the request with one of them, and what differs from one in
// five, with five of them. The answer, the calls, the input, and the memory
// have to stay as they are without the policy. The reads and the statuses have
// to be the same for five policies as for nine: by five, the clauses that the
// policies share are past [Options.SharedClauses], so the module holds them in
// a rule, which a request evaluates once whatever the number of policies.
func inappChanges(base, one, five, nine inappSeen) map[string]string {
	out := inappDiffer(base, one)
	for k, v := range inappDiffer(one, five) {
		out[k+" of five"] = v
	}
	if nine.work.reads > five.work.reads {
		out["reads"] = fmt.Sprintf("%d with nine added policies, want %d as with five", nine.work.reads, five.work.reads)
	}
	if nine.statuses > five.statuses {
		out["statuses"] = fmt.Sprintf("%d with nine added policies, want %d as with five", nine.statuses, five.statuses)
	}
	return out
}

// inappDiffer names what an added policy may not change and is not the same in
// got as in want.
func inappDiffer(want, got inappSeen) map[string]string {
	out := map[string]string{}
	if !slices.Equal(want.answers, got.answers) {
		out["answer"] = fmt.Sprintf("%.300q, want %.300q", got.answers, want.answers)
	}
	if !maps.Equal(want.calls, got.calls) {
		out["calls"] = fmt.Sprintf("%v, want %v", got.calls, want.calls)
	}
	var fields []string
	for i := range min(len(want.prepared), len(got.prepared)) {
		was, is := want.prepared[i], got.prepared[i]
		for _, k := range slices.Sorted(mapKeys(is)) {
			if w, ok := was[k]; !ok || w != is[k] {
				fields = append(fields, fmt.Sprintf("item %d: %s = %.120s, want %.120q", i, k, is[k], w))
			}
		}
		for _, k := range slices.Sorted(mapKeys(was)) {
			if _, ok := is[k]; !ok {
				fields = append(fields, fmt.Sprintf("item %d: no %s", i, k))
			}
		}
	}
	if len(want.prepared) != len(got.prepared) {
		fields = append(fields, fmt.Sprintf("%d inputs, want %d", len(got.prepared), len(want.prepared)))
	}
	if len(fields) > 0 {
		out["input"] = strings.Join(fields, "; ")
	}
	if want.budget != got.budget {
		out["memory"] = fmt.Sprintf("%d bytes left, want %d", got.budget, want.budget)
	}
	return out
}

// inappCompare returns the changes of inappChanges to the answer of r in each
// mode, and the module without the added policies. sets returns the policies
// with n added ones.
func inappCompare(t *testing.T, sets func(n int) []string, r inappRequest) (base *inappModule, changes map[string]string) {
	t.Helper()
	return inappCompareWithBase(t, inappLoad(t, sets(0)), sets, r)
}

func inappCompareWithBase(t *testing.T, base *inappModule, sets func(n int) []string, r inappRequest) (*inappModule, map[string]string) {
	t.Helper()
	one, five, nine := inappLoad(t, sets(1)), inappLoad(t, sets(5)), inappLoad(t, sets(9))
	out := map[string]string{}
	for _, mode := range inappModes {
		for k, v := range inappChanges(base.answer(t, mode, r), one.answer(t, mode, r), five.answer(t, mode, r), nine.answer(t, mode, r)) {
			out[mode+" | "+k] = v
		}
	}
	return base, out
}

const inappDoc = "resourceType == 'doc'"

const (
	inappDO  = string(policyir.AlgorithmDenyOverrides)
	inappPO  = string(policyir.AlgorithmPermitOverrides)
	inappDUP = string(policyir.AlgorithmDenyUnlessPermit)
	inappPUD = string(policyir.AlgorithmPermitUnlessDeny)
)

func inappSet(id, target, alg string, policies ...string) string {
	return fmt.Sprintf(`{"policySetId": %q, "name": %[1]q, "status": "ACTIVE", "tenantId": "t1", "target": %s,
		"combiningAlgorithm": %q, "policies": [%s]}`, id, genJSON(target), alg, strings.Join(policies, ", "))
}

func inappNested(set string, sets ...string) string {
	return strings.Replace(set, `"policies"`, `"policySets": [`+strings.Join(sets, ", ")+`], "policies"`, 1)
}

func inappIterate(set string) string {
	return strings.Replace(set, `"policies"`,
		`"iterate": {"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}, "policies"`, 1)
}

func inappPolicy(id, target, alg string, rules ...string) string {
	return fmt.Sprintf(`{"policyId": %q, "tenantId": "t1", "target": %s, "combiningAlgorithm": %q, "rules": [%s]}`,
		id, genJSON(target), alg, strings.Join(rules, ", "))
}

func inappRule(id, target, condition, effect string) string {
	return fmt.Sprintf(`{"ruleId": %q, "tenantId": "t1", "target": %s, "condition": %s, "effect": %q}`,
		id, genJSON(target), genJSON(condition), effect)
}

const inappClaims = `{"sub": "u1", "c": "t", "preferred_username": "n", "realm_access": {"roles": ["r1"]}}`

// inappRequests are a bulk request over two operations and one over a single
// operation, which alone a target such as operation != 'read' excludes.
func inappRequests(t *testing.T) []inappRequest {
	t.Helper()
	const (
		full   = `{"id": "i", "a": "x", "b": "y", "n": {"b": "y"}, "l": [{"b": "y"}]}`
		absent = `{"id": "j", "a": "n", "b": "y"}`
		lists  = `{"id": "k", "a": ["x"], "b": ["y", "x"]}`
	)
	return []inappRequest{
		{claims: inappClaims, items: []Body{inappItem(t, "read", full), inappItem(t, "write", absent), inappItem(t, "read", lists)}},
		{claims: inappClaims, items: []Body{inappItem(t, "read", full), inappItem(t, "read", absent), inappItem(t, "read", lists)}},
	}
}

// inappExclusion is a target over the type or the operation that is false for
// every item of the request.
type inappExclusion struct {
	target      string
	byOperation bool
	request     inappRequest
}

// inappExclusions returns one exclusion for each operator over the type and
// over the operation. A target counts as false where a policy under it that
// always permits denies every item and the filter.
func inappExclusions(t *testing.T) []inappExclusion {
	t.Helper()
	rights := []string{"", "'zzz'", "'doc', 'read', 'write'", "'doc'", "'read'", "zz*", "*"}
	excludes := func(target string, r inappRequest) bool {
		m := inappLoad(t, []string{inappSet("s1", target, inappDO,
			inappPolicy("p1", "true", inappDUP, inappRule("r1", "true", "true", "ALLOW")))})
		var answers []string
		for _, mode := range inappModes {
			answers = append(answers, m.answer(t, mode, r).answers...)
		}
		return !slices.ContainsFunc(answers, func(a string) bool {
			return a != "deny" && !strings.HasPrefix(a, "{Result:DENY") && a != `failed [], causes []`
		})
	}
	var out []inappExclusion
	var none []string
	for _, key := range []string{"resourceType", "operation"} {
		for _, op := range policyir.Operators() {
			found := false
			for _, r := range inappRequests(t) {
				for _, right := range rights {
					target := strings.TrimSpace(key + " " + operatorSpelling(op) + " " + right)
					pattern := op == policyir.OpMatch || op == policyir.OpNotMatch
					if found || op.Unary() != (right == "") || pattern != strings.HasSuffix(right, "*") ||
						!inappParses(target) || !excludes(target, r) {
						continue
					}
					out, found = append(out, inappExclusion{target, key == "operation", r}), true
				}
			}
			if !found {
				none = append(none, key+" "+operatorSpelling(op))
			}
		}
	}
	// the type and the operation of a request are never null or empty
	want := []string{"resourceType IS NOT NULL", "resourceType IS NOT EMPTY", "operation IS NOT NULL", "operation IS NOT EMPTY"}
	if !slices.Equal(none, want) {
		t.Fatalf("operators no right operand of which excludes the request = %q, want %q: add a right operand", none, want)
	}
	return out
}

func inappParses(condition string) bool {
	_, err := policyir.ParseCondition(condition, policyir.PlaceRuleCondition, "")
	return err == nil
}

// inappOperands spells an operand of each kind that reads the request, the
// subject, or a source, and "" for a kind of a literal.
var inappOperands = map[spectables.Kind]string{
	spectables.KindOperation: "operation", spectables.KindResourceType: "resourceType",
	spectables.KindResource: "resource", spectables.KindResPath: "resource.b", spectables.KindResNested: "resource.n.b",
	spectables.KindResJSONPath: "resource.l[*].b",
	spectables.KindSubjID:      "subject.id", spectables.KindSubjName: "subject.name", spectables.KindSubjType: "subject.type",
	spectables.KindSubjServiceAccount: "subject.serviceAccount", spectables.KindSubjRoles: "subject.roles",
	spectables.KindSubjScopes: "subject.scopes", spectables.KindSubjPermissions: "subject.permissions",
	spectables.KindSubjPermissionScope: "subject.permissionScope.k", spectables.KindSubjIsM2M: "subject.isM2M",
	spectables.KindPIPToken: "subject.tok", spectables.KindPIPHeader: "subject.hdr", spectables.KindPIPGeneral: "subject.g",
	spectables.KindPIPFiltered: "subject.f", spectables.KindPIPMapping: "subject.map",
	spectables.KindEntitled: "subject.entitledResources.of('doc').as('owner')",
	spectables.KindLitStr:   "", spectables.KindLitNum: "", spectables.KindLitBool: "", spectables.KindNull: "",
	spectables.KindListStr1: "", spectables.KindListStrN: "", spectables.KindListNum1: "", spectables.KindListNumN: "",
	spectables.KindPattern: "",
}

// inappDecisions are the conditions that ask for the decision of another
// operation.
var inappDecisions = []string{"subject allowed 'other' on resource", "subject denied 'other' on resource"}

// inappReads returns a condition for each kind of operand and each operator
// its grammar admits, and inappDecisions.
func inappReads(t *testing.T) []string {
	t.Helper()
	out := append([]string{"subject.isM2M"}, inappDecisions...)
	for _, kind := range spectables.Kinds {
		left, ok := inappOperands[kind]
		if !ok {
			t.Fatalf("no operand of kind %s: add it to inappOperands", kind)
		}
		if left == "" || kind == spectables.KindSubjIsM2M {
			continue
		}
		for _, op := range policyir.Operators() {
			rights := []string{"'x'", "'x', 'y'", "resource.a", "x*", "5"}
			if op.Unary() {
				rights = []string{""}
			}
			for _, right := range rights {
				if c := strings.TrimSpace(left + " " + operatorSpelling(op) + " " + right); inappParses(c) {
					out = append(out, c)
				}
			}
		}
	}
	return out
}

// inappAdded holds the parts to add to a base: rules of its first policy,
// policies and nested sets of its first set, and sets before and after its
// own.
type inappAdded struct{ rules, policies, nested, before, after []string }

func (a inappAdded) with(b inappAdded) inappAdded {
	return inappAdded{append(a.rules, b.rules...), append(a.policies, b.policies...), append(a.nested, b.nested...),
		append(a.before, b.before...), append(a.after, b.after...)}
}

// The groups of inappWays.
const (
	inappAlone         = "a target of its own"
	inappAndOr         = "a target with AND or OR"
	inappIterateTarget = "the target of an iterate"
	inappEachPolicy    = "the target of each policy of a set"
)

// inappWays are the places of a target e that excludes the request, each with
// the condition r where only the excluded part reads it. A part whose own
// decision without an applicable child is a permit or a denial, such as a
// policy with DENY_UNLESS_PERMIT, applies to the request although its rules
// do not, so a way puts e above every such part it adds.
//
// group merges the ways that the key of a failure does not tell apart.
var inappWays = []struct {
	name, group string
	build       func(id, e, r, alg string) inappAdded
}{
	{"the target of a set", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, e, alg, inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "DENY")))}}
	}},
	{"the target of a set over a policy target", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, e, alg, inappPolicy("p"+id, r, alg, inappRule("r"+id, "true", "true", "ALLOW")))}}
	}},
	{"the target of a set over a nested set", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappNested(inappSet(id, e, alg),
			inappSet(id+"n", r, alg, inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "ALLOW"))))}}
	}},
	{"the target of a set before the others", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{before: []string{inappSet(id, e, alg, inappPolicy("p"+id, r, alg, inappRule("r"+id, "true", "true", "ALLOW")))}}
	}},
	{"the target of a nested set", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{nested: []string{inappSet(id, e, alg, inappPolicy("p"+id, r, alg, inappRule("r"+id, "true", "true", "ALLOW")))}}
	}},
	{"the target of each policy of a set", inappEachPolicy, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, r, inappDO, inappPolicy("p"+id, e, alg, inappRule("r"+id, r, "true", "ALLOW")))}}
	}},
	{"the target of a policy", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{policies: []string{inappPolicy("p"+id, e, alg, inappRule("r"+id, "true", r, "DENY"))}}
	}},
	{"the target of a rule", inappAlone, func(id, e, r, alg string) inappAdded {
		return inappAdded{rules: []string{inappRule("r"+id, e, r, "DENY")}}
	}},
	{"an AND, first", inappAndOr, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, e+" AND "+r, alg, inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "ALLOW")))}}
	}},
	{"an AND, last", inappAndOr, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, r+" AND "+e, alg, inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "ALLOW")))}}
	}},
	{"an OR, first", inappAndOr, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, e+" OR resourceType == 'zzz' AND "+r, alg,
			inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "ALLOW")))}}
	}},
	{"an OR, last", inappAndOr, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappSet(id, "resourceType == 'zzz' AND "+r+" OR "+e, alg,
			inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "ALLOW")))}}
	}},
	{"the target of an iterate", inappIterateTarget, func(id, e, r, alg string) inappAdded {
		return inappAdded{after: []string{inappIterate(inappSet(id, e, alg, inappPolicy("p"+id, "true", alg, inappRule("r"+id, "true", r, "ALLOW"))))}}
	}},
}

// inappBases are the policies that apply to the request, each with the
// condition r that the added policy reads too.
var inappBases = []struct {
	name string
	// iterates is set where the first set is an iterate, which holds no
	// nested set.
	iterates bool
	build    func(r string, a inappAdded) []string
}{
	{"r under a false target", false, func(r string, a inappAdded) []string {
		return inappBase(a, inappDoc, inappDO, "true", inappDUP, inappRule("r1", "true", "resource.a == 'x'", "ALLOW"),
			inappSet("s2", inappDoc, inappDO, inappPolicy("p2", "resource.a == 'q'", inappDUP, inappRule("r2", "true", r, "ALLOW"))))
	}},
	{"r decides", false, func(r string, a inappAdded) []string {
		return inappBase(a, "true", inappDO, "true", inappDUP, inappRule("r1", "true", r, "ALLOW"))
	}},
	{"a failed source", false, func(r string, a inappAdded) []string {
		return inappBase(a, "true", inappDO, "subject.bad == 'x'", inappDUP, inappRule("r1", "true", "resource.a == 'x'", "ALLOW"),
			inappSet("s2", "true", inappDO, inappPolicy("p2", r, inappDUP, inappRule("r2", "true", "resource.a == 'x'", "ALLOW"))))
	}},
	{"an iterate", true, func(r string, a inappAdded) []string {
		sets := inappBase(inappAdded{rules: a.rules, policies: a.policies}, "true", inappDO, "true", inappDUP,
			inappRule("r1", "true", "subject.permissionScope.k == resource.a", "ALLOW"))
		return slices.Concat(a.before, []string{inappIterate(sets[0])}, a.after)
	}},
	{"a denial", false, func(r string, a inappAdded) []string {
		return inappBase(a, "true", inappPO, "resource.a == 'x'", inappPUD, inappRule("r1", "true", r, "DENY"))
	}},
}

func inappBase(a inappAdded, target, alg, policyTarget, policyAlg, rule string, others ...string) []string {
	policy := inappPolicy("p1", policyTarget, policyAlg, append([]string{rule}, a.rules...)...)
	set := inappSet("s1", target, alg, append([]string{policy}, a.policies...)...)
	if len(a.nested) > 0 {
		set = inappNested(set, a.nested...)
	}
	return slices.Concat(a.before, []string{set}, others, a.after)
}

// inappExample is a case that shows a change: the policies of the base, the
// added ones, and what changed.
type inappExample struct {
	policies, change string
	cases            int
}

// The cases are drawn with a fixed seed from the places of the excluding
// target, the policies that apply, and, for the added policy, the operators
// of the exclusion and the kinds of operands it reads. In the first round the
// policies read the decision for another operation, for which each of its cases
// holds a policy. A failure prints the shortest policies that show it.
func TestAPolicyTheTypeOrTheOperationExcludesLeavesARequestUnchanged(t *testing.T) {
	const rounds, workers = 10, 8
	type example struct {
		group   string
		sets    func(n int) []string
		request inappRequest
	}
	exclusions, reads := inappExclusions(t), inappReads(t)
	algorithms := []string{inappDO, inappPO, inappDUP, inappPUD}
	rnd := rand.New(rand.NewPCG(1, 2))
	var cases []example
	for round := range rounds {
		for _, way := range inappWays {
			for _, base := range inappBases {
				if base.iterates && len(way.build("s", "", "", "").nested) > 0 {
					continue
				}
				e, r := exclusions[rnd.IntN(len(exclusions))], reads[rnd.IntN(len(reads))]
				var other []string
				if round == 0 && !base.iterates && way.group != inappIterateTarget { // an iterate admits no decision for an operation
					other = []string{inappAllow("other", "operation == 'other'", "subject.h CONTAINS 'x'")}
					r = inappDecisions[len(cases)%len(inappDecisions)]
				}
				if e.byOperation && strings.Contains(r, "'other'") {
					// the decision for another operation reads the policies of
					// that operation, which e may not exclude
					e = exclusions[0]
				}
				alg := algorithms[rnd.IntN(len(algorithms))]
				cases = append(cases, example{way.group, func(n int) []string {
					var added inappAdded
					for i := range n {
						added = added.with(way.build(fmt.Sprintf("s%d", 5+i), e.target, r, alg))
					}
					return slices.Concat(base.build(r, added), other)
				}, e.request})
			}
		}
	}
	var mu sync.Mutex
	var baseCache sync.Map
	found := map[string]inappExample{}
	t.Run("cases", func(t *testing.T) {
		for w := range workers {
			t.Run(fmt.Sprint(w), func(t *testing.T) {
				t.Parallel()
				for i := w; i < len(cases); i += workers {
					c := cases[i]
					s0 := c.sets(0)
					baseKey := strings.Join(s0, "\n")
					var base *inappModule
					if v, ok := baseCache.Load(baseKey); ok {
						base = v.(*inappModule)
					} else {
						base = inappLoad(t, s0)
						if actual, loaded := baseCache.LoadOrStore(baseKey, base); loaded {
							base = actual.(*inappModule)
						}
					}
					base, changes := inappCompareWithBase(t, base, c.sets, c.request)
					// a field that the selection loses is lost with and without
					// the added policies alike
					inappSameAsWhole(t, base, c.request, strings.Join(c.sets(0), "\n"))
					for change, detail := range changes {
						key := change + " | " + c.group
						text := "without:\n" + strings.Join(c.sets(0), "\n") + "\nwith:\n" + strings.Join(c.sets(1), "\n")
						mu.Lock()
						was, ok := found[key]
						if !ok || len(text) < len(was.policies) || len(text) == len(was.policies) && text < was.policies {
							was.policies, was.change = text, detail
						}
						was.cases++
						found[key] = was
						mu.Unlock()
					}
				}
			})
		}
	})
	t.Logf("%d cases of %d exclusions and %d conditions", len(cases), len(exclusions), len(reads))
	seen := map[string][]string{}
	for key, e := range found {
		seen[key] = []string{fmt.Sprintf("%d cases, such as %s", e.cases, e.change), e.policies}
	}
	reportChanges(t, seen)
}

// reportChanges fails t for each key of seen with the lines of its change.
func reportChanges(t *testing.T, seen map[string][]string) {
	t.Helper()
	for _, k := range slices.Sorted(mapKeys(seen)) {
		t.Errorf("%s:\n\t%s", k, strings.Join(seen[k], "\n\t"))
	}
}

// inappMany returns n sets that build builds, each with an id of its own.
func inappMany(n int, build func(id string) string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = build(fmt.Sprintf("m%d", i))
	}
	return out
}

// inappAllow returns a set of one policy that allows where condition holds.
func inappAllow(id, target, condition string) string {
	return inappSet(id, target, inappDO, inappPolicy("p"+id, "true", inappDUP, inappRule("r"+id, "true", condition, "ALLOW")))
}

// inappBeside returns a set that allows and, under the target
// resource.a == 'q', a policy with the condition: the module compares its
// operands, and no request with another value of resource.a reads them.
func inappBeside(condition string) []string {
	return []string{inappAllow("s1", inappDoc, "resource.a == 'x'"),
		inappSet("s2", inappDoc, inappDO, inappPolicy("p2", "resource.a == 'q'", inappDUP, inappRule("r2", "true", condition, "ALLOW")))}
}

func TestAnExcludedSetLeavesARequestUnchanged(t *testing.T) {
	const never = "subject.permissionScope.k CONTAINS 'x'"
	onPolicy := func(id, target, policyTarget string) string {
		return inappSet(id, target, inappDO,
			inappPolicy("p"+id, policyTarget, inappPUD, inappRule("r"+id, "resource.b == resource.c", "true", "DENY")))
	}
	decides := func(alg, condition string) []string {
		return []string{inappSet("s1", inappDoc, inappDUP, inappPolicy("p1", "true", alg, inappRule("r1", "true", condition, "ALLOW")))}
	}
	// beside returns base with n of the sets that added builds.
	beside := func(base []string, added func(id string) string) func(n int) []string {
		return func(n int) []string { return slices.Concat(base, inappMany(n, added)) }
	}
	a, g, eu := inappBeside("true")[:1], inappBeside("subject.g CONTAINS 'x'"), inappBeside("subject.g == 'eu'")
	long := `["` + strings.Repeat(`0", "`, 10000) + `0"]` // one element over the limit of a value of the resource
	seen := map[string][]string{}
	for _, tc := range []struct {
		name string
		b    string // the value of resource.b
		sets func(n int) []string
	}{
		{"the type on a set, a source in the target of its policy", `"y"`, beside(g, func(id string) string {
			return onPolicy(id, "resourceType == 'zzz'", "subject.g CONTAINS 'x'")
		})},
		{"the type on a policy, a source in the target of its set", `"y"`, beside(g, func(id string) string {
			return onPolicy(id, "subject.g CONTAINS 'x'", "resourceType == 'zzz'")
		})},
		{"a list of types on a policy, a source in the target of its set", `"y"`, beside(g, func(id string) string {
			return onPolicy(id, "subject.g CONTAINS 'x'", "resourceType IN 'zzz', 'yyy'")
		})},
		{"a list of types on a set, a source in a nested set", `"y"`, beside(g, func(id string) string {
			return inappNested(inappSet(id, "resourceType IN 'zzz', 'yyy'", inappDO), onPolicy(id+"n", "subject.g CONTAINS 'x'", "true"))
		})},
		{"the type on an iterate", `"y"`, beside(g, func(id string) string {
			return inappIterate(inappAllow(id, "resourceType == 'zzz'", "resource.b == 'y'"))
		})},
		{"a target that never holds on an iterate", `"y"`, beside(g, func(id string) string {
			return inappIterate(inappAllow(id, never, "resource.b == 'y'"))
		})},
		{"a target that never holds on a set, a source in its rule", `"y"`, beside(a, func(id string) string {
			return inappAllow(id, never, "subject.g == 'x'")
		})},
		{"a target that never holds on a policy, a source in its rule", `"y"`, beside(a, func(id string) string {
			return inappSet(id, "true", inappDO, inappPolicy("p"+id, never, inappDUP, inappRule("r"+id, "true", "subject.g == 'x'", "ALLOW")))
		})},
		{"the scope compared with an attribute in the target of a policy", `"y"`, beside(a, func(id string) string {
			return onPolicy(id, "true", "subject.permissionScope.k CONTAINS resource.b")
		})},
		{"the type, a subset the decision does not depend on", `"y"`, beside(decides(inappPUD, "subject.permissions IS SUBSET resource.a"), func(id string) string {
			return inappAllow(id, "resourceType == 'zzz'", "subject.permissions IS SUBSET resource.a")
		})},
		{"the type, a list the decision does not depend on", `"y"`, beside(decides(inappPUD, "resource.a IN 'R', 'p1'"), func(id string) string {
			return inappAllow(id, "resourceType == 'zzz'", "resource.a IN 'R', 'p1'")
		})},
		{"the type, a subset the decision depends on", `"y"`, beside(decides(inappDUP, "subject.permissions IS SUBSET resource.a"), func(id string) string {
			return inappAllow(id, "resourceType == 'zzz'", "subject.permissions IS SUBSET resource.a")
		})},
		{"the type beside two attributes, a source in the rule", `"y"`, beside(eu, func(id string) string {
			return inappAllow(id, "resourceType == 'zzz' AND resource.b == resource.c", "subject.g != 'us'")
		})},
		{"the operation beside two attributes, a source in the rule", `"y"`, beside(eu, func(id string) string {
			return inappAllow(id, "operation == 'pay' AND resource.b == resource.c", "subject.g != 'us'")
		})},
		{"the type beside an attribute", `"y"`, beside(eu, func(id string) string {
			return inappAllow(id, "resourceType == 'zzz' AND resource.b == 'x'", "resource.b == 'y'")
		})},
		{"the type alone", `"y"`, beside(eu, func(id string) string {
			return inappAllow(id, "resourceType == 'zzz'", "resource.b == 'y'")
		})},
		// The pattern does not compile, so the policy denies whatever its
		// target, and 'write' alone reads resource.b.
		{"an access check over an attribute, beside a pattern with an error", long, func(n int) []string {
			target := "true"
			if n > 0 {
				target = "subject allowed 'write' on resource"
			}
			return []string{inappAllow("s1", "operation == 'write'", "resource.b == 'z'"),
				inappIterate(inappSet("s2", "true", inappDO,
					inappPolicy("p1", "true", inappDUP, inappRule("r1", "true", "subject.permissionScope.k == resource.a", "ALLOW")),
					inappPolicy("p2", target, inappDUP, inappRule("r2", "true", railBadPattern, "ALLOW"))))}
		}},
	} {
		changes := map[string]string{}
		for _, a := range []string{"x", "n"} {
			items := []Body{inappItem(t, "read", `{"id": "i", "a": "`+a+`", "b": `+tc.b+`, "c": "z"}`),
				inappItem(t, "read", `{"id": "j", "a": "n", "b": "y", "c": "z"}`)}
			_, changed := inappCompare(t, tc.sets, inappRequest{claims: inappClaims, items: items})
			maps.Copy(changes, changed)
		}
		for _, k := range slices.Sorted(mapKeys(changes)) {
			seen[tc.name+" | "+k] = []string{changes[k]}
		}
	}
	reportChanges(t, seen)
}

// The rows over an iterate count only the expressions that go over its
// passes, since a target over an attribute or the subject has to be tested
// once. A filter knows no attribute of its rows, so a target over one excludes
// nothing from it.
func TestPoliciesThatDoNotApplyAddNoEvaluatedExpressions(t *testing.T) {
	const n = 20
	all := func(w inappWork) int { return w.all }
	passes := func(w inappWork) int { return w.passes }
	const ofPass = "subject.permissionScope.k == resource.b"
	// denied returns n sets of other types and one of the request's type that
	// denies, whose policies have the target.
	denied := func(target string) func(n int) []string {
		return func(n int) []string {
			set := func(id, typ, condition string) string {
				return inappSet(id, "resourceType == '"+typ+"'", inappDO,
					inappPolicy("p"+id, target, inappDUP, inappRule("r"+id, "true", condition, "ALLOW")))
			}
			return append(inappMany(n, func(id string) string { return set(id, "t"+id, "true") }), set("s1", "doc", "resource.a == 'q'"))
		}
	}
	applies := inappPolicy("p1", "true", inappDUP, inappRule("r1", "true", "subject.permissionScope.k == resource.a", "ALLOW"))
	iterates := func(target string) func(n int) []string {
		return func(n int) []string {
			return append(inappMany(n, func(id string) string { return inappIterate(inappAllow(id, target, ofPass)) }),
				inappIterate(inappSet("s1", inappDoc, inappDO, applies)))
		}
	}
	policies := func(target string) func(n int) []string {
		return func(n int) []string {
			return []string{inappIterate(inappSet("s1", inappDoc, inappDO, append(inappMany(n, func(id string) string {
				return inappPolicy(id, target, inappDUP, inappRule("r"+id, "true", ofPass, "ALLOW"))
			}), applies)...))}
		}
	}
	branches := make([]string, 9)
	for i := range branches {
		branches[i] = fmt.Sprintf("resource.b == 'k%d'", i)
	}
	known, ofRows := inappModes, []string{inappCheck, inappBulk}
	for _, tc := range []struct {
		name  string
		modes []string
		count func(inappWork) int
		sets  func(n int) []string
	}{
		{"sets of other types over a source", known, all, denied("subject.g == 'x'")},
		{"sets of other types over a failed source", known, all, denied("subject.bad == 'x'")},
		{"sets of other types over an attribute", known, all, denied("resource.b == 'y'")},
		{"iterates of other types", known, passes, iterates("resourceType == 'zzz'")},
		{"iterates with a false target of nine branches", ofRows, passes, iterates(strings.Join(branches, " OR "))},
		{"iterates with a false target of one attribute", ofRows, passes, iterates("resource.b == 'k0'")},
		{"iterates with a false target over the subject", known, passes, iterates("subject.id != 'u1'")},
		{"policies of other types in an iterate", known, passes, policies("resourceType == 'zzz'")},
		{"policies with a false target of one attribute in an iterate", ofRows, passes, policies("resource.b == 'k0'")},
		{"policies with a false target over the subject in an iterate", known, passes, policies("subject.id != 'u1'")},
	} {
		one, two := inappLoad(t, tc.sets(n)), inappLoad(t, tc.sets(2*n))
		r := inappRequest{claims: inappClaims, items: []Body{inappItem(t, "read", `{"id": "i", "a": "n", "b": "y"}`),
			inappItem(t, "read", `{"id": "j", "a": "n", "b": "y"}`)}}
		for _, mode := range tc.modes {
			want, got := tc.count(one.answer(t, mode, r).work), tc.count(two.answer(t, mode, r).work)
			if want == 0 {
				t.Errorf("%s | %s: no expression counted", tc.name, mode)
			}
			if got > want {
				t.Errorf("%s | %s: %d expressions with %d of them, want %d as with %d", tc.name, mode, got, 2*n, want, n)
			}
		}
	}
}

func TestAPolicyForAServiceAppliesByTheTokenAndTheOperation(t *testing.T) {
	const user, service = inappClaims, `{"sub": "u1", "level": "m2m"}`
	for _, tc := range []struct{ target, claims, want string }{
		{"subject.isM2M", user, "deny"},
		{"subject.isM2M", service, "allow"},
		{"subject.isM2M OR operation == 'read'", user, "allow"},
		{"subject.isM2M OR operation == 'write'", user, "deny"},
		{"subject.isM2M OR operation == 'write'", service, "allow"},
	} {
		m := inappLoad(t, []string{inappAllow("s1", tc.target, "resource.a == 'x'")})
		r := inappRequest{claims: tc.claims, items: []Body{inappItem(t, "read", `{"a": "x"}`)}}
		if got := m.answer(t, inappCheck, r).answers[0]; got != tc.want {
			t.Errorf("check of read under %s with the claims %s = %s, want %s", tc.target, tc.claims, got, tc.want)
		}
	}
}

// The ids are 16 spellings of the number 0, which the index of IS SUBSET
// refuses and CONTAINS compares as texts.
func TestAnIndexRefusedForOneItemOfABulkRequestDecidesNoOtherItem(t *testing.T) {
	const entitled = "subject.entitledResources.of('doc').as('owner')"
	ids := make([]string, 16)
	for i := range ids {
		ids[i] = fmt.Sprintf(`{"resourceId": "0e%d"}`, i)
	}
	answer := `{"entitlements": [{"resourceType": "doc", "references": [{"name": "owner", "resources": [` +
		strings.Join(ids, ", ") + `]}]}]}`
	m := inappLoad(t, []string{inappAllow("s1", "operation == 'write'", entitled+" CONTAINS '0e1'"),
		inappAllow("s2", "operation == 'read'", entitled+" IS SUBSET resource.a")})
	want := map[string]string{"write": "allow", "read": "unknown, sources []"}
	for _, operations := range [][]string{{"write"}, {"write", "read"}, {"read", "write"}} {
		r := inappRequest{claims: inappClaims, entitled: answer}
		for _, op := range operations {
			r.items = append(r.items, inappItem(t, op, `{"id": "i", "a": ["x"]}`))
		}
		got := m.answer(t, inappBulk, r).answers
		for i, op := range operations {
			if got[i] != want[op] {
				t.Errorf("item %d of the bulk request %q = %s, want %s", i, operations, got[i], want[op])
			}
		}
	}
}

func TestAPolicyForAnotherOperationLeavesTheOrderOfTheSources(t *testing.T) {
	for _, tc := range []struct{ target, condition string }{
		{"subject.g MATCH z*", "resource.a CONTAINS subject.h"},
		{"subject.g > 5", "resource.a == subject.h"},
		{"subject.g > 5", "resource.a == subject.bad"},
		{"resource.a CONTAINS subject.g", "subject.h MATCH z*"},
	} {
		t.Run(tc.target+" and "+tc.condition, func(t *testing.T) {
			var alone inappSeen
			for _, others := range []int{0, 1, 2, 3, 20} {
				sets := []string{inappSet("s1", "operation == 'read'", inappDUP,
					inappPolicy("p1", "true", inappDUP, inappRule("r1", tc.target, tc.condition, "ALLOW")))}
				for i := range others {
					sets = append(sets, inappSet(fmt.Sprintf("x%d", i), "operation == 'write'", inappDUP,
						inappPolicy(fmt.Sprintf("y%d", i), "true", inappDUP,
							inappRule(fmt.Sprintf("z%d", i), "true", fmt.Sprintf("resource.c%d == 'v'", i), "ALLOW"))))
				}
				got := inappLoad(t, sets).answer(t, inappCheck, inappRequest{claims: inappClaims,
					items: []Body{inappItem(t, "read", `{"a": "x"}`)}})
				if others == 0 {
					alone = got
					continue
				}
				if !maps.Equal(got.calls, alone.calls) || !slices.Equal(got.answers, alone.answers) {
					t.Errorf("with %d policies for write: calls %v, answers %q; without them: calls %v, answers %q",
						others, got.calls, got.answers, alone.calls, alone.answers)
				}
			}
		})
	}
}
