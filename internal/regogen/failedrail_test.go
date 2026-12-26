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
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"authz-agent/internal/policyir"
)

// An iterate whose permission scope failed has a failed value of ADR-0098,
// as a failed PIP in a condition does: wherever it stands under targets that
// do not exclude it, the resource is denied with the decision unknown,
// whatever a neighbour permits (R11). A set the agent never executes (an
// iterate over anything but the permission scope, or without a combining
// algorithm it can read), a set or a policy isolated by a pattern that does
// not compile, and subject allowed or denied over a decision for another
// operation that fails or that holds such a set have an unknown decision
// that is not a failed value (items 4, 5, and 7): the resource is denied
// with the decision unknown only where the answer depends on that decision,
// and a neighbour that permits whatever it is decides the resource (R2).

// railAllowSet is a top-level set that permits read on doc.
const railAllowSet = `{"policySetId": "allow", "status": "ACTIVE", "target": "resourceType == 'doc'",
	"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "policies": [` + railAllowPolicy + `]}`

// railAllowPolicy is a policy that permits every request.
const railAllowPolicy = `{"policyId": "allowp", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
	"tenantId": "t1", "rules": [{"ruleId": "allowr", "target": "true", "effect": "ALLOW", "tenantId": "t1"}]}`

// railDenyPolicy is a policy that denies every request.
const railDenyPolicy = `{"policyId": "denyp", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
	"tenantId": "t1", "rules": [{"ruleId": "denyr", "target": "true", "effect": "DENY", "tenantId": "t1"}]}`

// railBadPattern is a MATCH pattern package regexp does not compile.
const railBadPattern = "resource.p MATCH a)|(b"

// railSet is a set of the id, target, and algorithm given, with the iterate
// and the policies given and the nested sets given; iterate is "" or the JSON
// object of an iterate.
func railSet(id, target, alg, iterate string, policies []string, nested ...string) string {
	it := ""
	if iterate != "" {
		it = `"iterate": ` + iterate + `, `
	}
	ns := ""
	if len(nested) > 0 {
		ns = `"policySets": [` + strings.Join(nested, ", ") + `], `
	}
	return fmt.Sprintf(`{"policySetId": %q, "status": "ACTIVE", "target": %s, "combiningAlgorithm": %q, `+
		`"tenantId": "t1", %s%s"policies": [%s]}`, id, genJSON(target), alg, it, ns, strings.Join(policies, ", "))
}

// railPolicy is a policy of the target given under PERMIT_UNLESS_DENY with
// one ALLOW rule of the condition given ("" for none). It permits whatever
// the condition gives, unless the condition has a failed value.
func railPolicy(id, target, condition string) string {
	return railPolicyOf(id, target, "PERMIT_UNLESS_DENY", condition)
}

// railStrictPolicy is [railPolicy] under DENY_UNLESS_PERMIT: it permits only
// where the condition holds.
func railStrictPolicy(id, target, condition string) string {
	return railPolicyOf(id, target, "DENY_UNLESS_PERMIT", condition)
}

func railPolicyOf(id, target, alg, condition string) string {
	cond := ""
	if condition != "" {
		cond = `"condition": ` + genJSON(condition) + `, `
	}
	return fmt.Sprintf(`{"policyId": %q, "target": %s, "combiningAlgorithm": %q, "tenantId": "t1", `+
		`"rules": [{"ruleId": %q, "target": "true", %s"effect": "ALLOW", "tenantId": "t1"}]}`,
		id, genJSON(target), alg, id+"r", cond)
}

// railSource is how the request answers the sources the tree reads.
type railSource struct {
	name   string
	g      string // the state of subject.g: VALUE "x", "VALUE <value>", or ERROR
	failed bool   // the permission scope failed
	domain string // the domains of the passes of the permission scope, comma-separated, if any
}

var (
	railAnswered   = railSource{"sources answered", "VALUE", false, ""}
	railPIPFailed  = railSource{"subject.g failed", "ERROR", false, ""}
	railScopeFails = railSource{"permission scope failed", "VALUE", true, ""}
	// railPIPFailedInDomain is railPIPFailed with the one pass of the
	// permission scope in domain a
	railPIPFailedInDomain = railSource{"subject.g failed", "ERROR", false, "a"}
	// railAnsweredInDomainB and railPIPFailedInDomainB have the one pass of
	// the permission scope in domain b
	railAnsweredInDomainB  = railSource{"sources answered, the pass in domain b", "VALUE", false, "b"}
	railPIPFailedInDomainB = railSource{"subject.g failed, the pass in domain b", "ERROR", false, "b"}
	// railPIPFailedInDomainsAB has two passes, in domains a and b
	railPIPFailedInDomainsAB = railSource{"subject.g failed, passes in domains a and b", "ERROR", false, "a,b"}
)

// railCase is a tree and the answer the agent profile gives read on it.
// decision is the decision where allow is false: unknown where it is empty.
type railCase struct {
	name     string
	sets     []string
	source   railSource
	allow    bool
	decision string
}

// railFailingSets are the sets whose decision the agent reads as unknown,
// each with an ALLOW rule that would permit read if the set were executed,
// by the target the set gets, and the source that makes it unknown. failed is
// set for the one whose unknown decision is a failed value. everywhere is set
// for a set whose own target the agent refuses: the target then matches
// every request, so the set is unknown under a target written for write only
// too.
var railFailingSets = []struct {
	name       string
	set        func(id, target string) string
	source     railSource
	failed     bool
	everywhere bool
}{
	{"an iterate over subject.roles", func(id, target string) string {
		return railSet(id, target, "DENY_UNLESS_PERMIT",
			`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	}, railAnswered, false, false},
	{"an iterate without a combiningAlgorithm", func(id, target string) string {
		return railSet(id, target, "DENY_UNLESS_PERMIT", `{"foreach": "subject.permissionScope"}`,
			[]string{railAllowPolicy})
	}, railAnswered, false, false},
	{"an iterate with an unknown combiningAlgorithm", func(id, target string) string {
		return railSet(id, target, "DENY_UNLESS_PERMIT",
			`{"foreach": "subject.permissionScope", "combiningAlgorithm": "FIRST_APPLICABLE"}`, []string{railAllowPolicy})
	}, railAnswered, false, false},
	{"an iterate over a permission scope that failed", func(id, target string) string {
		return railSet(id, target, "DENY_UNLESS_PERMIT",
			`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	}, railScopeFails, true, false},
	{"a set whose target holds a pattern that does not compile", func(id, target string) string {
		return railSet(id, target+" AND "+railBadPattern, "PERMIT_UNLESS_DENY", "", []string{railAllowPolicy})
	}, railAnswered, false, true},
}

// railFailingPolicies are the policies the agent isolates, whose decision is
// unknown and not a failed value, each of which would permit read if it
// compiled.
var railFailingPolicies = []struct {
	name, policy string
}{
	{"a policy whose rule condition holds a pattern that does not compile",
		railPolicy("bad", "true", railBadPattern)},
	{"a policy whose target holds a pattern that does not compile", railPolicy("bad", railBadPattern, "")},
}

// railWriteDecisions are the parts of a tree that make the decision for
// write unknown, each beside nothing else that applies to write; with the
// source answered, each permits write, except a set the agent never executes,
// which is unknown whatever the sources answer (always).
var railWriteDecisions = []struct {
	name   string
	set    string
	source railSource
	always bool
}{
	{"a failed GENERAL PIP", railSet("w", "resourceType == 'doc' AND operation == 'write'", "DENY_UNLESS_PERMIT", "",
		[]string{railPolicy("wp", "true", "subject.g == 'x'")}), railPIPFailed, false},
	{"a failed permission scope", railSet("w", "resourceType == 'doc' AND operation == 'write'", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`,
		[]string{railAllowPolicy}), railScopeFails, false},
	{"a set the agent never executes", railSet("w", "resourceType == 'doc' AND operation == 'write'",
		"DENY_UNLESS_PERMIT", `{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`,
		[]string{railAllowPolicy}), railAnswered, true},
	{"a set the agent never executes under a target over a failed PIP", railSet("w",
		"resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy}),
		railPIPFailed, true},
}

// railReadOnly is the target under which a node applies to read alone.
const railReadOnly = "resourceType == 'doc' AND operation == 'read'"

// railCases builds the table: each part in each position beside a part that
// permits, alone, and beside a permit that a deny overrides, the failed
// source answered where the case reads one, and the part kept out of read by
// its target. A failed part denies beside a permit; an unknown one denies
// only where nothing permits whatever its decision is.
func railCases() []railCase {
	var cs []railCase
	add := func(name string, src railSource, want bool, sets ...string) {
		cs = append(cs, railCase{name: name, sets: sets, source: src, allow: want})
	}
	// denied adds a tree that a sibling denies whatever the unknown part
	// gives: the decision is deny, not unknown
	denied := func(name string, src railSource, sets ...string) {
		cs = append(cs, railCase{name: name, sets: sets, source: src, decision: "deny"})
	}
	for _, f := range railFailingSets {
		add(f.name+", top-level, beside a set that permits", f.source, !f.failed, f.set("f", railReadOnly), railAllowSet)
		add(f.name+", nested under PERMIT_OVERRIDES beside a policy that permits", f.source, !f.failed,
			railSet("top", "resourceType == 'doc'", "PERMIT_OVERRIDES", "", []string{railAllowPolicy},
				f.set("f", "operation == 'read'")))
		add(f.name+", two levels down beside a set that permits", f.source, !f.failed,
			railSet("top", "resourceType == 'doc'", "PERMIT_OVERRIDES", "", []string{railAllowPolicy},
				railSet("mid", "true", "PERMIT_OVERRIDES", "", []string{railAllowPolicy}, f.set("f", "true"))),
			railAllowSet)
		add(f.name+", nested under a target over a failed PIP", railSource{f.source.name + ", subject.g failed",
			"ERROR", f.source.failed, ""}, !f.failed,
			railSet("top", "resourceType == 'doc'", "PERMIT_OVERRIDES", "", []string{railAllowPolicy},
				f.set("f", "subject.g == 'x'")), railAllowSet)
		add(f.name+", under a target that holds for write only", f.source, true,
			f.set("f", "resourceType == 'doc' AND operation == 'write'"), railAllowSet)
		add(f.name+", top-level, alone", f.source, false, f.set("f", railReadOnly))
		add(f.name+", nested under DENY_OVERRIDES beside a policy that permits", f.source, false,
			railSet("top", "resourceType == 'doc'", "DENY_OVERRIDES", "", []string{railAllowPolicy},
				f.set("f", "operation == 'read'")))
		if !f.failed {
			denied(f.name+", nested under DENY_OVERRIDES beside a policy that denies", f.source,
				railSet("top", "resourceType == 'doc'", "DENY_OVERRIDES", "", []string{railDenyPolicy},
					f.set("f", "operation == 'read'")))
		}
	}
	scoped := railFailingSets[3]
	add(scoped.name+", top-level, beside a set that permits", railSource{"permission scope answered", "VALUE", false, ""},
		true, scoped.set("f", railReadOnly), railAllowSet)
	for _, p := range railFailingPolicies {
		add(p.name+", under PERMIT_OVERRIDES beside a policy that permits", railAnswered, true,
			railSet("s", "resourceType == 'doc'", "PERMIT_OVERRIDES", "", []string{p.policy, railAllowPolicy}))
		add(p.name+", in a set beside a set that permits", railAnswered, true,
			railSet("s", railReadOnly, "DENY_UNLESS_PERMIT", "", []string{p.policy}), railAllowSet)
		add(p.name+", in a nested set beside a set that permits", railAnswered, true,
			railSet("s", "resourceType == 'doc'", "PERMIT_OVERRIDES", "", []string{railAllowPolicy},
				railSet("n", "true", "DENY_UNLESS_PERMIT", "", []string{p.policy})), railAllowSet)
		add(p.name+", in a set whose target holds for write only", railAnswered, true,
			railSet("s", "resourceType == 'doc' AND operation == 'write'", "DENY_UNLESS_PERMIT", "",
				[]string{p.policy}), railAllowSet)
		add(p.name+", alone in a set", railAnswered, false,
			railSet("s", railReadOnly, "DENY_UNLESS_PERMIT", "", []string{p.policy}))
		add(p.name+", under DENY_OVERRIDES beside a policy that permits", railAnswered, false,
			railSet("s", "resourceType == 'doc'", "DENY_OVERRIDES", "", []string{p.policy, railAllowPolicy}))
		denied(p.name+", under DENY_OVERRIDES beside a policy that denies", railAnswered,
			railSet("s", "resourceType == 'doc'", "DENY_OVERRIDES", "", []string{p.policy, railDenyPolicy}))
	}
	for _, w := range railWriteDecisions {
		for _, leaf := range []string{"subject allowed 'write' on resource", "subject denied 'write' on resource"} {
			add(leaf+" over "+w.name+", in a rule beside a set that permits", w.source, true, w.set,
				railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "", []string{railStrictPolicy("rp", "true", leaf)}),
				railAllowSet)
			add(leaf+" over "+w.name+", in a rule under PERMIT_OVERRIDES beside a policy that permits", w.source,
				true, w.set, railSet("r", railReadOnly, "PERMIT_OVERRIDES", "",
					[]string{railStrictPolicy("rp", "true", leaf), railAllowPolicy}))
			add(leaf+" over "+w.name+", in a rule alone", w.source, false, w.set,
				railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "", []string{railStrictPolicy("rp", "true", leaf)}))
		}
		add("subject allowed 'write' on resource over "+w.name+", in a rule", railAnswered, !w.always, w.set,
			railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject allowed 'write' on resource")}))
		add("subject allowed 'write' on resource OR true over "+w.name+", in a rule", w.source, true, w.set,
			railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject allowed 'write' on resource OR true")}))
		add("subject allowed 'write' on resource over "+w.name+", in the target of a policy that only permits",
			w.source, true, w.set, railSet("r", railReadOnly, "PERMIT_OVERRIDES", "",
				[]string{railPolicy("rp", "subject allowed 'write' on resource", ""), railAllowPolicy}))
	}
	return cs
}

// railAnswer generates the module of the sets with subject groups and the
// decision module, as the agent serves them, and returns allow and decision
// for a read of doc whose resource.p is "a".
func railAnswer(t *testing.T, sets []string, src railSource) (allow bool, decision any, err error) {
	t.Helper()
	return railAnswerWith(t, sets, src, "")
}

// railAnswerWith is [railAnswer] with a second PIP, subject.h, that answers
// h; with h "" there is no such PIP.
func railAnswerWith(t *testing.T, sets []string, src railSource, h string) (allow bool, decision any, err error) {
	t.Helper()
	pips := railPIPg
	if h != "" {
		pips += `, {"tenantId": "t1", "name": "subject.h", "pipType": "GENERAL", "url": "http://h"}`
	}
	return railAnswerOf(t, sets, src, pips, h, railOptions())
}

// railOptions are the options [railAnswer] generates under: the defaults with
// groups and the decision.
func railOptions() Options {
	opt := DefaultOptions()
	opt.Groups, opt.Decision = true, true
	return opt
}

// railPIPg is the declaration of the GENERAL PIP subject.g that [railAnswer]
// answers.
const railPIPg = `{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"}`

// railAnswerOf is [railAnswerWith] over the PIP declarations pips, a comma-
// separated list of JSON objects, under opt.
func railAnswerOf(t *testing.T, sets []string, src railSource, pips, h string, opt Options) (allow bool,
	decision any, err error) {
	t.Helper()
	m, err := railModule(t, sets, pips, opt)
	if err != nil {
		return false, nil, err
	}
	body := Body{Operation: "read", ResourceType: "doc", Resource: mustDecode(t, `{"p": "a"}`), HasResource: true}
	values := map[string]Resolved{}
	m.Resolve(body, values)
	switch v, ok := strings.CutPrefix(src.g, "VALUE "); {
	case src.g == "ERROR":
		values[`["subj","g"]`] = resolved(t, "ERROR", "")
	case ok:
		values[`["subj","g"]`] = resolved(t, "VALUE", genJSON(v))
	default:
		values[`["subj","g"]`] = resolved(t, "VALUE", `"x"`)
	}
	if h != "" {
		values[`["subj","h"]`] = resolved(t, "VALUE", genJSON(h))
	}
	passes := []map[string]Resolved{{}}
	if src.domain != "" {
		passes = nil
		for _, d := range strings.Split(src.domain, ",") {
			passes = append(passes, map[string]Resolved{`["subj","permissionScope.domain"]`: resolved(t, "VALUE", genJSON(d))})
		}
	}
	scope := &Scope{Passes: passes}
	if src.failed {
		scope = &Scope{Failed: true}
	}
	req := Request{Body: body, Values: values, Scope: scope}
	in, err := Project(m, req)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	return evalInput(t, m, in, "allow") == true, evalInput(t, m, in, "decision"), nil
}

// railModule generates the module of tenant t1 of the sets given over the PIP
// declarations pips under opt.
func railModule(t *testing.T, sets []string, pips string, opt Options) (*Module, error) {
	t.Helper()
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+strings.Join(sets, ",\n")+`]}`),
		[]byte(`{"pips": [`+pips+`]}`))
	if err != nil {
		return nil, fmt.Errorf("FromRegular: %w", err)
	}
	tree, ok := exp.Trees["t1"]
	if !ok {
		return nil, fmt.Errorf("no tree of t1: failed %v, dropped %v", exp.Failed, exp.Dropped)
	}
	m, err := Generate(tree, table(t), opt)
	if err != nil {
		return nil, fmt.Errorf("Generate: %w", err)
	}
	return m, nil
}

// TestAFailedPartDeniesBesideAPermitAndAnUnknownOneOnlyWhereTheAnswerDependsOnIt
// runs each part of the tree in each position, and the controls beside them,
// against the answer of the agent profile: allow false with the decision
// unknown where the answer depends on the part, and the neighbour's permit
// otherwise.
func TestAFailedPartDeniesBesideAPermitAndAnUnknownOneOnlyWhereTheAnswerDependsOnIt(t *testing.T) {
	const test = "TestAFailedPartDeniesBesideAPermitAndAnUnknownOneOnlyWhereTheAnswerDependsOnIt"
	for _, c := range railCases() {
		key := test + "/" + c.name + ", " + c.source.name
		t.Run(c.name+", "+c.source.name, func(t *testing.T) {
			allow, decision, err := railAnswer(t, c.sets, c.source)
			if err != nil {
				t.Fatalf("%v\n%s", err, strings.Join(c.sets, ",\n"))
			}
			wantDecision := "permit"
			if !c.allow {
				wantDecision = cmp.Or(c.decision, "unknown")
			}
			failure := ""
			if allow != c.allow || decision != wantDecision {
				failure = fmt.Sprintf("allow(read) = %v, decision = %v; want %v, %s", allow, decision, c.allow,
					wantDecision)
			}
			reportFailure(t, key, failure)
		})
	}
}

// An unevaluated set whose target is unknown through a failed source keeps
// the decision unknown where nothing else permits, so that the denial gets
// the reason of the failed source, and a neighbour that permits still
// decides the resource, also where the target over the source is that of a
// set above it. A set under that target that holds no unevaluated set, or
// holds one whose target never matches, is denied with the decision deny,
// and a decision that reads it stays deny.
func TestAnUnevaluatedSetUnderATargetOverAFailedSourceDeniesWithTheDecisionUnknown(t *testing.T) {
	never := railSet("n", "resourceType == 'other'", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	nestedIso := railSet("it", "true", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	iso := railSet("it", "subject.g == 'x'", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	for _, c := range []struct {
		name     string
		sets     []string
		allow    bool
		decision string
	}{
		{"alone", []string{iso}, false, "unknown"},
		{"beside a set that permits", []string{railAllowSet, iso}, true, "permit"},
		{"nested under a set whose target reads the source", []string{
			railSet("w", "subject.g == 'x'", "DENY_UNLESS_PERMIT", "", nil, nestedIso)}, false, "unknown"},
		{"subject denied over a write decision that nests it under a target over the source", []string{
			railSet("w", "resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'", "DENY_UNLESS_PERMIT",
				"", nil, nestedIso),
			railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})}, false, "unknown"},
		{"nested under DENY_OVERRIDES beside a policy that denies, under a target over the source",
			[]string{railSet("w", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy}, nestedIso)},
			false, "unknown"},
		{"control: PERMIT_UNLESS_DENY over an unevaluated set that never applies", []string{
			railSet("s", "subject.g == 'x'", "PERMIT_UNLESS_DENY", "", []string{railAllowPolicy}, never)}, false, "deny"},
		{"control: subject allowed over a PERMIT_UNLESS_DENY write decision beside an unevaluated set that never applies",
			[]string{
				railSet("w", "resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'", "PERMIT_UNLESS_DENY",
					"", []string{railAllowPolicy}, never),
				railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "", []string{railDenyOver("subject allowed 'write' on resource")})},
			true, "permit"},
		{"control: a set that permits only where its target over the source holds", []string{
			railSet("s", "subject.g == 'x'", "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy})}, false, "deny"},
		{"control: the same set over an unevaluated set that never applies", []string{
			railSet("s", "subject.g == 'x'", "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy}, never)}, false, "deny"},
		{"control: the same set as an iterate over a permission scope that answered", []string{
			railSet("s", "subject.g == 'x'", "DENY_UNLESS_PERMIT",
				`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`,
				[]string{railAllowPolicy})}, false, "deny"},
		{"control: subject denied over a write decision under the target, beside an unevaluated set that never applies",
			[]string{
				railSet("w", "resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'", "DENY_UNLESS_PERMIT",
					"", []string{railAllowPolicy}, never),
				railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
					[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})}, true, "permit"},
	} {
		t.Run(c.name, func(t *testing.T) {
			allow, decision, err := railAnswer(t, c.sets, railPIPFailed)
			if err != nil {
				t.Fatal(err)
			}
			if allow != c.allow || decision != c.decision {
				t.Errorf("allow(read) = %v, decision = %v; want %v, %s", allow, decision, c.allow, c.decision)
			}
		})
	}
}

// A node that can deny under a target unknown through a failed source denies
// there (ADR-0099 R10) and is not applicable where the target is false. Where
// the decision is a denial in one case and not applicable in the other, the
// resource is denied with the decision unknown (ADR-0098 R4); subject allowed
// over that decision is false and subject denied true in both cases, so a
// rule that reads either leaf decides by it. The decision is also unknown
// where it may be permit with the target false, through a parent or a
// sibling that permits once the node does not deny or through an unevaluated
// set, and there subject allowed and subject denied are unknown too
// (ADR-0098 item 4). The decision stays deny
// where the target reads no failed source or is false for another resource
// type, where the node cannot deny, where a node above it, or beside it
// under DENY_OVERRIDES, denies in both cases, and where the source answers.
func TestANodeThatCanDenyUnderATargetOverAFailedSourceGivesTheDecisionUnknown(t *testing.T) {
	const failedWrite = "resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'"
	const knownWrite = "resourceType == 'doc' AND operation == 'write'"
	denyRuleUnder := func(target string) string {
		return `{"policyId": "drp", "target": "true", "combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "t1",
		"rules": [{"ruleId": "drr", "target": ` + genJSON(target) + `, "effect": "DENY", "tenantId": "t1"}]}`
	}
	readsWrite := railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
		[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})
	denyRuleOf := func(alg string) string {
		return strings.Replace(denyRuleUnder("subject.g == 'x'"), "PERMIT_UNLESS_DENY", alg, 1)
	}
	// trees whose decision is permit where the target is false and deny
	// where it holds
	permitsWhereFalse := []struct {
		name string
		sets []string
	}{
		{"a DENY_OVERRIDES set that permits unless the rule under the target denies, beside a set that denies",
			[]string{railSet("x", "true", "DENY_OVERRIDES", "", []string{railAllowPolicy, denyRuleOf("DENY_OVERRIDES")}),
				railSet("y", "true", "DENY_OVERRIDES", "", []string{railDenyPolicy})}},
		{"a PERMIT_UNLESS_DENY policy with the rule under the target, beside a policy that denies under " +
			"PERMIT_OVERRIDES", []string{railSet("s", "true", "PERMIT_OVERRIDES", "",
			[]string{denyRuleOf("PERMIT_UNLESS_DENY"), railDenyPolicy})}},
		{"an iterate under DENY_OVERRIDES over a set that denies under the target, beside a set that permits",
			[]string{railSet("it", "true", "DENY_OVERRIDES",
				`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, []string{railAllowPolicy},
				railSet("s", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy}))}},
	}
	unevaluated := railSet("it", "true", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	type treeCase struct {
		name     string
		sets     []string
		allow    bool
		decision string
	}
	cases := []treeCase{
		{"a set that denies under the target", []string{
			railSet("s", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy})}, false, "unknown"},
		{"a policy that denies under the target", []string{
			railSet("s", "true", "DENY_OVERRIDES", "",
				[]string{strings.Replace(railDenyPolicy, `"target": "true"`, `"target": "subject.g == 'x'"`, 1)})},
			false, "unknown"},
		{"a DENY rule under the target", []string{
			railSet("s", "true", "DENY_OVERRIDES", "", []string{denyRuleUnder("subject.g == 'x'")})}, false, "unknown"},
		{"a DENY rule under the target, alone in a DENY_OVERRIDES policy", []string{
			railSet("s", "true", "DENY_OVERRIDES", "", []string{strings.Replace(denyRuleUnder("subject.g == 'x'"),
				"PERMIT_UNLESS_DENY", "DENY_OVERRIDES", 1)})}, false, "unknown"},
		{"a policy that denies under the target, beside an unevaluated set", []string{
			railSet("s", "true", "DENY_OVERRIDES", "", []string{strings.Replace(railDenyPolicy, `"target": "true"`,
				`"target": "subject.g == 'x'"`, 1)}, unevaluated)}, false, "unknown"},
		{"a policy that denies under the target, beside a policy that permits under another target over the source",
			[]string{railSet("s", "true", "DENY_UNLESS_PERMIT", "", []string{strings.Replace(railDenyPolicy,
				`"target": "true"`, `"target": "subject.g == 'x'"`, 1), railPolicy("ap", "subject.g == 'y'", "")})},
			false, "unknown"},
		{"a set that denies under the target, nested in a set that applies", []string{
			railSet("o", "true", "DENY_OVERRIDES", "", nil,
				railSet("s", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy}))}, false, "unknown"},
		{"subject denied over a write decision that denies under the target", []string{
			railSet("w", failedWrite, "DENY_OVERRIDES", "", []string{railDenyPolicy}), readsWrite}, true, "permit"},
		{"subject denied over a write decision whose DENY rule is under the target", []string{
			railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{denyRuleUnder("subject.g == 'x'")}), readsWrite},
			false, "unknown"},
		{"control: a DENY rule under the target in a policy that denies where no rule permits", []string{
			railSet("s", "true", "DENY_OVERRIDES", "", []string{strings.Replace(denyRuleUnder("subject.g == 'x'"),
				"PERMIT_UNLESS_DENY", "DENY_UNLESS_PERMIT", 1)})}, false, "deny"},
		{"subject allowed over a write decision that denies under the target", []string{
			railSet("w", failedWrite, "DENY_OVERRIDES", "", []string{railDenyPolicy}),
			railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "", []string{railDenyOver("subject allowed 'write' on resource")})},
			true, "permit"},
		{"control: subject allowed over a write decision that denies under a target over no source", []string{
			railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{railDenyPolicy}),
			railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "", []string{railDenyOver("subject allowed 'write' on resource")})},
			true, "permit"},
		{"control: subject denied over a write decision that denies under a target over no source", []string{
			railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{railDenyPolicy}), readsWrite}, true, "permit"},
		{"control: a set that denies under a target over no source", []string{
			railSet("s", "resourceType == 'doc'", "DENY_OVERRIDES", "", []string{railDenyPolicy})}, false, "deny"},
		{"control: a set that cannot deny under the target", []string{
			railSet("s", "subject.g == 'x'", "PERMIT_UNLESS_DENY", "", []string{railAllowPolicy})}, false, "deny"},
		{"control: an ALLOW rule under the target", []string{
			railSet("s", "true", "DENY_UNLESS_PERMIT", "", []string{railPolicy("ap", "subject.g == 'x'", "")})},
			false, "deny"},
		{"control: a set that denies under the target, nested in a set that denies where nothing permits", []string{
			railSet("o", "true", "DENY_UNLESS_PERMIT", "", nil,
				railSet("s", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy}))}, false, "deny"},
		{"control: a DENY rule over subject allowed of a decision over the failed source, beside a set for another " +
			"resource type under the target", []string{
			railSet("w", knownWrite, "DENY_UNLESS_PERMIT", "", []string{railStrictPolicy("wp", "true", "subject.g == 'x'")}),
			railSet("r", railReadOnly, "DENY_OVERRIDES", "", []string{strings.Replace(
				railDenyOver("subject allowed 'write' on resource"), "PERMIT_UNLESS_DENY", "DENY_OVERRIDES", 1)}),
			railSet("o", "resourceType == 'other' AND subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy})},
			false, "deny"},
		{"control: a DENY rule under a target over no source, alone in a DENY_OVERRIDES policy, beside a set for " +
			"another resource type under the target", []string{
			railSet("s", "true", "DENY_OVERRIDES", "", []string{strings.Replace(denyRuleUnder("resourceType == 'doc'"),
				"PERMIT_UNLESS_DENY", "DENY_OVERRIDES", 1)}),
			railSet("o", "resourceType == 'other' AND subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy})},
			false, "deny"},
		{"control: a policy that denies whatever the target, beside the set under the target", []string{
			railSet("o", "true", "DENY_OVERRIDES", "", []string{railDenyPolicy},
				railSet("s", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy}))}, false, "deny"},
	}
	for _, p := range permitsWhereFalse {
		cases = append(cases, treeCase{p.name, p.sets, false, "unknown"})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			allow, decision, err := railAnswer(t, c.sets, railPIPFailed)
			if err != nil {
				t.Fatal(err)
			}
			if allow != c.allow || decision != c.decision {
				t.Errorf("allow(read) = %v, decision = %v; want %v, %s", allow, decision, c.allow, c.decision)
			}
		})
	}
	// where the source answers a value the target holds for, the node
	// denies whatever the other value would give
	answered := []struct {
		name string
		sets []string
	}{
		{"a set that denies under the target",
			[]string{railSet("s", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy})}},
		{"a DENY rule under the target, alone in a DENY_OVERRIDES policy",
			[]string{railSet("s", "true", "DENY_OVERRIDES", "", []string{denyRuleOf("DENY_OVERRIDES")})}},
		{"a policy that denies under the target, beside an unevaluated set", []string{
			railSet("s", "true", "DENY_OVERRIDES", "", []string{strings.Replace(railDenyPolicy, `"target": "true"`,
				`"target": "subject.g == 'x'"`, 1)}, unevaluated)}},
		{"a policy that denies under the target, beside a policy that permits under another target over the source",
			[]string{railSet("s", "true", "DENY_UNLESS_PERMIT", "", []string{strings.Replace(railDenyPolicy,
				`"target": "true"`, `"target": "subject.g == 'x'"`, 1), railPolicy("ap", "subject.g == 'y'", "")})}},
	}
	answered = append(answered, permitsWhereFalse...)
	for _, c := range answered {
		t.Run("control: "+c.name+", the source answered", func(t *testing.T) {
			allow, decision, err := railAnswer(t, c.sets, railAnswered)
			if err != nil {
				t.Fatal(err)
			}
			if allow || decision != "deny" {
				t.Errorf("allow(read) = %v, decision = %v; want false, deny", allow, decision)
			}
		})
	}
}

// Subject allowed and subject denied over a decision that a node under a
// target over a failed source decides are unknown only where the decision may
// be permit in one case of the target and is not in the other: a denial with
// the target true, and permit with it false through a node that permits or an
// unevaluated set, or an unevaluated set under the target that is not
// applicable with it false. Where the decision is a denial in one case and
// not applicable in the other, subject allowed is false and subject denied
// true, as in legacy, since denied_without_decision is true. They are also
// false and true where the node cannot deny under the target and is not
// applicable (ADR-0099 R10), and where the source answers. Where a node that
// can deny has a target over the failed source and another node has one too,
// a case where one holds
// and the other does not may permit, so both operators are unknown, also
// where the two targets cannot differ, and where they are in different
// passes of an iterate. A target counts only where the targets above it are
// not false: a set for another resource type, or a target over a pass whose
// domain it rejects, adds none. A DENY rule whose condition reads the
// failed source puts the decision on the failed rail, and both operators are
// unknown there too, though nothing may permit (ADR-0098 item 4). Each operator
// is read by an ALLOW rule, which permits where it is true, and by a DENY
// rule of a PERMIT_UNLESS_DENY policy, which permits where it is false.
func TestSubjectAllowedAndDeniedOverADecisionAFailedTargetDecidesAreUnknownOnlyWhereItDeniesOrPermits(t *testing.T) {
	t.Parallel()
	const failedWrite = "resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'"
	const knownWrite = "resourceType == 'doc' AND operation == 'write'"
	denyUnderTarget := strings.Replace(railDenyPolicy, `"target": "true"`, `"target": "subject.g == 'x'"`, 1)
	denyRuleIn := func(alg string) string {
		return `{"policyId": "drp", "target": "true", "combiningAlgorithm": "` + alg + `", "tenantId": "t1",
		"rules": [{"ruleId": "drr", "target": "subject.g == 'x'", "effect": "DENY", "tenantId": "t1"}]}`
	}
	unevaluated := railSet("it", "true", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	// a DENY rule whose condition is true here, though it reads a decision
	// that may be unknown elsewhere
	denyRuleOverDenied := []string{railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{strings.Replace(
		denyRuleIn("PERMIT_UNLESS_DENY"), `"effect"`, `"condition": "subject denied 'other' on resource", "effect"`, 1)}),
		railSet("o", "resourceType == 'doc' AND operation == 'other'", "DENY_UNLESS_PERMIT", "", nil,
			railSet("n", "resourceType == 'other'", "DENY_UNLESS_PERMIT", "", nil, unevaluated))}
	denyUnderY := strings.Replace(railDenyPolicy, `"target": "true"`, `"target": "subject.g == 'y'"`, 1)
	// a policy that denies where its rule's condition holds and is not
	// applicable elsewhere: nothing in it may permit
	denyConditionIn := strings.Replace(railDenyOver("subject.g == 'x'"), "PERMIT_UNLESS_DENY", "DENY_OVERRIDES", 1)
	iterateInDomainA := []string{railSet("w", knownWrite, "DENY_OVERRIDES",
		`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, nil,
		railSet("s", "subject.permissionScope.domain == 'a' AND subject.g == 'x'", "DENY_OVERRIDES", "",
			[]string{railDenyPolicy}),
		railSet("a", "subject.permissionScope.domain == 'a' AND subject.g == 'y'", "DENY_UNLESS_PERMIT", "",
			[]string{railAllowPolicy}))}
	// readers holds the values subject denied and subject allowed take
	type readers struct{ denied, allowed bool }
	for _, c := range []struct {
		name  string
		write []string
		src   railSource
		want  *readers // nil where both are unknown
	}{
		{"a set that denies under the target", []string{
			railSet("w", failedWrite, "DENY_OVERRIDES", "", []string{railDenyPolicy})}, railPIPFailed,
			&readers{true, false}},
		{"a DENY rule under the target, alone in a DENY_OVERRIDES policy", []string{
			railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{denyRuleIn("DENY_OVERRIDES")})}, railPIPFailed,
			&readers{true, false}},
		{"a DENY rule under the target in a PERMIT_UNLESS_DENY policy", []string{
			railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{denyRuleIn("PERMIT_UNLESS_DENY")})}, railPIPFailed,
			nil},
		{"a policy that denies under the target, beside a policy that permits", []string{
			railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{railAllowPolicy, denyUnderTarget})}, railPIPFailed,
			nil},
		{"a policy that denies under the target, beside a policy that permits and an unevaluated set that never " +
			"applies", []string{railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{railAllowPolicy, denyUnderTarget},
			railSet("n", "resourceType == 'other'", "DENY_UNLESS_PERMIT", "", nil, unevaluated))}, railPIPFailed, nil},
		{"a DENY rule under the target whose condition reads a decision that denies, in a PERMIT_UNLESS_DENY policy",
			denyRuleOverDenied, railPIPFailed, nil},
		{"a policy that denies under the target, beside an unevaluated set", []string{
			railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{denyUnderTarget}, unevaluated)}, railPIPFailed, nil},
		{"a policy that denies under the target, beside an unevaluated set under the target", []string{
			railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{denyUnderTarget},
				railSet("s", "subject.g == 'x'", "DENY_UNLESS_PERMIT", "", nil, unevaluated))}, railPIPFailed, nil},
		{"an unevaluated set under the target", []string{
			railSet("w", failedWrite, "DENY_UNLESS_PERMIT", "", nil, unevaluated)}, railPIPFailed, nil},
		{"a DENY rule under the target in a PERMIT_UNLESS_DENY policy, beside a policy that denies under " +
			"PERMIT_OVERRIDES", []string{railSet("w", knownWrite, "PERMIT_OVERRIDES", "",
			[]string{denyRuleIn("PERMIT_UNLESS_DENY"), railDenyPolicy})}, railPIPFailed, nil},
		{"an iterate under DENY_OVERRIDES over a set that denies under the target, beside a policy that permits",
			[]string{railSet("w", knownWrite, "DENY_OVERRIDES",
				`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, []string{railAllowPolicy},
				railSet("s", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy}))}, railPIPFailed, nil},
		{"a DENY rule under the target in a PERMIT_UNLESS_DENY policy, nested in a PERMIT_UNLESS_DENY set under " +
			"the target", []string{railSet("w", knownWrite, "DENY_OVERRIDES", "", nil,
			railSet("s", "subject.g == 'x'", "PERMIT_UNLESS_DENY", "", []string{denyRuleIn("PERMIT_UNLESS_DENY")}))},
			railPIPFailed, nil},
		{"a PERMIT_UNLESS_DENY set under a target over the source, holding a policy that denies under another " +
			"target over it", []string{railSet("w", knownWrite+" AND subject.g != 'z'", "PERMIT_UNLESS_DENY", "",
			[]string{denyUnderTarget})}, railPIPFailed, nil},
		{"a policy that denies under the target, beside a policy whose ALLOW rule is under another target over the " +
			"source", []string{railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{denyUnderTarget,
			`{"policyId": "arp", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"rules": [{"ruleId": "arr", "target": "subject.g == 'y'", "effect": "ALLOW", "tenantId": "t1"}]}`})},
			railPIPFailed, nil},
		{"an iterate over a set that denies under a target over the source and the pass, beside a set that permits " +
			"under another target over the source", []string{railSet("w", knownWrite, "DENY_OVERRIDES",
			`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, nil,
			railSet("s", "subject.permissionScope.domain == 'a' AND subject.g == 'x'", "DENY_OVERRIDES", "",
				[]string{railDenyPolicy}),
			railSet("a", "subject.g == 'y'", "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy}))},
			railPIPFailedInDomain, nil},
		{"a set that denies under the target, beside a set for another resource type that denies under another " +
			"target over the source", []string{railSet("w", failedWrite, "DENY_OVERRIDES", "", []string{railDenyPolicy}),
			railSet("o", "resourceType == 'other'", "DENY_OVERRIDES", "", []string{denyUnderY})}, railPIPFailed,
			&readers{true, false}},
		{"an iterate over a set that denies and a set that permits, each under a target over the source and the " +
			"pass in domain a, the source answered and the pass in domain b", iterateInDomainA, railAnsweredInDomainB,
			&readers{true, false}},
		{"an iterate over a set that denies and a set that permits, each under a target over the source and the " +
			"pass in domain a, the pass in domain b", iterateInDomainA, railPIPFailedInDomainB, &readers{true, false}},
		{"an iterate over a set that denies and a set that permits, each under a target over the source and the " +
			"pass in domain a", iterateInDomainA, railPIPFailedInDomain, nil},
		{"an iterate over a set that denies under a target over the source and the pass in domain a, beside a set " +
			"that permits under another target over the source and domain b, the pass in domain a", []string{
			railSet("w", knownWrite, "DENY_OVERRIDES",
				`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, nil,
				railSet("s", "subject.permissionScope.domain == 'a' AND subject.g == 'x'", "DENY_OVERRIDES", "",
					[]string{railDenyPolicy}),
				railSet("a", "subject.permissionScope.domain == 'b' AND subject.g == 'y'", "DENY_UNLESS_PERMIT", "",
					[]string{railAllowPolicy}))}, railPIPFailedInDomain, &readers{true, false}},
		{"an iterate over a set that denies under a target over the source and the pass in domain a, beside a set " +
			"for another resource type that permits under another target over the source", []string{
			railSet("w", knownWrite, "DENY_OVERRIDES",
				`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, nil,
				railSet("s", "subject.permissionScope.domain == 'a' AND subject.g == 'x'", "DENY_OVERRIDES", "",
					[]string{railDenyPolicy}),
				railSet("a", "resourceType == 'other' AND subject.g == 'y'", "DENY_UNLESS_PERMIT", "",
					[]string{railAllowPolicy}))}, railPIPFailedInDomain, &readers{true, false}},
		{"a set that denies under the target, beside an iterate for another resource type over a set that permits " +
			"under another target over the source", []string{
			railSet("w", failedWrite, "DENY_OVERRIDES", "", []string{railDenyPolicy}),
			railSet("o", "resourceType == 'other'", "DENY_OVERRIDES",
				`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, nil,
				railSet("a", "subject.g == 'y'", "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy}))},
			railPIPFailed, &readers{true, false}},
		{"an iterate over a set that denies under a target over the source and domain a, beside a set that permits " +
			"under another target over the source and domain b", []string{railSet("w", knownWrite, "DENY_OVERRIDES",
			`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, nil,
			railSet("s", "subject.permissionScope.domain == 'a' AND subject.g == 'x'", "DENY_OVERRIDES", "",
				[]string{railDenyPolicy}),
			railSet("a", "subject.permissionScope.domain == 'b' AND subject.g == 'y'", "DENY_UNLESS_PERMIT", "",
				[]string{railAllowPolicy}))}, railPIPFailedInDomainsAB, nil},
		{"an iterate under a target over the source, over a set that denies under another target over the source " +
			"and the pass", []string{railSet("w", knownWrite+" AND subject.g != 'z'", "PERMIT_UNLESS_DENY",
			`{"foreach": "subject.permissionScope", "combiningAlgorithm": "PERMIT_UNLESS_DENY"}`, nil,
			railSet("s", "subject.permissionScope.domain == 'a' AND subject.g == 'x'", "DENY_OVERRIDES", "",
				[]string{railDenyPolicy}))}, railPIPFailedInDomain, nil},
		{"control: a PERMIT_UNLESS_DENY set under a target over the source, holding a policy that denies under " +
			"another target over it, the source answered", []string{railSet("w", knownWrite+" AND subject.g != 'z'",
			"PERMIT_UNLESS_DENY", "", []string{denyUnderTarget})}, railAnswered, &readers{true, false}},
		{"a set that permits under the target", []string{
			railSet("w", failedWrite, "PERMIT_UNLESS_DENY", "", []string{railAllowPolicy})}, railPIPFailed,
			&readers{true, false}},
		{"a set that permits under the target, nested in a set that denies where nothing permits", []string{
			railSet("w", knownWrite, "DENY_UNLESS_PERMIT", "", nil,
				railSet("s", "subject.g == 'x'", "PERMIT_UNLESS_DENY", "", []string{railAllowPolicy}))}, railPIPFailed,
			&readers{true, false}},
		{"control: a set that denies under the target, the source answered", []string{
			railSet("w", failedWrite, "DENY_OVERRIDES", "", []string{railDenyPolicy})}, railAnswered,
			&readers{true, false}},
		{"control: a DENY rule under the target whose condition reads a decision that denies, in a " +
			"PERMIT_UNLESS_DENY policy, the source answered", denyRuleOverDenied, railAnswered, &readers{true, false}},
		{"control: a policy that denies under the target, beside a policy that permits, the source answered",
			[]string{railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{railAllowPolicy, denyUnderTarget})},
			railAnswered, &readers{true, false}},
		{"a DENY rule whose condition reads the source, alone in a DENY_OVERRIDES policy", []string{
			railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{denyConditionIn})}, railPIPFailed, nil},
		{"control: a DENY rule whose condition reads the source, alone in a DENY_OVERRIDES policy, the source " +
			"answered", []string{railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{denyConditionIn})},
			railAnswered, &readers{true, false}},
	} {
		for _, r := range []struct {
			name      string
			denied    bool // the rule reads subject denied, not subject allowed
			allowRule bool // the rule permits where the operator is true
			set       string
		}{
			{"an ALLOW rule over subject denied", true, true, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})},
			{"a DENY rule over subject denied", true, false, railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
				[]string{railDenyOver("subject denied 'write' on resource")})},
			{"an ALLOW rule over subject allowed", false, true, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject allowed 'write' on resource")})},
			{"a DENY rule over subject allowed", false, false, railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
				[]string{railDenyOver("subject allowed 'write' on resource")})},
		} {
			t.Run(c.name+", "+r.name, func(t *testing.T) {
				wantAllow, wantDecision := false, "unknown"
				if c.want != nil {
					v := c.want.allowed
					if r.denied {
						v = c.want.denied
					}
					wantAllow = v == r.allowRule
					wantDecision = "deny"
					if wantAllow {
						wantDecision = "permit"
					}
				}
				allow, decision, err := railAnswer(t, append(slices.Clone(c.write), r.set), c.src)
				if err != nil {
					t.Fatal(err)
				}
				if allow != wantAllow || decision != wantDecision {
					t.Errorf("allow(read) = %v, decision = %v; want %v, %s", allow, decision, wantAllow, wantDecision)
				}
			})
		}
	}
}

// A tree whose decision under a target over a failed PIP may be a denial or a
// permit gives the decision unknown where it decides the operation itself,
// and subject allowed and subject denied unknown where a rule reads it as the
// decision of another operation: the decision and the operators read the
// same {deny, permit} alike. A tree that is a denial or not applicable keeps
// the decision unknown and the operators known, as legacy answers them.
func TestTheDecisionAndSubjectAllowedAndDeniedReadADenialOrAPermitAlike(t *testing.T) {
	denyUnder := func(target string) string {
		return strings.Replace(railDenyPolicy, `"target": "true"`, `"target": `+genJSON(target), 1)
	}
	unevaluated := railSet("it", "true", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	for _, c := range []struct {
		name  string
		tree  func(target string) string // the set under target, the resource type and the operation
		known bool                       // subject allowed and subject denied are known
	}{
		{"a policy that denies under the target, beside an unevaluated set", func(target string) string {
			return railSet("w", target, "DENY_OVERRIDES", "", []string{denyUnder("subject.g == 'x'")}, unevaluated)
		}, false},
		{"a policy that denies under the target, beside a policy that permits under another target over the source",
			func(target string) string {
				return railSet("w", target, "DENY_UNLESS_PERMIT", "",
					[]string{denyUnder("subject.g == 'x'"), railPolicy("ap", "subject.g == 'y'", "")})
			}, false},
		{"a PERMIT_UNLESS_DENY set under a target over the source, holding a policy that denies under another " +
			"target over it", func(target string) string {
			return railSet("w", target+" AND subject.g != 'z'", "PERMIT_UNLESS_DENY", "",
				[]string{denyUnder("subject.g == 'x'")})
		}, false},
		{"control: a set that denies under the target", func(target string) string {
			return railSet("w", target+" AND subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy})
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			allow, decision, err := railAnswer(t, []string{c.tree(railReadOnly)}, railPIPFailed)
			if err != nil {
				t.Fatal(err)
			}
			if allow || decision != "unknown" {
				t.Errorf("allow(read) = %v, decision = %v; want false, unknown", allow, decision)
			}
			write := c.tree("resourceType == 'doc' AND operation == 'write'")
			for _, r := range []struct {
				name      string
				allowRule bool // the rule permits where the operator is true
				denied    bool // the rule reads subject denied
				set       string
			}{
				{"an ALLOW rule over subject denied", true, true, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
					[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})},
				{"a DENY rule over subject allowed", false, false, railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
					[]string{railDenyOver("subject allowed 'write' on resource")})},
			} {
				wantAllow, wantDecision := false, "unknown"
				if c.known {
					// subject denied true, subject allowed false
					wantAllow = r.denied == r.allowRule
					wantDecision = map[bool]string{true: "permit", false: "deny"}[wantAllow]
				}
				allow, decision, err := railAnswer(t, []string{write, r.set}, railPIPFailed)
				if err != nil {
					t.Fatal(err)
				}
				if allow != wantAllow || decision != wantDecision {
					t.Errorf("%s: allow(read) = %v, decision = %v; want %v, %s", r.name, allow, decision, wantAllow,
						wantDecision)
				}
			}
		})
	}
}

// A read under a target that reads subject allowed or denied over a decision
// with a set the agent does not evaluate is denied with the decision
// unknown in check/resource, and check/filter admits no row of it
// (ADR-0099 R1), also where the target reads the resource as well.
func TestAReadUnderATargetOverAnUnknownDecisionIsKeptOutOfTheFilter(t *testing.T) {
	unevaluated := railSet("it", "true", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	write := railSet("w", "resourceType == 'doc' AND operation == 'write'", "DENY_UNLESS_PERMIT", "", nil,
		unevaluated)
	for _, target := range []string{
		railReadOnly + " AND subject allowed 'write' on resource",
		railReadOnly + " AND resource.p == 'a' AND subject allowed 'write' on resource",
		"resource.p == 'b' OR subject allowed 'write' on resource",
		"resource.p == 'b' OR subject denied 'write' on resource",
	} {
		t.Run(target, func(t *testing.T) {
			sets := []string{write, railSet("r", target, "DENY_UNLESS_PERMIT", "",
				[]string{railPolicy("rp", railReadOnly, "")})}
			allow, decision, err := railAnswer(t, sets, railAnswered)
			if err != nil {
				t.Fatal(err)
			}
			if allow || decision != "unknown" {
				t.Errorf("allow(read of p = a) = %v, decision = %v; want false, unknown", allow, decision)
			}
			if fa, _ := filterCalls(t, strings.Join(sets, ",\n"), `{"pips": []}`, "doc", "read", nil); fa.Result != FilterDeny {
				t.Errorf("filter = %s %v, want %s", fa.Result, fa.Text, FilterDeny)
			}
		})
	}
}

// Where the source answers a value that a target over it rejects, the
// decision and subject allowed and denied over it are known, and they are
// what the tree gives on that value: the trees that make them unknown where
// the source failed decide here as the answered value says.
func TestWhereTheSourceAnswersAValueATargetRejectsTheDecisionAndTheOperatorsAreKnown(t *testing.T) {
	denyUnder := func(target string) string {
		return strings.Replace(railDenyPolicy, `"target": "true"`, `"target": `+genJSON(target), 1)
	}
	for _, c := range []struct {
		name   string
		tree   func(target string) string // the set under target, the resource type and the operation
		g      string                     // the value subject.g answers
		permit bool                       // the tree permits; it denies or is not applicable otherwise
	}{
		{"a policy that denies under subject.g == 'x', beside a policy that permits under subject.g == 'y'",
			func(target string) string {
				return railSet("w", target, "DENY_UNLESS_PERMIT", "",
					[]string{denyUnder("subject.g == 'x'"), railPolicy("ap", "subject.g == 'y'", "")})
			}, "y", true},
		{"a PERMIT_UNLESS_DENY set under subject.g != 'z', holding a policy that denies under subject.g == 'x'",
			func(target string) string {
				return railSet("w", target+" AND subject.g != 'z'", "PERMIT_UNLESS_DENY", "",
					[]string{denyUnder("subject.g == 'x'")})
			}, "y", true},
		{"a PERMIT_UNLESS_DENY set under subject.g != 'z', holding a policy that denies under subject.g == 'x', " +
			"the source answering z", func(target string) string {
			return railSet("w", target+" AND subject.g != 'z'", "PERMIT_UNLESS_DENY", "",
				[]string{denyUnder("subject.g == 'x'")})
		}, "z", false},
		{"a set that denies under subject.g == 'x'", func(target string) string {
			return railSet("w", target+" AND subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy})
		}, "y", false},
		{"a PERMIT_UNLESS_DENY set under subject.g != 'z', holding a policy that denies under subject.g != 'x', " +
			"both targets holding", func(target string) string {
			return railSet("w", target+" AND subject.g != 'z'", "PERMIT_UNLESS_DENY", "",
				[]string{denyUnder("subject.g != 'x'")})
		}, "y", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			src := railSource{"sources answered " + c.g, "VALUE " + c.g, false, ""}
			wantDecision := map[bool]string{true: "permit", false: "deny"}[c.permit]
			allow, decision, err := railAnswer(t, []string{c.tree(railReadOnly)}, src)
			if err != nil {
				t.Fatal(err)
			}
			if allow != c.permit || decision != wantDecision {
				t.Errorf("allow(read) = %v, decision = %v; want %v, %s", allow, decision, c.permit, wantDecision)
			}
			// subject allowed is true where the write is permitted, and
			// subject denied where it is not
			write := c.tree("resourceType == 'doc' AND operation == 'write'")
			for _, r := range []struct {
				name      string
				denied    bool // the rule reads subject denied, not subject allowed
				allowRule bool // the rule permits where the operator is true
				set       string
			}{
				{"an ALLOW rule over subject denied", true, true, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
					[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})},
				{"a DENY rule over subject allowed", false, false, railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
					[]string{railDenyOver("subject allowed 'write' on resource")})},
				{"an ALLOW rule over subject allowed", false, true, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
					[]string{railStrictPolicy("rp", "true", "subject allowed 'write' on resource")})},
				{"a DENY rule over subject denied", true, false, railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
					[]string{railDenyOver("subject denied 'write' on resource")})},
			} {
				operator := c.permit != r.denied
				wantAllow := operator == r.allowRule
				wantDecision := map[bool]string{true: "permit", false: "deny"}[wantAllow]
				allow, decision, err := railAnswer(t, []string{write, r.set}, src)
				if err != nil {
					t.Fatal(err)
				}
				if allow != wantAllow || decision != wantDecision {
					t.Errorf("%s: allow(read) = %v, decision = %v; want %v, %s", r.name, allow, decision, wantAllow,
						wantDecision)
				}
			}
		})
	}
}

// A write decision of a set that denies under a target over a failed PIP,
// beside a set whose target is a resource predicate OR a predicate over the
// same PIP, permits the write on the rows the resource predicate matches, and
// the read guarded by subject denied is denied there in check/resource.
// check/filter admits no row of that read (ADR-0099 R1), though which
// disjunct of the target holds is not known before the row.
func TestAPermitUnderATargetThatOrsAResourcePredicateWithAFailedSourceKeepsTheReadOutOfTheFilter(t *testing.T) {
	const pips = `{"pips": [{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"}]}`
	sets := []string{
		railSet("w", "resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'", "DENY_OVERRIDES", "",
			[]string{railDenyPolicy}),
		railSet("wp", "resourceType == 'doc' AND operation == 'write'", "DENY_UNLESS_PERMIT", "", nil,
			railSet("wq", "resource.p == 'a' OR subject.g == 'y'", "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy})),
		railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
			[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")}),
	}
	allow, decision, err := railAnswer(t, sets, railPIPFailed)
	if err != nil {
		t.Fatal(err)
	}
	if allow || decision != "deny" {
		t.Errorf("allow(read) of a resource whose p is a = %v, decision = %v; want false, deny", allow, decision)
	}
	fa, _ := filterCalls(t, strings.Join(sets, ",\n"), pips, "doc", "read", map[string]fixedAnswer{"g": {}})
	if fa.Result != FilterDeny {
		t.Errorf("filter = %s %v, want %s", fa.Result, fa.Text, FilterDeny)
	}
}

// In check/filter a target that reads the resource is known on each row, so
// a write decision that denies only on the rows its target matches is a
// denial or not applicable on each row: subject denied over it is true, and
// subject allowed false, on every row, and the read filter admits every row.
// So it does beside a node that can deny under a target over a PIP, where
// that target does not apply: a set for another resource type whose PIP
// failed, or a write set whose PIP answered a value its target rejects.
func TestAWriteDecisionThatDeniesUnderAResourceTargetLeavesSubjectAllowedAndDeniedKnownInTheFilter(t *testing.T) {
	const pips = `{"pips": [{"tenantId": "t1", "name": "subject.g", "pipType": "GENERAL", "url": "http://g"}]}`
	denyRule := `{"policyId": "drp", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1",
		"rules": [{"ruleId": "drr", "target": "resource.d == 'y'", "effect": "DENY", "tenantId": "t1"}]}`
	for _, w := range []struct{ name, set string }{
		{"a DENY rule under the target", railSet("w", "resourceType == 'doc' AND operation == 'write'",
			"DENY_OVERRIDES", "", []string{denyRule})},
		{"a set that denies under the target", railSet("w",
			"resourceType == 'doc' AND operation == 'write' AND resource.d == 'y'", "DENY_OVERRIDES", "",
			[]string{railDenyPolicy})},
	} {
		for _, r := range []struct{ name, set string }{
			{"subject denied", railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})},
			{"subject allowed", railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
				[]string{railDenyOver("subject allowed 'write' on resource")})},
		} {
			for _, b := range []struct {
				name, set string
				answer    fixedAnswer
			}{
				{"alone", "", fixedAnswer{}},
				{"beside a set for another resource type under a target over a PIP that failed",
					railSet("o", "resourceType == 'other' AND subject.g == 'x'", "DENY_OVERRIDES", "",
						[]string{railDenyPolicy}), fixedAnswer{}},
				{"beside a write set under a target over a PIP that answered another value",
					railSet("w2", "resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'",
						"DENY_OVERRIDES", "", []string{railDenyPolicy}), fixedAnswer{http.StatusOK, `"y"`}},
			} {
				t.Run(r.name+" over "+w.name+", "+b.name, func(t *testing.T) {
					sets := w.set + ",\n" + r.set
					if b.set != "" {
						sets += ",\n" + b.set
					}
					fa, _ := filterCalls(t, sets, pips, "doc", "read", map[string]fixedAnswer{"g": b.answer})
					if fa.Result != FilterAllow {
						t.Errorf("filter = %s %v, want %s", fa.Result, fa.Text, FilterAllow)
					}
				})
			}
		}
	}
}

// A target that reads subject allowed or denied over a decision with a node
// the agent never evaluates is an unknown value (item 4 of ADR-0098), not a
// false one: the node under it may permit and may deny. So a write decision
// with such a target is unknown, and subject allowed and subject denied over
// it are unknown too, whether the node under the target permits or denies.
// Where the decision the target reads is known, so is the target, and the
// operators keep their values. A DENY rule whose condition is such an unknown
// value, in a DENY_OVERRIDES policy, makes the write decision a denial in
// one case and not applicable in the other, so both operators stay known.
func TestSubjectAllowedAndDeniedOverADecisionWithAnUnknownTargetAreUnknown(t *testing.T) {
	const knownWrite = "resourceType == 'doc' AND operation == 'write'"
	unevaluated := railSet("it", "true", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	otherUnknown := railSet("o", "resourceType == 'doc' AND operation == 'other'", "DENY_UNLESS_PERMIT", "", nil,
		unevaluated)
	otherDenies := railSet("o", "resourceType == 'doc' AND operation == 'other'", "DENY_OVERRIDES", "",
		[]string{railDenyPolicy})
	denyUnder := func(target string) string {
		return strings.Replace(railDenyPolicy, `"target": "true"`, `"target": `+genJSON(target), 1)
	}
	ruleUnder := func(alg, target, effect string) string {
		return `{"policyId": "rtp", "target": "true", "combiningAlgorithm": "` + alg + `", "tenantId": "t1",
			"rules": [{"ruleId": "rtr", "target": ` + genJSON(target) + `, "effect": "` + effect + `", "tenantId": "t1"}]}`
	}
	type readers struct{ denied, allowed bool }
	for _, c := range []struct {
		name  string
		write []string
		want  *readers   // nil where both are unknown
		src   railSource // railAnswered where empty
	}{
		{"an ALLOW rule whose target is subject allowed", []string{railSet("w", knownWrite, "DENY_UNLESS_PERMIT", "",
			[]string{ruleUnder("DENY_UNLESS_PERMIT", "subject allowed 'other' on resource", "ALLOW")}), otherUnknown},
			nil, railSource{}},
		{"a DENY rule whose target is subject allowed, in a PERMIT_UNLESS_DENY policy", []string{railSet("w",
			knownWrite, "DENY_UNLESS_PERMIT", "",
			[]string{ruleUnder("PERMIT_UNLESS_DENY", "subject allowed 'other' on resource", "DENY")}), otherUnknown},
			nil, railSource{}},
		{"a set under subject allowed that permits beside a set that denies under a target over a failed PIP",
			[]string{railSet("w", knownWrite, "DENY_UNLESS_PERMIT", "", nil, railSet("u",
				"subject allowed 'other' on resource", "DENY_OVERRIDES", "", []string{railAllowPolicy},
				railSet("f", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy}))), otherUnknown},
			nil, railPIPFailed},
		{"a PERMIT_UNLESS_DENY set under subject allowed over a set that denies under a target over a failed PIP",
			[]string{railSet("w", knownWrite, "DENY_UNLESS_PERMIT", "", nil, railSet("u",
				"subject allowed 'other' on resource", "PERMIT_UNLESS_DENY", "", nil,
				railSet("f", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy}))), otherUnknown},
			nil, railPIPFailed},
		{"a policy that permits under subject allowed in a DENY_OVERRIDES set, beside a set that denies under a " +
			"target over a failed PIP", []string{railSet("w", knownWrite, "DENY_OVERRIDES", "",
			[]string{railPolicy("ap", "subject allowed 'other' on resource", "")},
			railSet("f", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy})), otherUnknown},
			nil, railPIPFailed},
		{"a policy that permits under subject allowed", []string{railSet("w", knownWrite, "DENY_UNLESS_PERMIT", "",
			[]string{railPolicy("ap", "subject allowed 'other' on resource", "")}), otherUnknown}, nil, railSource{}},
		{"a policy that permits under subject denied", []string{railSet("w", knownWrite, "DENY_UNLESS_PERMIT", "",
			[]string{railPolicy("ap", "subject denied 'other' on resource", "")}), otherUnknown}, nil, railSource{}},
		{"a set that permits under subject allowed", []string{railSet("w",
			knownWrite+" AND subject allowed 'other' on resource", "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy}),
			otherUnknown}, nil, railSource{}},
		{"a policy that denies under subject allowed, in a PERMIT_UNLESS_DENY set", []string{railSet("w", knownWrite,
			"PERMIT_UNLESS_DENY", "", []string{denyUnder("subject allowed 'other' on resource")}), otherUnknown}, nil, railSource{}},
		{"a set that denies under subject allowed, beside a policy that permits under DENY_OVERRIDES", []string{
			railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{railAllowPolicy}, railSet("d",
				"subject allowed 'other' on resource", "DENY_OVERRIDES", "", []string{railDenyPolicy})), otherUnknown}, nil, railSource{}},
		{"a DENY rule over subject allowed in a DENY_OVERRIDES policy", []string{railSet("w", knownWrite,
			"DENY_OVERRIDES", "", []string{`{"policyId": "drp", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES",
			"tenantId": "t1", "rules": [{"ruleId": "drr", "target": "true",
			"condition": "subject allowed 'other' on resource", "effect": "DENY", "tenantId": "t1"}]}`}), otherUnknown},
			&readers{true, false}, railSource{}},
		{"a DENY rule over subject allowed in a DENY_OVERRIDES policy, beside a set that denies under a target " +
			"over a failed PIP", []string{railSet("w", knownWrite, "DENY_OVERRIDES", "", []string{`{"policyId": "drp",
			"target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1", "rules": [{"ruleId": "drr",
			"target": "true", "condition": "subject allowed 'other' on resource", "effect": "DENY", "tenantId": "t1"}]}`},
			railSet("f", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{railDenyPolicy})), otherUnknown},
			&readers{true, false}, railPIPFailed},
		{"control: a policy that permits under subject allowed, over a decision that denies", []string{railSet("w",
			knownWrite, "DENY_UNLESS_PERMIT", "", []string{railPolicy("ap", "subject allowed 'other' on resource", "")}),
			otherDenies}, &readers{true, false}, railSource{}},
		{"control: a policy that permits under subject denied, over a decision that denies", []string{railSet("w",
			knownWrite, "DENY_UNLESS_PERMIT", "", []string{railPolicy("ap", "subject denied 'other' on resource", "")}),
			otherDenies}, &readers{false, true}, railSource{}},
		{"control: a policy that denies under subject allowed in a PERMIT_UNLESS_DENY set, over a decision that " +
			"denies", []string{railSet("w", knownWrite, "PERMIT_UNLESS_DENY", "",
			[]string{denyUnder("subject allowed 'other' on resource")}), otherDenies}, &readers{false, true}, railSource{}},
	} {
		for _, r := range []struct {
			name      string
			denied    bool // the rule reads subject denied, not subject allowed
			allowRule bool // the rule permits where the operator is true
			set       string
		}{
			{"an ALLOW rule over subject denied", true, true, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})},
			{"a DENY rule over subject allowed", false, false, railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
				[]string{railDenyOver("subject allowed 'write' on resource")})},
			{"an ALLOW rule over subject allowed", false, true, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject allowed 'write' on resource")})},
			{"a DENY rule over subject denied", true, false, railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
				[]string{railDenyOver("subject denied 'write' on resource")})},
		} {
			t.Run(c.name+", "+r.name, func(t *testing.T) {
				wantAllow, wantDecision := false, "unknown"
				if c.want != nil {
					v := c.want.allowed
					if r.denied {
						v = c.want.denied
					}
					wantAllow = v == r.allowRule
					wantDecision = "deny"
					if wantAllow {
						wantDecision = "permit"
					}
				}
				src := c.src
				if src.g == "" {
					src = railAnswered
				}
				allow, decision, err := railAnswer(t, append(slices.Clone(c.write), r.set), src)
				if err != nil {
					t.Fatal(err)
				}
				if allow != wantAllow || decision != wantDecision {
					t.Errorf("allow(read) = %v, decision = %v; want %v, %s", allow, decision, wantAllow, wantDecision)
				}
			})
		}
	}
}

// A target that is the disjunction of a comparison over a failed PIP and
// subject allowed over a decision with a node the agent never evaluates may be
// true whatever the failed value is: the node may permit. So the decision
// under such a target is unknown, and subject allowed and subject denied over
// it are unknown too. The same holds where subject allowed sits beside a
// comparison over another PIP that answered and holds. Where that comparison
// does not hold, only the failed disjunct is left, and the set under the
// target denies (ADR-0099 R10). Where the decision subject allowed reads
// permits, the target is true and the operators are known.
func TestATargetWithADisjunctOverAFailedPIPAndOneOverAnUnknownDecisionIsUnknown(t *testing.T) {
	const knownWrite = "resourceType == 'doc' AND operation == 'write'"
	unevaluated := railSet("it", "true", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	mid := func(second string) string {
		return railSet("m", "subject.g == 'x' OR "+second, "DENY_UNLESS_PERMIT", "",
			[]string{railStrictPolicy("mp", "resourceType == 'doc' AND operation == 'mid'", "")})
	}
	const alone, withH = "subject allowed 'write' on resource", "subject.h == 'y' AND subject allowed 'write' on resource"
	unknownWrite := railSet("w", knownWrite, "DENY_UNLESS_PERMIT", "", nil, unevaluated)
	permitWrite := railSet("w", knownWrite, "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy})
	type midDecision int
	const (
		midUnknown midDecision = iota
		midPermits
		midDenies
	)
	for _, c := range []struct {
		name   string
		write  string
		second string
		h      string // the answer of subject.h, "" where the tree does not read it
		want   midDecision
	}{
		{"over a decision with a node the agent never evaluates", unknownWrite, alone, "", midUnknown},
		{"control: over a decision that permits", permitWrite, alone, "", midPermits},
		{"beside a comparison over another PIP that answered and holds, over a decision with a node the agent " +
			"never evaluates", unknownWrite, withH, "y", midUnknown},
		{"control: beside a comparison over another PIP that answered and does not hold, over a decision with a " +
			"node the agent never evaluates", unknownWrite, withH, "z", midDenies},
		{"control: beside a comparison over another PIP that answered and holds, over a decision that permits",
			permitWrite, withH, "y", midPermits},
	} {
		for _, r := range []struct {
			name      string
			denied    bool // the rule reads subject denied, not subject allowed
			allowRule bool // the rule permits where the operator is true
			set       string
		}{
			{"an ALLOW rule over subject denied", true, true, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject denied 'mid' on resource")})},
			{"a DENY rule over subject allowed", false, false, railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
				[]string{railDenyOver("subject allowed 'mid' on resource")})},
			{"an ALLOW rule over subject allowed", false, true, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject allowed 'mid' on resource")})},
			{"a DENY rule over subject denied", true, false, railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
				[]string{railDenyOver("subject denied 'mid' on resource")})},
		} {
			t.Run(c.name+", "+r.name, func(t *testing.T) {
				wantAllow, wantDecision := false, "unknown"
				if c.want != midUnknown {
					// subject allowed 'mid' is true where mid permits, and
					// subject denied 'mid' where it denies
					wantAllow = (r.denied == (c.want == midDenies)) == r.allowRule
					wantDecision = "deny"
					if wantAllow {
						wantDecision = "permit"
					}
				}
				allow, decision, err := railAnswerWith(t, []string{c.write, mid(c.second), r.set}, railPIPFailed, c.h)
				if err != nil {
					t.Fatal(err)
				}
				if allow != wantAllow || decision != wantDecision {
					t.Errorf("allow(read) = %v, decision = %v; want %v, %s", allow, decision, wantAllow, wantDecision)
				}
			})
		}
	}
}

// A target that reads a failed PIP in each of two passes of an iterate may
// hold in one pass and not in the other. Under DENY_OVERRIDES the tree below
// denies in domain a and permits in domain b, so the case where the target
// holds only in domain b permits, while reading the target in both passes
// alike gives a denial or not applicable. The decision and subject allowed
// and denied over it are unknown there. Where the PIP answers, the target
// holds in one pass and the decision is known. The decision of the request
// itself is unknown too where the target reads the failed PIP in two passes
// and one case of them permits.
func TestATargetOverAFailedPIPInTwoPassesMakesTheDecisionUnknown(t *testing.T) {
	t.Parallel()
	policy := `{"policyId": "p", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1",
		"rules": [{"ruleId": "d", "effect": "DENY", "condition": "subject.permissionScope.domain == 'a'", "tenantId": "t1"},
		{"ruleId": "a", "effect": "ALLOW", "condition": "subject.permissionScope.domain == 'b'", "tenantId": "t1"}]}`
	inner := railSet("inner", "subject.permissionScope.domain == 'a' AND subject.g == 'x' OR "+
		"subject.permissionScope.domain == 'b' AND subject.g == 'y'", "DENY_OVERRIDES", "", []string{policy})
	write := railSet("w", "resourceType == 'doc' AND operation == 'write'", "DENY_OVERRIDES",
		`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, nil, inner)
	type readers struct{ denied, allowed bool }
	for _, c := range []struct {
		src  railSource
		want *readers // nil where both are unknown
	}{
		{railPIPFailedInDomainsAB, nil},
		{railSource{"subject.g failed, passes in domains a, c, and b", "ERROR", false, "a,c,b"}, nil},
		{railSource{"control: subject.g is x, the target holds in domain a", "VALUE x", false, "a,b"},
			&readers{true, false}},
		{railSource{"control: subject.g is y, the target holds in domain b", "VALUE y", false, "a,b"},
			&readers{false, true}},
	} {
		for _, r := range []struct {
			name      string
			denied    bool // the rule reads subject denied, not subject allowed
			allowRule bool // the rule permits where the operator is true
			set       string
		}{
			{"an ALLOW rule over subject denied", true, true, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})},
			{"a DENY rule over subject allowed", false, false, railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
				[]string{railDenyOver("subject allowed 'write' on resource")})},
			{"an ALLOW rule over subject allowed", false, true, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject allowed 'write' on resource")})},
			{"a DENY rule over subject denied", true, false, railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
				[]string{railDenyOver("subject denied 'write' on resource")})},
		} {
			t.Run(c.src.name+", "+r.name, func(t *testing.T) {
				wantAllow, wantDecision := false, "unknown"
				if c.want != nil {
					v := c.want.allowed
					if r.denied {
						v = c.want.denied
					}
					wantAllow = v == r.allowRule
					wantDecision = "deny"
					if wantAllow {
						wantDecision = "permit"
					}
				}
				allow, decision, err := railAnswer(t, []string{write, r.set}, c.src)
				if err != nil {
					t.Fatal(err)
				}
				if allow != wantAllow || decision != wantDecision {
					t.Errorf("allow(read) = %v, decision = %v; want %v, %s", allow, decision, wantAllow, wantDecision)
				}
			})
		}
	}
	// control: the iterate sits under a target that is false, beside a
	// policy that denies, so the write decision is a known denial
	t.Run("control: the iterate under a target that is false, beside a policy that denies", func(t *testing.T) {
		write := railSet("w", "resourceType == 'doc' AND operation == 'write'", "DENY_OVERRIDES", "",
			[]string{railDenyPolicy}, railSet("o", "resourceType == 'other'", "DENY_OVERRIDES",
				`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, nil, inner))
		allow, decision, err := railAnswer(t, []string{write, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
			[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})}, railPIPFailedInDomainsAB)
		if err != nil {
			t.Fatal(err)
		}
		if !allow || decision != "permit" {
			t.Errorf("allow(read) = %v, decision = %v; want true, permit", allow, decision)
		}
	})
	// control: a target over the failed PIP that reads no pass has one value
	// in every pass that reaches it, also under a target that reads the
	// pass, so the write decision is a denial or not applicable, and subject
	// denied is true either way
	const eitherDomain = "subject.permissionScope.domain == 'a' OR subject.permissionScope.domain == 'b'"
	for _, c := range []struct{ name, inner string }{
		{"control: a target over the failed PIP that reads no pass",
			railSet("inner", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{policy})},
		{"control: a target over the failed PIP that reads no pass, under a set target that reads the pass",
			railSet("d", eitherDomain, "DENY_OVERRIDES", "", nil,
				railSet("inner", "subject.g == 'x'", "DENY_OVERRIDES", "", []string{policy}))},
		{"control: an ALLOW rule target over the failed PIP that reads no pass, under a policy target that " +
			"reads the pass", railSet("inner", "true", "DENY_OVERRIDES", "", []string{`{"policyId": "rt",
			"target": ` + genJSON(eitherDomain) + `, "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
			"rules": [{"ruleId": "rtr", "target": "subject.g == 'x'",
			"condition": "subject.permissionScope.domain == 'b'", "effect": "ALLOW", "tenantId": "t1"}]}`})},
	} {
		t.Run(c.name, func(t *testing.T) {
			write := railSet("w", "resourceType == 'doc' AND operation == 'write'", "DENY_OVERRIDES",
				`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, nil, c.inner)
			allow, decision, err := railAnswer(t, []string{write, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})}, railPIPFailedInDomainsAB)
			if err != nil {
				t.Fatal(err)
			}
			if !allow || decision != "permit" {
				t.Errorf("allow(read) = %v, decision = %v; want true, permit", allow, decision)
			}
		})
	}
	// the read's own decision, over an iterate under PERMIT_OVERRIDES of a
	// set that denies where nothing permits: the pass in domain a denies,
	// and the pass in domain b permits only where the target holds there,
	// so the read is permitted where the target holds only in domain b. It
	// is unknown where the target reads the failed PIP in two passes, and
	// the denial of ADR-0099 R10 where it reads it in one
	read := railSet("w", railReadOnly, "DENY_OVERRIDES",
		`{"foreach": "subject.permissionScope", "combiningAlgorithm": "PERMIT_OVERRIDES"}`, nil,
		railSet("s", "true", "DENY_UNLESS_PERMIT", "", nil, inner))
	for _, c := range []struct {
		src          railSource
		wantDecision string
	}{
		{railPIPFailedInDomainsAB, "unknown"},
		{railSource{"control: subject.g failed, one pass in domain a", "ERROR", false, "a"}, "deny"},
	} {
		t.Run("the read's own decision, "+c.src.name, func(t *testing.T) {
			allow, decision, err := railAnswer(t, []string{read}, c.src)
			if err != nil {
				t.Fatal(err)
			}
			if allow || decision != c.wantDecision {
				t.Errorf("allow(read) = %v, decision = %v; want false, %s", allow, decision, c.wantDecision)
			}
		})
	}
}

// A target over a failed PIP on a node that cannot deny reads the same in
// both cases of the bounds: the node is not applicable whether the target is
// read as ADR-0099 R10 reads it or as false. So such a target, also one
// unknown in two passes of an iterate, makes the decision unknown only
// together with a target of a node that can deny that is unknown on the
// request. A set that denies under a target over the PIP but is for another
// resource type adds none, nor does a DENY rule whose condition is false, and
// the decision stays known. A policy of ALLOW rules that denies where none
// applies, or an iterate of ALLOW rules, can deny, and with one under a
// target over the PIP the decision is unknown.
func TestATargetOfANodeThatCannotDenyCountsOnlyBesideAFailedDenial(t *testing.T) {
	t.Parallel()
	const knownWrite = "resourceType == 'doc' AND operation == 'write'"
	const either = "subject.permissionScope.domain == 'a' AND subject.g == 'x' OR " +
		"subject.permissionScope.domain == 'b' AND subject.g == 'y'"
	allowRule := `{"policyId": "ar", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"rules": [{"ruleId": "arr", "target": ` + genJSON(either) + `, "effect": "ALLOW", "tenantId": "t1"}]}`
	allowOnly := `{"policyId": "ao", "target": ` + genJSON(either) + `, "combiningAlgorithm": "PERMIT_OVERRIDES",
		"tenantId": "t1", "rules": [{"ruleId": "aor", "target": "true", "effect": "ALLOW", "tenantId": "t1"}]}`
	iterate := func(policy string) string {
		return railSet("it", "true", "DENY_OVERRIDES",
			`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, []string{policy})
	}
	denyFor := func(resourceType string) string {
		return railSet("d", "resourceType == '"+resourceType+"' AND subject.g == 'z'", "DENY_OVERRIDES", "",
			[]string{railDenyPolicy})
	}
	type readers struct{ denied, allowed bool }
	for _, c := range []struct {
		name string
		kids []string
		want *readers // nil where both are unknown
		tops []string // sets beside the write set
	}{
		{"an ALLOW rule under a target over the PIP in two passes, beside a set for another resource type that " +
			"denies under a target over it", []string{iterate(allowRule), denyFor("other")}, &readers{true, false}, nil},
		{"a policy of ALLOW rules under a target over the PIP in two passes, beside a set for another resource " +
			"type that denies under a target over it", []string{iterate(allowOnly), denyFor("other")},
			&readers{true, false}, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside a set that denies under a target over it",
			[]string{iterate(allowRule), denyFor("doc")}, nil, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside a DENY rule whose condition is false " +
			"under a target over it", []string{iterate(allowRule), railSet("d", "true", "DENY_OVERRIDES", "",
			[]string{`{"policyId": "fd", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1",
			"rules": [{"ruleId": "fdr", "target": "subject.g == 'z'", "condition": "false", "effect": "DENY",
			"tenantId": "t1"}]}`})}, &readers{true, false}, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside a policy of ALLOW rules that denies " +
			"where none applies and whose rule always applies, under a target over it", []string{iterate(allowRule),
			unlessPermitUnder("")}, &readers{true, false}, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside a policy of ALLOW rules that denies " +
			"where none applies and whose rule applies on the request, under a target over it",
			[]string{iterate(allowRule), unlessPermitUnder("resource.p == 'a'")}, &readers{true, false}, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside a policy of ALLOW rules that denies " +
			"where none applies and whose rule does not apply on the request, under a target over it",
			[]string{iterate(allowRule), unlessPermitUnder("resource.p == 'b'")}, nil, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside an iterate of ALLOW rules under a " +
			"target over it that permit in every pass", []string{iterate(allowRule),
			allowIterateUnder("PERMIT_OVERRIDES", "true")},
			&readers{true, false}, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside an iterate under PERMIT_OVERRIDES of " +
			"ALLOW rules under a target over it that permit in no pass", []string{iterate(allowRule),
			allowIterateUnder("PERMIT_OVERRIDES", "subject.permissionScope.domain == 'c'")}, &readers{true, false}, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside an iterate under DENY_UNLESS_PERMIT of " +
			"ALLOW rules under a target over it that permit in no pass", []string{iterate(allowRule),
			allowIterateUnder("DENY_UNLESS_PERMIT", "subject.permissionScope.domain == 'c'")}, nil, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside a DENY rule under a target over it " +
			"whose condition is false on the request", []string{iterate(allowRule), denyRuleSet("resource.p == 'b'")},
			&readers{true, false}, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside a DENY rule under a target over it " +
			"whose condition is true on the request", []string{iterate(allowRule), denyRuleSet("resource.p == 'a'")},
			nil, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside a DENY rule under a target over it " +
			"whose condition reads the failed PIP", []string{iterate(allowRule), denyRuleSet("subject.g == 'q'")}, nil, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside DENY rules under a target over it in " +
			"the passes whose condition is false in every pass", []string{iterate(allowRule),
			railSet("di", "true", "DENY_OVERRIDES",
				`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, []string{
					denyRulePolicy("subject.permissionScope.domain == 'c'")})}, &readers{true, false}, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside DENY rules under a target over it in " +
			"the passes whose condition is true in one pass", []string{iterate(allowRule),
			railSet("di", "true", "DENY_OVERRIDES",
				`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`, []string{
					denyRulePolicy("subject.permissionScope.domain == 'a'")})}, nil, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside a set under a target over it whose " +
			"policy of a DENY rule is under a target false on the request", []string{iterate(allowRule),
			denyPolicyUnder("resource.p == 'b'")}, &readers{true, false}, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside a set under a target over it whose " +
			"policy of a DENY rule is under a target true on the request", []string{iterate(allowRule),
			denyPolicyUnder("resource.p == 'a'")}, nil, nil},
		{"an ALLOW rule under a target over the PIP in two passes, beside a DENY rule under a target over it " +
			"whose condition reads a decision that is unknown without a failed value", []string{iterate(allowRule),
			denyRuleSet("subject allowed 'other' on resource")}, nil, []string{railSet("o",
			"resourceType == 'doc' AND operation == 'other'", "DENY_UNLESS_PERMIT",
			`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})}},
	} {
		for _, r := range []struct {
			name      string
			denied    bool // the rule reads subject denied, not subject allowed
			allowRule bool // the rule permits where the operator is true
			set       string
		}{
			{"an ALLOW rule over subject denied", true, true, railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "true", "subject denied 'write' on resource")})},
			{"a DENY rule over subject allowed", false, false, railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
				[]string{railDenyOver("subject allowed 'write' on resource")})},
		} {
			t.Run(c.name+", "+r.name, func(t *testing.T) {
				wantAllow, wantDecision := false, "unknown"
				if c.want != nil {
					v := c.want.allowed
					if r.denied {
						v = c.want.denied
					}
					wantAllow = v == r.allowRule
					wantDecision = "deny"
					if wantAllow {
						wantDecision = "permit"
					}
				}
				write := railSet("w", knownWrite, "DENY_OVERRIDES", "", nil, c.kids...)
				allow, decision, err := railAnswer(t, append([]string{write, r.set}, c.tops...),
					railPIPFailedInDomainsAB)
				if err != nil {
					t.Fatal(err)
				}
				if allow != wantAllow || decision != wantDecision {
					t.Errorf("allow(read) = %v, decision = %v; want %v, %s", allow, decision, wantAllow, wantDecision)
				}
			})
		}
	}
}

// denyRulePolicy is a policy under DENY_OVERRIDES with one DENY rule under a
// target over subject.g and of the condition given.
func denyRulePolicy(condition string) string {
	return `{"policyId": "fc", "target": "true", "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1",
		"rules": [{"ruleId": "fcr", "target": "subject.g == 'z'", "condition": ` + genJSON(condition) +
		`, "effect": "DENY", "tenantId": "t1"}]}`
}

// denyRuleSet is a set under DENY_OVERRIDES of [denyRulePolicy].
func denyRuleSet(condition string) string {
	return railSet("d", "true", "DENY_OVERRIDES", "", []string{denyRulePolicy(condition)})
}

// denyPolicyUnder is a set under DENY_OVERRIDES and a target over subject.g
// of a policy under the target given with one DENY rule.
func denyPolicyUnder(target string) string {
	return railSet("d", "subject.g == 'z'", "DENY_OVERRIDES", "", []string{`{"policyId": "fp", "target": ` +
		genJSON(target) + `, "combiningAlgorithm": "DENY_OVERRIDES", "tenantId": "t1",
		"rules": [{"ruleId": "fpr", "target": "true", "effect": "DENY", "tenantId": "t1"}]}`})
}

// unlessPermitUnder is a set under DENY_OVERRIDES of a policy under
// DENY_UNLESS_PERMIT and a target over subject.g with one ALLOW rule of the
// condition given, or of no condition where it is empty.
func unlessPermitUnder(condition string) string {
	cond := ""
	if condition != "" {
		cond = `"condition": ` + genJSON(condition) + `, `
	}
	return railSet("d", "true", "DENY_OVERRIDES", "", []string{`{"policyId": "dn", "target": "subject.g == 'z'",
		"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1",
		"rules": [{"ruleId": "dnr", "target": "true", ` + cond + `"effect": "ALLOW", "tenantId": "t1"}]}`})
}

// allowIterateUnder is a set under a target over subject.g that iterates
// over the permission scope under the algorithm given, of a policy under
// PERMIT_OVERRIDES with one ALLOW rule of the target given.
func allowIterateUnder(alg, target string) string {
	return railSet("u", "subject.g == 'z'", "PERMIT_OVERRIDES",
		`{"foreach": "subject.permissionScope", "combiningAlgorithm": "`+alg+`"}`,
		[]string{`{"policyId": "ao", "target": "true", "combiningAlgorithm": "PERMIT_OVERRIDES", "tenantId": "t1",
		"rules": [{"ruleId": "aor", "target": ` + genJSON(target) + `, "effect": "ALLOW", "tenantId": "t1"}]}`})
}

// denyPolicyOf is a policy under DENY_OVERRIDES of the target given with one
// DENY rule of the condition given, or of no condition where it is empty.
func denyPolicyOf(target, condition string) string {
	cond := ""
	if condition != "" {
		cond = `"condition": ` + genJSON(condition) + `, `
	}
	return `{"policyId": "wd", "target": ` + genJSON(target) + `, "combiningAlgorithm": "DENY_OVERRIDES",
		"tenantId": "t1", "rules": [{"ruleId": "wdr", "target": "true", ` + cond + `"effect": "DENY", "tenantId": "t1"}]}`
}

// denyBesideAllow is a policy under alg with a DENY rule of the condition
// given and an ALLOW rule that always applies.
func denyBesideAllow(alg, condition string) string {
	return `{"policyId": "wp", "target": "true", "combiningAlgorithm": "` + alg + `", "tenantId": "t1",
		"rules": [{"ruleId": "wpd", "target": "true", "condition": ` + genJSON(condition) + `, "effect": "DENY",
		"tenantId": "t1"}, {"ruleId": "wpa", "target": "true", "effect": "ALLOW", "tenantId": "t1"}]}`
}

// A set under a target over a failed PIP that permits for sure stays known
// beside a node whose value may depend on an unknown decision, where its
// algorithm makes that value no matter: a certain permit does not depend on
// the unknown value, and ADR-0099 R10 reads the set as not applicable. The
// node is a DENY rule over subject allowed under DENY_UNLESS_PERMIT beside an
// ALLOW rule that always applies, or a set the agent never executes beside a
// policy that always permits.
func TestACertainPermitUnderAFailedTargetIsKnownBesideAnUnknownDecision(t *testing.T) {
	const write = "resourceType == 'doc' AND operation == 'write' AND subject.g == 'x'"
	other := railSet("o", "resourceType == 'doc' AND operation == 'other'", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	unevaluated := railSet("u", "true", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	for _, c := range []struct{ name, set string }{
		{"a DENY rule over subject allowed beside an ALLOW rule that always applies, under DENY_UNLESS_PERMIT",
			railSet("w", write, "DENY_UNLESS_PERMIT", "", []string{denyBesideAllow("DENY_UNLESS_PERMIT",
				"subject allowed 'other' on resource")})},
		{"a set the agent never executes beside a policy that always permits, under DENY_UNLESS_PERMIT",
			railSet("w", write, "DENY_UNLESS_PERMIT", "", []string{railAllowPolicy}, unevaluated)},
	} {
		t.Run(c.name, func(t *testing.T) {
			read := railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "subject denied 'write' on resource", "")})
			allow, decision, err := railAnswer(t, []string{c.set, other, read}, railPIPFailed)
			if err != nil {
				t.Fatal(err)
			}
			if !allow || decision != "permit" {
				t.Errorf("allow(read) = %v, decision = %v; want true, permit", allow, decision)
			}
		})
	}
}

// railDenyOver is a policy under PERMIT_UNLESS_DENY with one DENY rule of the
// condition given.
func railDenyOver(condition string) string {
	return `{"policyId": "dp", "target": "true", "combiningAlgorithm": "PERMIT_UNLESS_DENY", "tenantId": "t1",
		"rules": [{"ruleId": "dr", "target": "true", "condition": ` + genJSON(condition) +
		`, "effect": "DENY", "tenantId": "t1"}]}`
}

// In check/filter an iterate whose permission scope failed vetoes the rows
// a neighbour allows, as its failed value denies the resource in
// check/resource, while an iterate the agent never executes leaves them to
// the neighbour.
func TestTheFilterVetoesOnlyForAnIterateWhoseScopeFailed(t *testing.T) {
	for _, c := range []struct {
		name, foreach string
		want          string
	}{
		{"an iterate over a permission scope that failed", "subject.permissionScope", FilterDeny},
		{"an iterate over subject.roles", "subject.roles", FilterAllow},
	} {
		t.Run(c.name, func(t *testing.T) {
			it := railSet("f", railReadOnly, "DENY_UNLESS_PERMIT",
				`{"foreach": "`+c.foreach+`", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
			fa, _ := filterCallsIn(t, railAllowSet+",\n"+it, `{"pips": []}`, "doc", "read", nil, &Scope{Failed: true})
			if fa.Result != c.want {
				t.Errorf("filter = %s %v, want %s", fa.Result, fa.Text, c.want)
			}
		})
	}
}

// failedInPassesModule is the module of a read under an iterate over the
// permission scope whose set reads subject.g in a target that also reads the
// pass, with the PIPs of pips.
func failedInPassesModule(t *testing.T, pips string) *Module {
	t.Helper()
	return passesModule(t, pips, "")
}

// passesModule is [failedInPassesModule] whose DENY rule under the target
// over subject.g has the condition deny, where deny is not empty.
func passesModule(t *testing.T, pips, deny string) *Module {
	t.Helper()
	return passesModuleAllowing(t, pips, deny, "")
}

// passesModuleAllowing is [passesModule] whose ALLOW rule beside the DENY
// rule has the condition allow, where allow is not empty.
func passesModuleAllowing(t *testing.T, pips, deny, allow string) *Module {
	t.Helper()
	return passesModuleOf(t, pips, passesShape{deny: deny, allow: allow})
}

// passesShape varies [passesModule]. alg combines the DENY and the ALLOW
// rule in their policy, and innerAlg the policy in the set above it, both
// DENY_OVERRIDES where empty; deny and allow are the rules' conditions, the
// defaults of [passesModule] where empty; policyTarget is the policy's
// target, true where empty. Where onRule is set, the target over subject.g
// is the DENY rule's, and the set above the policy has none. Where targetAnd
// is not empty, each disjunct of the target over subject.g also reads it in
// a conjunct.
type passesShape struct {
	alg, innerAlg, deny, allow, policyTarget, targetAnd string
	onRule                                              bool
}

// passesModuleOf is [passesModule] of the shape s.
func passesModuleOf(t *testing.T, pips string, s passesShape) *Module {
	t.Helper()
	or := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	and := ""
	if s.targetAnd != "" {
		and = " AND " + s.targetAnd
	}
	either := "subject.permissionScope.domain == 'a' AND subject.g == 'x'" + and + " OR " +
		"subject.permissionScope.domain == 'b' AND subject.g == 'y'" + and
	setTarget, ruleTarget := either, "true"
	if s.onRule {
		setTarget, ruleTarget = "true", either
	}
	policy := `{"policyId": "p", "target": ` + genJSON(or(s.policyTarget, "true")) + `, "combiningAlgorithm": "` +
		or(s.alg, "DENY_OVERRIDES") + `", "tenantId": "t1",
		"rules": [{"ruleId": "d", "effect": "DENY", "target": ` + genJSON(ruleTarget) + `, "condition": ` +
		genJSON(or(s.deny, "subject.permissionScope.domain == 'a'")) + `, "tenantId": "t1"},
		{"ruleId": "a", "effect": "ALLOW", "condition": ` +
		genJSON(or(s.allow, "subject.permissionScope.domain == 'b'")) + `, "tenantId": "t1"}]}`
	inner := railSet("inner", setTarget, or(s.innerAlg, "DENY_OVERRIDES"), "", []string{policy})
	read := railSet("w", railReadOnly, "DENY_OVERRIDES",
		`{"foreach": "subject.permissionScope", "combiningAlgorithm": "PERMIT_OVERRIDES"}`, nil,
		railSet("s", "true", "DENY_UNLESS_PERMIT", "", nil, inner))
	exp, err := policyir.FromRegular([]byte(`{"policySets": [`+read+`]}`), []byte(pips))
	if err != nil {
		t.Fatalf("FromRegular: %v", err)
	}
	m, err := Generate(exp.Trees["t1"], table(t), agentOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	return m
}

// A bulk request whose items read a target over a failed value in the passes
// of an iterate answers each item as its request alone, where the bulk
// request decides the searches of the passes once. Where the target itself
// reads the resource, the search for a pass where it is unknown is read in
// every item; where what decides whether the target's node may deny reads the
// resource, the search for a pass where it may deny is: the condition of a DENY
// rule below the target or of a DENY rule whose own target it is, or, under
// DENY_UNLESS_PERMIT, an ALLOW rule or a policy target, whose permit takes
// the denial away.
func TestABulkItemOverATargetUnknownInPassesAnswersAsItsRequestAlone(t *testing.T) {
	const never = "subject.permissionScope.domain == 'q'"
	for _, c := range []struct {
		name  string
		shape passesShape
	}{
		{"no rule reads the resource", passesShape{}},
		{"the DENY rule under the target reads the resource", passesShape{deny: "resource.a == 'v1'"}},
		{"the ALLOW rule under the target reads the resource, under DENY_UNLESS_PERMIT", passesShape{
			alg: "DENY_UNLESS_PERMIT", deny: never,
			allow: "subject.permissionScope.domain == 'a' AND resource.a == 'v1'"}},
		{"the DENY rule whose target it is reads the resource", passesShape{deny: "resource.a == 'v1'",
			onRule: true}},
		{"the target itself reads the resource", passesShape{targetAnd: "resource.a == 'v1'"}},
		{"the target of a policy that permits under the target reads the resource, under DENY_UNLESS_PERMIT",
			passesShape{innerAlg: "DENY_UNLESS_PERMIT", alg: "DENY_UNLESS_PERMIT", deny: never,
				allow: "subject.permissionScope.domain == 'a'", policyTarget: "resource.a == 'v1'"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, domains := range [][]string{{"a"}, {"a", "c"}, {"a", "a", "c"}, {"c", "c"}} {
				m := passesModuleOf(t, `{"pips": []}`, c.shape)
				shared := Request{Values: map[string]Resolved{`["subj","g"]`: resolved(t, "ERROR", "")}, Scope: &Scope{}}
				for _, d := range domains {
					shared.Scope.Passes = append(shared.Scope.Passes, map[string]Resolved{
						`["subj","permissionScope.domain"]`: resolved(t, "VALUE", genJSON(d))})
				}
				checkBulk(t, m, shared, `{"operation": "read", "type": "doc", "resource": {"a": "v0"}}`,
					`{"operation": "read", "type": "doc", "resource": {"a": "v1"}}`)
			}
		})
	}
}

// A set under a target over a failed PIP whose ALLOW rule reads, in its
// condition, a decision that may permit through a set the agent does not
// evaluate, may permit: that decision is an unknown value, not a failed one
// (ADR-0098 item 4), so a read under subject denied over the set's decision
// is unknown, as it is where the PIP answers. The same holds where a policy
// target or a rule target reads the decision, where a DENY rule reads it in a
// policy whose permit needs no rule to deny (PERMIT_UNLESS_DENY,
// DENY_OVERRIDES), and where the rule's own target reads the failed PIP. A
// child that may only deny through such a decision makes its parent uncertain
// too, where the parent permits beside it (a policy that always permits under
// DENY_OVERRIDES) or permits unless it denies (PERMIT_UNLESS_DENY), whether
// the decision is read by a policy target, a set target, or a DENY rule's
// condition, also through a set between them or where the target of an
// iterate reads the decision. A parent that
// denies for sure beside it (DENY_UNLESS_PERMIT with no other child) stays
// known. Where the decision is known, the failed target is read by ADR-0099
// R10 and the read is known; so it is where the decision is that of an
// iterate whose pass reads the failed PIP in a target, which R10 decides.
func TestARuleConditionOverAnUnknownDecisionUnderAFailedTargetMayPermit(t *testing.T) {
	t.Parallel()
	other := railSet("o", "resourceType == 'doc' AND operation == 'other'", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	knownOther := railSet("o", "resourceType == 'doc' AND operation == 'other'", "DENY_UNLESS_PERMIT", "",
		[]string{railAllowPolicy})
	// the decision of an iterate whose pass permits under a target over the
	// failed PIP: ADR-0099 R10 reads that target, so the decision is a known
	// denial
	failedInPass := railSet("o", "resourceType == 'doc' AND operation == 'other'", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`,
		[]string{railStrictPolicy("op", "subject.g == 'x'", "")})
	const write = "resourceType == 'doc' AND operation == 'write'"
	const writeG = write + " AND subject.g == 'x'"
	// each shape is the write set over a decision
	shapes := map[string]func(decision string) string{
		"an ALLOW rule's condition": func(d string) string {
			return railSet("w", writeG, "DENY_UNLESS_PERMIT", "", []string{railStrictPolicy("wp", "true", d)})
		},
		"a policy target": func(d string) string {
			return railSet("w", writeG, "DENY_UNLESS_PERMIT", "", []string{railStrictPolicy("wp", d, "")})
		},
		"a DENY rule's condition under PERMIT_UNLESS_DENY": func(d string) string {
			return railSet("w", writeG, "DENY_UNLESS_PERMIT", "", []string{railDenyOver(d)})
		},
		"a DENY rule's condition beside an ALLOW rule under DENY_OVERRIDES": func(d string) string {
			return railSet("w", writeG, "DENY_UNLESS_PERMIT", "", []string{denyBesideAllow("DENY_OVERRIDES", d)})
		},
		"a policy target over a DENY rule beside a policy that always permits, under DENY_OVERRIDES": func(
			d string,
		) string {
			return railSet("w", writeG, "DENY_OVERRIDES", "", []string{railAllowPolicy, denyPolicyOf(d, "")})
		},
		"a set target over a DENY policy beside a policy that always permits, under DENY_OVERRIDES": func(
			d string,
		) string {
			return railSet("w", writeG, "DENY_OVERRIDES", "", []string{railAllowPolicy},
				railSet("wn", d, "DENY_OVERRIDES", "", []string{denyPolicyOf("true", "")}))
		},
		"a DENY rule's condition alone in its policy beside a policy that always permits, under DENY_OVERRIDES": func(
			d string,
		) string {
			return railSet("w", writeG, "DENY_OVERRIDES", "", []string{railAllowPolicy, denyPolicyOf("true", d)})
		},
		"a DENY rule's condition alone in its policy, under PERMIT_UNLESS_DENY": func(
			d string,
		) string {
			return railSet("w", writeG, "PERMIT_UNLESS_DENY", "", []string{denyPolicyOf("true", d)})
		},
		"a DENY rule's condition alone in its policy, under DENY_UNLESS_PERMIT": func(d string) string {
			return railSet("w", writeG, "DENY_UNLESS_PERMIT", "", []string{denyPolicyOf("true", d)})
		},
		"a DENY rule's condition alone in its policy in a set beside a policy that always permits, under DENY_OVERRIDES": func(
			d string,
		) string {
			return railSet("w", writeG, "DENY_OVERRIDES", "", []string{railAllowPolicy},
				railSet("ws", "true", "DENY_OVERRIDES", "", []string{denyPolicyOf("true", d)}))
		},
		"an iterate target over a DENY policy beside a policy that always permits, under DENY_OVERRIDES": func(
			d string,
		) string {
			return railSet("w", writeG, "DENY_OVERRIDES", "", []string{railAllowPolicy},
				railSet("wi", d, "DENY_OVERRIDES",
					`{"foreach": "subject.permissionScope", "combiningAlgorithm": "DENY_OVERRIDES"}`,
					[]string{denyPolicyOf("true", "")}))
		},
		"a policy target over a DENY rule, under PERMIT_UNLESS_DENY": func(d string) string {
			return railSet("w", writeG, "PERMIT_UNLESS_DENY", "", []string{denyPolicyOf(d, "")})
		},
		"a set target over a DENY policy, under PERMIT_UNLESS_DENY": func(d string) string {
			return railSet("w", writeG, "PERMIT_UNLESS_DENY", "", nil,
				railSet("wn", d, "DENY_OVERRIDES", "", []string{denyPolicyOf("true", "")}))
		},
		"an ALLOW rule's target": func(d string) string {
			return railSet("w", writeG, "DENY_UNLESS_PERMIT", "", []string{`{"policyId": "wp", "target": "true",
				"combiningAlgorithm": "DENY_UNLESS_PERMIT", "tenantId": "t1", "rules": [{"ruleId": "wpr", "target": ` +
				genJSON(d) + `, "effect": "ALLOW", "tenantId": "t1"}]}`})
		},
		"the condition of an ALLOW rule whose own target reads the PIP": func(d string) string {
			return railSet("w", write, "DENY_UNLESS_PERMIT", "", []string{`{"policyId": "wp", "target": "true", "combiningAlgorithm": "DENY_UNLESS_PERMIT",
				"tenantId": "t1", "rules": [{"ruleId": "wpr", "target": "subject.g == 'x'", "condition": ` +
				genJSON(d) + `, "effect": "ALLOW", "tenantId": "t1"}]}`})
		},
	}
	for _, c := range []struct {
		shape    string
		decision string
		other    string
		src      railSource
		unknown  bool
	}{
		{"an ALLOW rule's condition", "subject allowed 'other' on resource", other, railPIPFailed, true},
		{"an ALLOW rule's condition", "subject allowed 'other' on resource", other,
			railSource{"subject.g answered", "VALUE x", false, ""}, true},
		{"an ALLOW rule's condition", "subject denied 'other' on resource", other, railPIPFailed, true},
		{"an ALLOW rule's condition", "subject allowed 'other' on resource", knownOther, railPIPFailed, false},
		{"an ALLOW rule's condition", "subject denied 'other' on resource", knownOther, railPIPFailed, false},
		{"a DENY rule's condition beside an ALLOW rule under DENY_OVERRIDES", "subject allowed 'other' on resource",
			other, railPIPFailed, true},
		{"a DENY rule's condition beside an ALLOW rule under DENY_OVERRIDES", "subject allowed 'other' on resource",
			knownOther, railPIPFailed, false},
		{"a policy target", "subject allowed 'other' on resource", other, railPIPFailed, true},
		{"a policy target", "subject allowed 'other' on resource", knownOther, railPIPFailed, false},
		{"a DENY rule's condition under PERMIT_UNLESS_DENY", "subject allowed 'other' on resource", other,
			railPIPFailed, true},
		{"a DENY rule's condition under PERMIT_UNLESS_DENY", "subject allowed 'other' on resource", knownOther,
			railPIPFailed, false},
		{"an ALLOW rule's target", "subject allowed 'other' on resource", other, railPIPFailed, true},
		{"an ALLOW rule's target", "subject allowed 'other' on resource", knownOther, railPIPFailed, false},
		{"the condition of an ALLOW rule whose own target reads the PIP", "subject allowed 'other' on resource",
			other, railPIPFailed, true},
		{"the condition of an ALLOW rule whose own target reads the PIP", "subject allowed 'other' on resource",
			knownOther, railPIPFailed, false},
		{"a policy target over a DENY rule beside a policy that always permits, under DENY_OVERRIDES", "subject allowed 'other' on resource",
			other, railPIPFailed, true},
		{"a policy target over a DENY rule beside a policy that always permits, under DENY_OVERRIDES", "subject allowed 'other' on resource",
			knownOther, railPIPFailed, false},
		{"a set target over a DENY policy beside a policy that always permits, under DENY_OVERRIDES", "subject allowed 'other' on resource",
			other, railPIPFailed, true},
		{"a set target over a DENY policy beside a policy that always permits, under DENY_OVERRIDES", "subject allowed 'other' on resource",
			knownOther, railPIPFailed, false},
		{"a DENY rule's condition alone in its policy beside a policy that always permits, under DENY_OVERRIDES", "subject allowed 'other' on resource",
			other, railPIPFailed, true},
		{"a DENY rule's condition alone in its policy beside a policy that always permits, under DENY_OVERRIDES", "subject allowed 'other' on resource",
			knownOther, railPIPFailed, false},
		{"a DENY rule's condition alone in its policy, under PERMIT_UNLESS_DENY", "subject allowed 'other' on resource",
			other, railPIPFailed, true},
		{"a DENY rule's condition alone in its policy, under PERMIT_UNLESS_DENY", "subject allowed 'other' on resource",
			knownOther, railPIPFailed, false},
		{"a DENY rule's condition alone in its policy, under DENY_UNLESS_PERMIT", "subject allowed 'other' on resource",
			other, railPIPFailed, false},
		{"a DENY rule's condition alone in its policy, under DENY_UNLESS_PERMIT", "subject allowed 'other' on resource",
			knownOther, railPIPFailed, false},
		{"a DENY rule's condition alone in its policy in a set beside a policy that always permits, under DENY_OVERRIDES", "subject allowed 'other' on resource",
			other, railPIPFailed, true},
		{"a DENY rule's condition alone in its policy in a set beside a policy that always permits, under DENY_OVERRIDES", "subject allowed 'other' on resource",
			knownOther, railPIPFailed, false},
		{"an iterate target over a DENY policy beside a policy that always permits, under DENY_OVERRIDES", "subject allowed 'other' on resource",
			other, railPIPFailed, true},
		{"an iterate target over a DENY policy beside a policy that always permits, under DENY_OVERRIDES", "subject allowed 'other' on resource",
			knownOther, railPIPFailed, false},
		{"an iterate target over a DENY policy beside a policy that always permits, under DENY_OVERRIDES", "subject allowed 'other' on resource",
			other, railPIPFailedInDomainsAB, true},
		{"an iterate target over a DENY policy beside a policy that always permits, under DENY_OVERRIDES", "subject allowed 'other' on resource",
			knownOther, railPIPFailedInDomainsAB, false},
		{"a policy target over a DENY rule, under PERMIT_UNLESS_DENY", "subject allowed 'other' on resource",
			other, railPIPFailed, true},
		{"a policy target over a DENY rule, under PERMIT_UNLESS_DENY", "subject allowed 'other' on resource",
			knownOther, railPIPFailed, false},
		{"a set target over a DENY policy, under PERMIT_UNLESS_DENY", "subject allowed 'other' on resource",
			other, railPIPFailed, true},
		{"a set target over a DENY policy, under PERMIT_UNLESS_DENY", "subject allowed 'other' on resource",
			knownOther, railPIPFailed, false},
		{"a policy target over a DENY rule, under PERMIT_UNLESS_DENY", "subject allowed 'other' on resource",
			failedInPass, railPIPFailed, false},
	} {
		known := "an unknown decision"
		switch c.other {
		case knownOther:
			known = "a known permit"
		case failedInPass:
			known = "an iterate whose pass permits under the failed target"
		}
		t.Run(c.shape+", "+c.decision+" over "+known+", "+c.src.name, func(t *testing.T) {
			read := railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("rp", "subject denied 'write' on resource", "")})
			allow, decision, err := railAnswer(t, []string{shapes[c.shape](c.decision), c.other, read}, c.src)
			if err != nil {
				t.Fatal(err)
			}
			if c.unknown && (allow || decision != "unknown") {
				t.Errorf("allow(read) = %v, decision = %v; want false, unknown", allow, decision)
			}
			if !c.unknown && decision == "unknown" {
				t.Errorf("decision = %v; want a known decision", decision)
			}
		})
	}
}

// A target whose disjunct over the failed subject.g sits beside another
// disjunct decides its node as its disjuncts give it with the failed value
// read as true and as false (ADR-0099 R10, ADR-0098 R4). The other disjunct
// is a comparison over subject.h, subject allowed over an unevaluated set,
// which is unknown without a failure, or a list with a null element, which
// lies outside its domain and so applies. Where that disjunct holds, or where
// subject.h makes the disjunct over subject.g false, the failed value decides
// nothing, and a node that may only deny gives deny. Where the disjunct over
// subject.g may hold and no other disjunct holds, the failed value decides
// whether the node denies, and the decision is unknown. A node that may only
// permit is not applicable under a conjunction of the failed comparison and
// subject allowed. subject denied over the decision of a set that may only
// permit under such a target is unknown wherever subject allowed over the
// unevaluated set may hold, whatever subject.h is, and true where the
// decision for write denies and leaves only the failed disjunct. Each target
// is read in both orders of its disjuncts and of the conjuncts in each, with
// and without subject groups, and with the rails of the leaves or the
// negation of a rule.
func TestADisjunctOverAFailedPIPDecidesOnlyWhereTheOtherDisjunctsLeaveItTo(t *testing.T) {
	t.Parallel()
	const knownWrite = "resourceType == 'doc' AND operation == 'write'"
	unevaluated := railSet("it", "true", "DENY_UNLESS_PERMIT",
		`{"foreach": "subject.roles", "combiningAlgorithm": "DENY_UNLESS_PERMIT"}`, []string{railAllowPolicy})
	unknownWrite := railSet("w", knownWrite, "DENY_UNLESS_PERMIT", "", nil, unevaluated)
	denyWrite := railSet("w", knownWrite, "PERMIT_UNLESS_DENY", "", []string{railDenyPolicy})
	const (
		failedH = "subject.g == 'x' AND subject.h == 'y'"
		failed  = "subject.g == 'x'"
		allowed = "subject allowed 'write' on resource"
	)
	denyOnly := func(alg string) func(target string) []string {
		return func(target string) []string {
			return []string{railSet("m", target, alg, "", []string{railDenyPolicy})}
		}
	}
	permitOnly := func(target string) []string {
		return []string{railSet("m", target, "PERMIT_OVERRIDES", "", []string{railAllowPolicy})}
	}
	// a set that permits mid under the target, read by an ALLOW rule over
	// subject denied 'mid', or by a DENY rule over it
	midUnder := func(reader string) func(target string) []string {
		return func(target string) []string {
			return []string{railSet("m", target, "DENY_UNLESS_PERMIT", "",
				[]string{railStrictPolicy("mp", "resourceType == 'doc' AND operation == 'mid'", "")}), reader}
		}
	}
	allowOverDenied := railSet("r", railReadOnly, "DENY_UNLESS_PERMIT", "",
		[]string{railStrictPolicy("rp", "true", "subject denied 'mid' on resource")})
	denyOverDenied := railSet("r", railReadOnly, "PERMIT_UNLESS_DENY", "",
		[]string{railDenyOver("subject denied 'mid' on resource")})
	for _, c := range []struct {
		name      string
		disjuncts [2]string
		write     string
		node      func(target string) []string
		h, perms  string
		allow     bool
		decision  string
	}{
		{"a set that may only deny, beside an unknown decision, subject.h holding", [2]string{failedH, allowed},
			unknownWrite, denyOnly("DENY_OVERRIDES"), "y", `["x"]`, false, "unknown"},
		{"a set that may only deny, beside an unknown decision, subject.h not holding", [2]string{failedH, allowed},
			unknownWrite, denyOnly("DENY_OVERRIDES"), "z", `["x"]`, false, "deny"},
		{"a set that may only deny, beside a disjunct outside its domain, subject.h not holding", [2]string{failedH,
			"subject.h == 'z' AND subject.permissions IS SUBSET 'x', 'y'"}, denyWrite, denyOnly("DENY_UNLESS_PERMIT"),
			"z", `["x", null]`, false, "deny"},
		{"a set that may only deny, beside a disjunct outside its domain, subject.h holding", [2]string{failedH,
			"subject.h == 'z' AND subject.permissions IS SUBSET 'x', 'y'"}, denyWrite, denyOnly("DENY_UNLESS_PERMIT"),
			"y", `["x", null]`, false, "unknown"},
		{"a set that may only deny, beside a comparison that holds", [2]string{failed, "subject.h == 'y'"},
			denyWrite, denyOnly("PERMIT_OVERRIDES"), "y", `["x"]`, false, "deny"},
		{"a set that may only deny, beside a comparison that does not hold", [2]string{failed, "subject.h == 'y'"},
			denyWrite, denyOnly("PERMIT_OVERRIDES"), "z", `["x"]`, false, "unknown"},
		{"a set that may only permit, under a conjunction with an unknown decision", [2]string{failed + " AND " + allowed},
			unknownWrite, permitOnly, "y", `["x"]`, false, "deny"},
		{"subject denied over a set that may only permit, beside an unknown decision, subject.h holding",
			[2]string{failedH, allowed}, unknownWrite, midUnder(allowOverDenied), "y", `["x"]`, false, "unknown"},
		{"subject denied over a set that may only permit, beside an unknown decision, subject.h not holding",
			[2]string{failedH, allowed}, unknownWrite, midUnder(allowOverDenied), "z", `["x"]`, false, "unknown"},
		{"subject denied over a set that may only permit, beside a decision that denies, subject.h holding",
			[2]string{failedH, allowed}, denyWrite, midUnder(denyOverDenied), "y", `["x"]`, false, "deny"},
	} {
		orders := [][2]string{c.disjuncts, {c.disjuncts[1], c.disjuncts[0]}}
		if c.disjuncts[1] == "" {
			orders = orders[:1]
		}
		for _, d := range orders[:len(orders):len(orders)] {
			if r := [2]string{reverseConjuncts(d[0]), reverseConjuncts(d[1])}; r != d {
				orders = append(orders, r)
			}
		}
		for _, d := range orders {
			target := d[0]
			if d[1] != "" {
				target += " OR " + d[1]
			}
			for _, groups := range []bool{false, true} {
				for _, negate := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s/groups=%t/negateNotF=%t", c.name, target, groups, negate), func(t *testing.T) {
						opt := railOptions()
						opt.Groups, opt.negateNotF = groups, negate
						pips := railPIPg + `, {"tenantId": "t1", "name": "subject.h", "pipType": "GENERAL", "url": "http://h"}`
						m, err := railModule(t, append([]string{c.write}, c.node(target)...), pips, opt)
						if err != nil {
							t.Fatal(err)
						}
						body := Body{Operation: "read", ResourceType: "doc", Resource: mustDecode(t, `{"p": "a"}`),
							HasResource: true}
						values := map[string]Resolved{}
						m.Resolve(body, values)
						values[`["subj","g"]`] = resolved(t, "ERROR", "")
						values[`["subj","h"]`] = resolved(t, "VALUE", genJSON(c.h))
						values[`["subj","permissions"]`] = resolved(t, "VALUE", c.perms)
						req := Request{Body: body, Values: values, Scope: &Scope{Passes: []map[string]Resolved{{}}}}
						allow, decision := evalModule(t, m, req), evalRule(t, m, req, "decision")
						if allow != c.allow || decision != c.decision {
							t.Errorf("allow(read) = %v, decision = %v with subject.h %q and subject.permissions %s; want %v, %s",
								allow, decision, c.h, c.perms, c.allow, c.decision)
						}
					})
				}
			}
		}
	}
}

// reverseConjuncts returns condition c with the operands of its top-level
// AND in reverse order.
func reverseConjuncts(c string) string {
	parts := strings.Split(c, " AND ")
	slices.Reverse(parts)
	return strings.Join(parts, " AND ")
}
