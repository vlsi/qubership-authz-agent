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
	"fmt"
	"net/http"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regobuiltins"
)

// The answer of a PIP whose call reads the item's resource is compared as that of
// one the items share: the two PIPs give every pair of the same answers one
// decision. The answers are lists of three consecutive elements of
// comparedElements, which together hold every element, lists drawn at random,
// and the states of a PIP that failed, answered null, or answered an empty list.
func TestAPIPPerItemIsComparedAsAPIPTheItemsShare(t *testing.T) {
	t.Parallel()
	const pips = `{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
		{"name": "subject.h", "pipType": "GENERAL", "url": "http://h"},
		{"name": "subject.r", "pipType": "GENERAL", "url": "http://r", "requestAttributes": {"id": "${resource.id}"}}`
	var answers []Resolved
	for i := 0; i < len(comparedElements); i += 3 {
		l := decode(t, "["+strings.Join(comparedElements[i:min(i+3, len(comparedElements))], ", ")+"]")
		answers = append(answers, Resolved{State: "VALUE", Value: l, PIPList: true})
	}
	for _, l := range randomLists(t, 40) {
		if len(l.([]jsonvalue.Value)) >= 2 {
			answers = append(answers, Resolved{State: "VALUE", Value: l, PIPList: true})
		}
	}
	answers = append(answers, resolved(t, "ERROR", ""), resolved(t, "PIP_NULL", ""), resolved(t, "PIP_EMPTY", ""))
	opt := DefaultOptions()
	opt.Decision = true
	for _, op := range []string{"IS SUBSET subject.h", "NOT CONTAINS ANY subject.h", "CONTAINS ANY subject.h",
		"IS NOT SUBSET subject.h", "== subject.h", "!= subject.h", "IS SUBSET 'a', '1'", "IS NOT SUBSET 'a', '1'"} {
		t.Run(op, func(t *testing.T) {
			generate := func(left string) *Module {
				m, err := Generate(tenantWithSetAndPIPs(t, "PERMIT_UNLESS_DENY", "DENY", left+" "+op, pips),
					table(t), opt)
				if err != nil {
					t.Fatalf("Generate: %v", err)
				}
				return m
			}
			shared, perItem := generate("subject.g"), generate("subject.r")
			decide := func(m *Module, left string) []any {
				var out []any
				for _, l := range answers {
					for _, r := range answers {
						out = append(out, evalRule(t, m, Request{Body: Body{Operation: "read", ResourceType: "doc"},
							Values: map[string]Resolved{left: l, `["subj","h"]`: r}}, "decision"))
					}
				}
				return out
			}
			gots, wants := decide(shared, `["subj","g"]`), decide(perItem, `["subj","r"]`)
			for i, l := range answers {
				for j, r := range answers {
					if got, want := gots[i*len(answers)+j], wants[i*len(answers)+j]; got != want {
						t.Errorf("decision(subject.g %s) with g = %s, h = %s is %v for a shared g, %v for a g per item",
							op, resolvedText(l), resolvedText(r), got, want)
					}
				}
			}
		})
	}
}

// The items of a bulk request share each result of nc.list.compare by the
// pair of lists it compares, never by one list alone: of three IS SUBSET
// comparisons over three GENERAL PIPs, g in h and k in h share the right list
// and g in h and g in k the left one, and only g in h holds.
func TestTheItemsOfABulkRequestShareAListComparisonByItsPairOfLists(t *testing.T) {
	m, pq := bulkAnswerModule(t,
		"subject.g IS SUBSET subject.h AND subject.g IS NOT SUBSET subject.k AND subject.k IS NOT SUBSET subject.h",
		`{"name": "subject.g", "pipType": "GENERAL", "url": "http://g"},
		{"name": "subject.h", "pipType": "GENERAL", "url": "http://h"},
		{"name": "subject.k", "pipType": "GENERAL", "url": "http://k"}`)
	if c := strings.Count(m.Text, ListCompareDecl.Name+"("); c < 3 {
		t.Fatalf("the module calls %s %d times, want one call for each comparison at least:\n%s",
			ListCompareDecl.Name, c, m.Text)
	}
	answers := &hostAnswers{answers: map[string]fixedAnswer{
		"g": {http.StatusOK, `["a"]`}, "h": {http.StatusOK, `["a", "b"]`}, "k": {http.StatusOK, `["c"]`},
	}, hits: map[string]int{}}
	b, err := NewBulk(m, Request{Values: map[string]Resolved{}})
	if err != nil {
		t.Fatalf("NewBulk: %v", err)
	}
	h := &regobuiltins.HTTP{Transport: answers, Token: own}
	ctx := h.Context(regobuiltins.WithCalls(context.Background()))
	for i := range 3 {
		body := fmt.Sprintf(`{"operation": "read", "type": "doc", "resource": {"id": "%d"}}`, i)
		if !evalBulkItem(t, pq, b, ctx, body) {
			t.Errorf("allow of item %d with g = [a], h = [a, b], k = [c] is false, want true", i)
		}
	}
}
