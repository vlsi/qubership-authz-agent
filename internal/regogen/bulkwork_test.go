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
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/open-policy-agent/opa/v1/rego"

	"authz-agent/internal/regobuiltins"
)

func TestEachReaderCanCancelASharedPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &Bulk{}
		owner, cancelOwner := context.WithCancel(t.Context())
		defer cancelOwner()
		go func() {
			_, err := b.pass(owner, "pass", func() (bool, error) { <-owner.Done(); return false, owner.Err() })
			if !errors.Is(err, context.Canceled) {
				t.Errorf("owner got %v", err)
			}
		}()
		synctest.Wait()
		waiter, cancelWaiter := context.WithCancel(t.Context())
		defer cancelWaiter()
		released := false
		go func() {
			_, err := b.pass(waiter, "pass", func() (bool, error) { t.Error("waiter evaluated the rule"); return true, nil })
			if !errors.Is(err, context.Canceled) {
				t.Errorf("waiter got %v", err)
			}
			released = true
		}()
		synctest.Wait()
		cancelWaiter()
		synctest.Wait()
		if !released {
			t.Error("waiter still blocked")
		}
		live := false
		go func() {
			var err error
			live, err = b.pass(t.Context(), "pass", func() (bool, error) { return true, nil })
			if err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		cancelOwner()
		synctest.Wait()
		if !live {
			t.Error("live reader did not evaluate after the owner left")
		}
	})
}
func TestAPanicDoesNotDecideASharedPass(t *testing.T) {
	b := &Bulk{}
	func() {
		defer func() {
			if recover() != "failed" {
				t.Error("lost evaluation panic")
			}
		}()
		_, _ = b.pass(t.Context(), "pass", func() (bool, error) { panic("failed") })
	}()
	if ok, err := b.pass(t.Context(), "pass", func() (bool, error) { return true, nil }); !ok || err != nil {
		t.Errorf("next evaluation returned %t, %v", ok, err)
	}
}

// cancelledCall blocks the first call until its context ends, and answers
// every other call with ["x"].
type cancelledCall struct {
	entered chan struct{}
	calls   int
}

func (s *cancelledCall) RoundTrip(req *http.Request) (*http.Response, error) {
	s.calls++
	if s.calls == 1 {
		close(s.entered)
		<-req.Context().Done()
		return nil, req.Context().Err()
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
		Body: io.NopCloser(strings.NewReader(`["x"]`)), Request: req}, nil
}

// One processor lets the evaluation of the reader that leaves end before OPA
// notices its context: it returns an answer then, and no error.
func TestAReaderThatLeavesDuringTheCallOfASourceDecidesNoSharedPass(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	m := inappLoad(t, []string{inappIterate(inappSet("s", "true", inappDO, inappPolicy("p", "true", inappDO,
		inappRule("r", "true", "subject.permissionScope.k CONTAINS ANY subject.g", "ALLOW"))))})
	shared := m.sharedQuery(t)
	allowQ := m.allowQuery(t)
	synctest.Test(t, func(t *testing.T) {
		src := &cancelledCall{entered: make(chan struct{})}
		ctx := regobuiltins.WithCalls((&regobuiltins.HTTP{Transport: src, Token: own}).Context(t.Context()))
		b, err := NewBulk(m.check, Request{Claims: claimsOf(t, inappClaims),
			Scope: &Scope{Passes: []map[string]Resolved{{`["subj","permissionScope.k"]`: resolved(t, "VALUE", `["x"]`)}}}})
		if err != nil {
			t.Fatalf("NewBulk: %v", err)
		}
		if err := b.SharePasses(shared); err != nil {
			t.Fatalf("SharePasses: %v", err)
		}
		allow := func(ctx context.Context, in *Input) (any, error) {
			rs, err := allowQ.Eval(in.Context(ctx), rego.EvalParsedInput(in.Value()))
			if err != nil {
				return nil, err
			}
			return rs[0].Expressions[0].Value, nil
		}
		read, write := bulkItem(t, b, inappItem(t, "read", "{}")), bulkItem(t, b, inappItem(t, "write", "{}"))
		leaving, leave := context.WithCancel(ctx)
		defer leave()
		go func() { _, _ = allow(leaving, read) }()
		<-src.entered
		var got any
		go func() { got, err = allow(ctx, write) }()
		synctest.Wait()
		leave()
		synctest.Wait()
		if got != true || err != nil {
			t.Errorf("allow of write = %v, %v, want true, nil, since only the reader for read has left", got, err)
		}
	})
}
