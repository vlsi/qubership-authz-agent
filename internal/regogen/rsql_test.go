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
	"strings"
	"testing"

	"authz-agent/internal/costcheck"
	"authz-agent/internal/jsonvalue"
)

// nestedRSQL is a==1 inside n groups.
func nestedRSQL(n int) string {
	return strings.Repeat("(", n) + "a==1" + strings.Repeat(")", n)
}

// alternatingRSQL is a==1 inside n groups that alternate between an AND and
// an OR, so that the parser cannot flatten one into the next.
func alternatingRSQL(n int) string {
	return strings.Repeat("a==1;(a==1,(", n/2) + "a==1" + strings.Repeat("))", n/2)
}

func TestNegateRSQLNegatesGroupsUpToTheDepthOfAJSONDocument(t *testing.T) {
	if got, ok := negateRSQL(nestedRSQL(jsonvalue.MaxDepth)); !ok || got != "a!=1" {
		t.Errorf("negateRSQL(a==1 in %d groups) = %q, %v, want %q, true", jsonvalue.MaxDepth, got, ok, "a!=1")
	}
	if _, ok := negateRSQL(alternatingRSQL(jsonvalue.MaxDepth)); !ok {
		t.Errorf("negateRSQL(a==1 in %d alternating groups) refused the text", jsonvalue.MaxDepth)
	}
}

func TestNegateRSQLRefusesOneGroupPastTheDepthOfAJSONDocument(t *testing.T) {
	if got, ok := negateRSQL(nestedRSQL(jsonvalue.MaxDepth + 1)); ok {
		t.Errorf("negateRSQL(a==1 in %d groups) = %q, true, want a refusal", jsonvalue.MaxDepth+1, got)
	}
}

// The child process has the stack of [costcheck.MaxStack], which a parser
// that recursed once per group would exhaust.
func TestNegateRSQLSurvivesAMillionGroups(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		text string
	}{
		{"nested", nestedRSQL(1 << 20)},
		{"alternating", alternatingRSQL(1 << 20)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			costcheck.Deep(t, costcheck.Known{}, func() { negateRSQL(tc.text) })
		})
	}
}

// negateRSQL refuses a text the RSQL parser refuses, and a comparison it has
// no negation for, wherever it stands; it writes the negation of an accepted
// text, ` and ` and ` or ` read as ; and ,, by De Morgan's laws.
func TestNegateRSQLRefusesATextItCannotNegate(t *testing.T) {
	for _, text := range []string{
		"",                // no constraint
		"()",              // a group with nothing inside
		"(a==1",           // an unclosed group
		"a==1)",           // a trailing token
		"a==1~",           // a character no token matches
		"a==(1,2)",        // several values after ==
		"a==",             // no value after the operator
		"a",               // a selector with no operator
		"==1",             // an operator with no selector
		"a==1;",           // a dangling ;
		"a==1,",           // a dangling ,
		"a=in=(1,2",       // a list with no closing parenthesis
		"a=in=(1,",        // a list that ends in a separator
		"a=in=()",         // a list with no value
		"a==1;b=like=x",   // a comparison with no negation
		"(a==1;b=like=x)", // the same inside a group
	} {
		if got, ok := negateRSQL(text); ok {
			t.Errorf("negateRSQL(%q) = %q, true, want a refusal", text, got)
		}
	}
	for _, tc := range []struct{ text, want string }{
		{"a==1;b==2", "a!=1,b!=2"},
		{"a==1 and b==2", "a!=1,b!=2"},
		{"a==1 or b==2", "a!=1;b!=2"},
		{"a==1 and (b==2 or c==3)", "a!=1,(b!=2;c!=3)"},
		{"a=in=(1,2)", "a=out=(1,2)"},
	} {
		if got, ok := negateRSQL(tc.text); !ok || got != tc.want {
			t.Errorf("negateRSQL(%q) = %q, %v, want %q, true", tc.text, got, ok, tc.want)
		}
	}
}
