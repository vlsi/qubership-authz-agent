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
	"go/ast"
	"go/types"
	"maps"
	"regexp"
	"slices"
	"testing"

	"golang.org/x/tools/go/packages"

	"authz-agent/internal/jsonpath"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regogen/refusalcases"
)

// Each case of refusalcases.Limits is over the limit it names, as the agent
// reads it.
func TestEachRefusedValueIsOverTheLimitItNames(t *testing.T) {
	codes := map[overLimit]string{overElements: "overElements", overText: "overText", overTotal: "overTotal"}
	for _, lim := range refusalcases.Limits {
		if lim.Default != "" {
			// the JSON string a declaration keeps the default as
			raw := string(jsonvalue.Encode(lim.Default))
			token, _ := tokenDefault(&policyir.PIP{Type: policyir.PIPToken, DefaultValue: raw})
			for typ, v := range map[string]Resolved{
				"TOKEN":  pipList(splitItems(token)),
				"HEADER": headerPIP(&policyir.PIP{Type: policyir.PIPHeader, DefaultValue: raw}, nil),
			} {
				if got := codes[overLimits(v.Value, recordLimits)]; got != lim.Code {
					t.Errorf("%s as a %s default is over %q, want %q", lim.Name, typ, got, lim.Code)
				}
			}
			continue
		}
		path, err := claimPath(&policyir.PIP{Type: policyir.PIPToken, Claim: refusalcases.ClaimPath})
		if err != nil {
			t.Fatal(err)
		}
		resource := bodySource("resource..secret", nil)
		for doc, got := range map[string]jsonpath.Kind{
			"the claims":   path.Select(decodeDoc(t, refusalcases.Claims)).Kind,
			"the resource": resource.path.Select(decodeDoc(t, refusalcases.Resource)).Kind,
		} {
			if got != jsonpath.KindTooLarge || lim.Code != "KindTooLarge" {
				t.Errorf("%s: selection over %s = %v, case %q", lim.Name, doc, got, lim.Code)
			}
		}
	}
}

func decodeDoc(t *testing.T, text string) jsonvalue.Value {
	t.Helper()
	v, err := jsonvalue.Decode([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Each placeholder of a case of refusalcases.Places reads what the case
// names.
func TestEachPlaceReadsAsTheKindItNames(t *testing.T) {
	kinds := map[bodyKind]string{bodySubject: "bodySubject", bodyPIP: "bodyPIP",
		bodyResourceType: "bodyResourceType", bodyResource: "bodyResource"}
	placeholder := regexp.MustCompile(`\$\{([^}]*)\}`)
	for _, place := range refusalcases.Places {
		decls := map[string]*policyir.PIP{}
		switch place.Source {
		case "TOKEN":
			decls["subject.k"] = &policyir.PIP{Name: "subject.k", Type: policyir.PIPToken, Claim: "k"}
		case "HEADER":
			decls["subject.h"] = &policyir.PIP{Name: "subject.h", Type: policyir.PIPHeader, Header: "x-h"}
		}
		if place.Mapping {
			decls["subject.permissions"] = &policyir.PIP{Name: "subject.permissions", Type: policyir.PIPMapping}
		}
		found := placeholder.FindAllStringSubmatch(place.Attribute, -1)
		if len(found) == 0 {
			t.Errorf("%s reads no placeholder", place.Name)
		}
		for _, m := range found {
			ph := bodySource(m[1], func(name string) (*policyir.PIP, bool) {
				p, ok := decls[name]
				return p, ok
			})
			if got := kinds[ph.kind]; got != place.Kind {
				t.Errorf("%s: ${%s} reads as %q, want %q", place.Name, m[1], got, place.Kind)
			}
		}
	}
}

// The limits and places of refusalcases and the constants of the code are the
// same sets, so that a new limit or place fails here until it has a case, or
// an entry below with the reason it needs none.
func TestEveryLimitAndReadPlaceHasACase(t *testing.T) {
	t.Parallel()
	pkgs, err := packages.Load(&packages.Config{
		Mode: packages.NeedName | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo,
	}, ".", "../jsonpath")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// the constants by the name of their type, however they are written, and
	// the functions that write Resolved.refusedBy
	consts := map[string][]string{}
	refusers := map[string]bool{}
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			t.Fatalf("%s: %v", p.PkgPath, p.Errors[0])
		}
		for _, name := range p.Types.Scope().Names() {
			if c, ok := p.Types.Scope().Lookup(name).(*types.Const); ok {
				if named, ok := c.Type().(*types.Named); ok {
					typ := named.Obj().Name()
					consts[typ] = append(consts[typ], name)
				}
			}
		}
		for _, f := range p.Syntax {
			for _, decl := range f.Decls {
				if d, ok := decl.(*ast.FuncDecl); ok && writesRefusedBy(d) {
					refusers[p.TypesInfo.Defs[d.Name].(*types.Func).FullName()] = true
				}
			}
		}
	}
	var limits, kinds []string
	for _, l := range refusalcases.Limits {
		limits = append(limits, l.Code)
	}
	for _, p := range refusalcases.Places {
		kinds = append(kinds, p.Kind)
	}
	for _, tc := range []struct {
		types []string
		cases []string
		// none are the constants that refuse nothing and read no value
		none []string
	}{
		{types: []string{"overLimit", "Kind"}, cases: limits, none: []string{"withinLimits",
			"KindOne", "KindMany", "KindMissing", "KindNullParent", "KindIndexOutOfBounds", "KindBracket"}},
		// ${resourceType} goes into the body as written
		{types: []string{"bodyKind"}, cases: kinds, none: []string{"bodyResourceType"}},
		// the url and the path of a call take subject.id, which no limit of a
		// value refuses, and a filter fails on every value without one
		{types: []string{"nvConsumer"}, none: []string{"inBody", "inFilter", "inURL", "inPath"}},
	} {
		var want []string
		for _, typ := range tc.types {
			if len(consts[typ]) == 0 {
				t.Errorf("no constants of type %s in the sources", typ)
			}
			want = append(want, consts[typ]...)
		}
		got := slices.Concat(tc.cases, tc.none)
		slices.Sort(got)
		got = slices.Compact(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("cases and exceptions of %v = %q, the constants are %q", tc.types, got, want)
		}
		for _, c := range tc.none {
			if slices.Contains(tc.cases, c) {
				t.Errorf("%s has a case and is listed as needing none", c)
			}
		}
	}
	want := []string{
		"(*authz-agent/internal/regogen.Module).permissions",
		"authz-agent/internal/regogen.newLocalSource",
		"authz-agent/internal/regogen.selectedToken",
		"authz-agent/internal/regogen.selection",
	}
	if got := slices.Sorted(maps.Keys(refusers)); !slices.Equal(got, want) {
		t.Errorf("functions that write Resolved.refusedBy = %q, want %q: add a case for the limit of a new one",
			got, want)
	}
}

// writesRefusedBy reports whether d writes the field refusedBy.
func writesRefusedBy(d *ast.FuncDecl) bool {
	found := false
	ast.Inspect(d, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.KeyValueExpr:
			if id, ok := x.Key.(*ast.Ident); ok && id.Name == "refusedBy" {
				found = true
			}
		case *ast.AssignStmt:
			for _, l := range x.Lhs {
				if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == "refusedBy" {
					found = true
				}
			}
		}
		return !found
	})
	return found
}
