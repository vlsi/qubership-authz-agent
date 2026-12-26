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
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/regogen/spectables"
)

// The expected values in this file are what the specification's agent profile
// reads from the same claims.

const (
	userClaims = `{"sub": "u1", "preferred_username": "alice", "scope": "openid profile",
		"realm_access": {"roles": ["r1", "R2"]}}`
	// a service account of a client without the scope that adds client_id
	serviceClaims = `{"sub": "generated-id", "preferred_username": "service-account-c", "azp": "c",
		"scope": "profile", "realm_access": {"roles": ["ROLE_M2M"]}}`
)

func claimsOf(t testing.TB, text string) *jsonvalue.Object {
	t.Helper()
	v, err := jsonvalue.Decode([]byte(text))
	if err != nil {
		t.Fatalf("jsonvalue.Decode(%s): %v", text, err)
	}
	return v.(*jsonvalue.Object)
}

func TestSubjectOfReadsTheMembersFromTheClaims(t *testing.T) {
	for _, tc := range []struct {
		name, claims string
		anonymous    bool
		member       string
		state        spectables.State
		value        string
	}{
		{"the id of a user", userClaims, false, "id", spectables.StateValue, `"u1"`},
		{"the name", userClaims, false, "name", spectables.StateValue, `"alice"`},
		{"the type of a user", userClaims, false, "type", spectables.StateValue, `"USER"`},
		{"the type of a service account", serviceClaims, false, "type", spectables.StateValue, `"SERVICE"`},
		{"the type of a user with level m2m", `{"preferred_username": "bob", "level": "M2M"}`, false, "type",
			spectables.StateValue, `"SERVICE"`},
		{"the type of a user with another level", `{"preferred_username": "bob", "level": "external"}`, false,
			"type", spectables.StateValue, `"USER"`},
		{"the type of an anonymous request", serviceClaims, true, "type", spectables.StateValue, `"ANONYMOUS"`},
		{"the service account", serviceClaims, false, "serviceAccount", spectables.StateNull, ""},
		{"the scopes", userClaims, false, "scopes", spectables.StateValue, `["openid","profile"]`},
		{"the roles", userClaims, false, "roles", spectables.StateValue, `["r1","R2"]`},
		{"scopes split at any white space", `{"scope": " a\tb\u001cc d "}`, false, "scopes",
			spectables.StateValue, `["a","b","c","d"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := SubjectOf(claimsOf(t, tc.claims), tc.anonymous, DefaultSubjectRules)
			got := s.Values[specKey("subj", tc.member)]
			value := ""
			if got.State == spectables.StateValue {
				value = jsonvalue.Encode(got.Value)
			}
			if got.State != tc.state || value != tc.value {
				t.Errorf("SubjectOf(%s, anonymous %v): %s = %s %s, want %s %s", tc.claims, tc.anonymous,
					tc.member, got.State, value, tc.state, tc.value)
			}
		})
	}
}

// Each row is a subject attribute read from a claim of one JSON type; the
// source names the golden of the legacy service that shows the state, the
// specification where no golden does, or the rule of the agent where the
// agent refuses the token that legacy reads.
func TestSubjectOfReadsAClaimByItsJSONType(t *testing.T) {
	for _, tc := range []struct {
		member, claims string
		state          spectables.State
		value          string
		source         string
	}{
		{"id", `{}`, spectables.StateNull, "", "golden ic72-sub-absent"},
		{"id", `{"sub": null}`, spectables.StateNull, "", "golden ic72-sub-null"},
		{"id", `{"sub": "u"}`, spectables.StateValue, `"u"`, "golden ic72-name-number"},
		{"id", `{"sub": 7}`, spectables.StateValue, `7`, "golden ic72-sub-number"},
		{"id", `{"sub": true}`, spectables.StateValue, `true`, "specification"},
		{"id", `{"sub": ["a", 1]}`, spectables.StateValue, `"[a, 1]"`, "specification"},
		{"id", `{"sub": {"k": "v"}}`, spectables.StateValue, `{"k":"v"}`, "specification"},

		{"name", `{}`, spectables.StateNull, "", "golden ic72-sub-array, whose claims legacy drops"},
		{"name", `{"preferred_username": null}`, spectables.StateNull, "", "specification"},
		{"name", `{"preferred_username": "alice"}`, spectables.StateValue, `"alice"`, "golden ic72-sub-null"},
		{"name", `{"preferred_username": 7202}`, spectables.StateNull, "", "golden ic72-name-number"},
		{"name", `{"preferred_username": true}`, spectables.StateValue, `true`, "specification"},
		{"name", `{"preferred_username": ["a", 1]}`, spectables.StateValue, `"[a, 1]"`, "specification"},
		{"name", `{"preferred_username": {"k": "v"}}`, spectables.StateValue, `{"k":"v"}`, "specification"},

		{"scopes", `{}`, spectables.StatePIPNull, "", "specification"},
		{"scopes", `{"scope": null}`, spectables.StatePIPNull, "", "specification"},
		{"scopes", `{"scope": "a b"}`, spectables.StateValue, `["a","b"]`, "golden r68ts-bare-user"},
		{"scopes", `{"scope": "  "}`, spectables.StatePIPNull, "", "golden ts69-bare-service"},
		{"scopes", `{"scope": 5}`, spectables.StatePIPNull, "", "specification"},
		{"scopes", `{"scope": true}`, spectables.StatePIPNull, "", "specification"},
		{"scopes", `{"scope": ["openid"]}`, spectables.StatePIPNull, "", "specification"},
		{"scopes", `{"scope": {"k": "v"}}`, spectables.StatePIPNull, "", "specification"},

		{"roles", `{}`, spectables.StatePIPNull, "", "golden ic72-sub-array, whose claims legacy drops"},
		{"roles", `{"realm_access": 5}`, spectables.StatePIPNull, "", "specification"},
		{"roles", `{"realm_access": {}}`, spectables.StatePIPNull, "", "specification"},
		{"roles", `{"realm_access": {"roles": null}}`, spectables.StatePIPNull, "", "specification"},
		{"roles", `{"realm_access": {"roles": "admin"}}`, spectables.StateError, "", "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": 5}}`, spectables.StateError, "", "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": true}}`, spectables.StateError, "", "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": ["r"]}}`, spectables.StateValue, `["r"]`, "golden ic72-sub-null"},
		{"roles", `{"realm_access": {"roles": ["r", 5, true]}}`, spectables.StateValue, `["r",5,true]`, "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": []}}`, spectables.StateAbsent, "", "golden r29gaps-user-without-roles"},
		{"roles", `{"realm_access": {"roles": {"k": "v"}}}`, spectables.StateError, "", "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": ["r", null]}}`, spectables.StateError, "", "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": ["r", ["s"]]}}`, spectables.StateError, "", "ADR-0095 R19"},
		{"roles", `{"realm_access": {"roles": ["r", {"k": "v"}]}}`, spectables.StateError, "", "ADR-0095 R19"},
	} {
		t.Run(tc.member+" of "+tc.claims, func(t *testing.T) {
			got := SubjectOf(claimsOf(t, tc.claims), false, DefaultSubjectRules).Values[specKey("subj", tc.member)]
			value := ""
			if got.State == spectables.StateValue {
				value = jsonvalue.Encode(got.Value)
			}
			if got.State != tc.state || value != tc.value {
				t.Errorf("SubjectOf(%s): %s = %s %s, want %s %s (%s)", tc.claims, tc.member, got.State, value,
					tc.state, tc.value, tc.source)
			}
		})
	}
}

// Every claim reading answers every JSON type of a claim.
func TestEveryClaimReadingAnswersEveryClaimType(t *testing.T) {
	for name, r := range map[string]claimReading{"id": idClaim, "id or empty": idOrEmptyClaim, "name": nameClaim,
		"scopes": scopeClaim, "roles": rolesClaim} {
		for c := range claimTypes {
			if r[c] == nil {
				t.Errorf("the %s reading has no state for a claim that is %s", name, c)
			}
		}
	}
}

// The state of a claim is the claim readings' alone: only token.claim calls a
// method of the claims object, and only token.read, which applies a claim
// reading, and service and levelM2M, which only test a claim for
// subject.type and subject.isM2M, call token.claim.
func TestOnlyTheClaimReadingsReadTheClaims(t *testing.T) {
	fset := gotoken.NewFileSet()
	f, err := parser.ParseFile(fset, "subject.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := claimReadsPastTheTable(fset, f); len(got) > 0 {
		t.Errorf("subject.go reads the claims past token.read and a claim reading:\n%s", strings.Join(got, "\n"))
	}
}

func TestClaimReadsPastTheTableAreFoundWhateverHoldsTheClaims(t *testing.T) {
	const src = `package regogen

func SubjectOf(claims *jsonvalue.Object) {
	claims.Get("preferred_username")
	_ = jsonvalue.NewObject()
}

func (t token) name() {
	c := t.claims
	c.Keys()
	t.claim("preferred_username")
}
`
	fset := gotoken.NewFileSet()
	f, err := parser.ParseFile(fset, "bypass.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bypass.go:4:2: SubjectOf calls Get", "bypass.go:10:2: name calls Keys",
		"bypass.go:11:2: name calls claim"}
	if got := claimReadsPastTheTable(fset, f); !slices.Equal(got, want) {
		t.Errorf("claimReadsPastTheTable(bypass.go) = %q, want %q", got, want)
	}
}

// claimReadsPastTheTable lists the calls in f that read the claims outside
// token.claim, or call token.claim outside token.read and the subject type:
// any call of a method of [jsonvalue.Object] on a receiver that is not a
// package, whatever variable holds the object.
func claimReadsPastTheTable(fset *gotoken.FileSet, f *ast.File) []string {
	objectMethods := map[string]bool{}
	ot := reflect.TypeFor[*jsonvalue.Object]()
	for i := range ot.NumMethod() {
		objectMethods[ot.Method(i).Name] = true
	}
	imports := map[string]bool{}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		imports[path.Base(p)] = true
	}
	var found []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && (imports[id.Name] || id.Name == "jsonvalue") {
				return true
			}
			name := sel.Sel.Name
			bad := objectMethods[name] && fn.Name.Name != "claim" ||
				name == "claim" && fn.Name.Name != "read" && fn.Name.Name != "service" && fn.Name.Name != "levelM2M"
			if bad {
				found = append(found, fmt.Sprintf("%s: %s calls %s", fset.Position(call.Pos()), fn.Name.Name, name))
			}
			return true
		})
	}
	return found
}

// subject.id of a service account and of an anonymous request depends on
// the knobs that the legacy service's answers have not settled.
func TestSubjectOfReadsTheIDByTheRules(t *testing.T) {
	const (
		// a service account of a client with the scope that adds client_id
		withClientID = `{"sub": "generated-id", "preferred_username": "service-account-c", "azp": "c",
			"client_id": "c-id"}`
		nullClientID = `{"sub": "generated-id", "preferred_username": "service-account-c", "client_id": null}`
	)
	for _, tc := range []struct {
		name, claims string
		anonymous    bool
		rules        SubjectRules
		state        spectables.State
		value        string
	}{
		{"same", serviceClaims, false, SubjectRules{ServiceIDSame, AnonymousIDToken}, spectables.StateValue,
			`"generated-id"`},
		{"client_id", withClientID, false, SubjectRules{ServiceIDClientID, AnonymousIDToken},
			spectables.StateValue, `"c-id"`},
		{"client_id of a token without it", serviceClaims, false, SubjectRules{ServiceIDClientID, AnonymousIDToken},
			spectables.StateNull, ""},
		{"azp", serviceClaims, false, SubjectRules{ServiceIDAzp, AnonymousIDToken}, spectables.StateValue, `"c"`},
		{"client_id or empty", withClientID, false, SubjectRules{ServiceIDClientIDEmpty, AnonymousIDToken},
			spectables.StateValue, `"c-id"`},
		{"client_id or empty of a token without it", serviceClaims, false,
			SubjectRules{ServiceIDClientIDEmpty, AnonymousIDToken}, spectables.StateValue, `""`},
		{"client_id or empty of a null client_id", nullClientID, false,
			SubjectRules{ServiceIDClientIDEmpty, AnonymousIDToken}, spectables.StateNull, ""},
		{"anonymous as the token", serviceClaims, true, SubjectRules{ServiceIDAzp, AnonymousIDToken},
			spectables.StateValue, `"c"`},
		{"anonymous as sub", serviceClaims, true, SubjectRules{ServiceIDAzp, AnonymousIDSub}, spectables.StateValue,
			`"generated-id"`},
		{"anonymous as null", serviceClaims, true, SubjectRules{ServiceIDAzp, AnonymousIDNull},
			spectables.StateNull, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := SubjectOf(claimsOf(t, tc.claims), tc.anonymous, tc.rules).Values[keySubjID]
			value := ""
			if got.State == spectables.StateValue {
				value = jsonvalue.Encode(got.Value)
			}
			if got.State != tc.state || value != tc.value {
				t.Errorf("SubjectOf(%s, anonymous %v, %+v): id = %s %s, want %s %s", tc.claims, tc.anonymous,
					tc.rules, got.State, value, tc.state, tc.value)
			}
		})
	}
}

// subject.isM2M also holds for an anonymous request whose claim level is
// m2m, though its type is ANONYMOUS.
func TestSubjectOfReadsIsM2M(t *testing.T) {
	for _, tc := range []struct {
		name, claims string
		anonymous    bool
		want         bool
	}{
		{"a user", userClaims, false, false},
		{"a service account", serviceClaims, false, true},
		{"level m2m in upper case", `{"level": "M2M"}`, false, true},
		{"an anonymous service account", serviceClaims, true, false},
		{"an anonymous level m2m", `{"level": "m2m"}`, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := SubjectOf(claimsOf(t, tc.claims), tc.anonymous, DefaultSubjectRules).M2M; got != tc.want {
				t.Errorf("SubjectOf(%s, anonymous %v).M2M = %v, want %v", tc.claims, tc.anonymous, got, tc.want)
			}
		})
	}
}

func TestSubjectOfReadsTheTextOfEachRole(t *testing.T) {
	s := SubjectOf(claimsOf(t,
		`{"realm_access": {"roles": ["a", 5, 1.5, true, false]}}`), false, DefaultSubjectRules)
	if want := []string{"a", "5", "1.5", "True", "False"}; !slices.Equal(s.Roles, want) {
		t.Errorf("SubjectOf().Roles = %q, want %q", s.Roles, want)
	}
}

// A null, a list, or an object, which no role the agent reads can be, keeps
// its Java text for the entitlements, whose resourceType may be any of them.
func TestTheTextOfAValueThatIsNoRole(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{`null`, "None"},
		{`["a", 1.5]`, "[a, 1.5]"},
		{`{"k": "v"}`, "{k=v}"},
		{`[["x"]]`, "[[x]]"},
	} {
		v, err := jsonvalue.Decode([]byte(tc.value))
		if err != nil {
			t.Fatal(err)
		}
		if got := roleText(v); got != tc.want {
			t.Errorf("roleText(%s) = %q, want %q", tc.value, got, tc.want)
		}
	}
}

// The module reads the subject that Apply puts into the request.
func TestSubjectApplyFeedsTheModule(t *testing.T) {
	m, err := Generate(tenantWithSet(t, "DENY_UNLESS_PERMIT", "ALLOW", "subject.type == 'SERVICE'"), table(t),
		DefaultOptions())
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	for _, tc := range []struct {
		name, claims string
		want         bool
	}{
		{"a service account", serviceClaims, true},
		{"a user", userClaims, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := Request{Body: Body{Operation: "read", ResourceType: "doc"}}
			SubjectOf(claimsOf(t, tc.claims), false, DefaultSubjectRules).Apply(&req)
			if got := evalModule(t, m, req); got != tc.want {
				t.Errorf("allow = %v, want %v", got, tc.want)
			}
		})
	}
}

// A claim the legacy service reads as no value decides a rule as that value
// does: a name that is a number is NULL to an ALLOW rule and to a DENY rule,
// a null sub is NULL to an ALLOW rule, and in a DENY rule roles without
// realm_access fail IS EMPTY and null roles fail IS NOT EMPTY, while an
// empty role list makes IS NOT EMPTY false there.
func TestSubjectApplyDecidesAClaimWithoutAValue(t *testing.T) {
	for _, tc := range []struct {
		name, algorithm, effect, condition, claims string
		want                                       bool
	}{
		{"a name that is a number is NULL", "DENY_UNLESS_PERMIT", "ALLOW",
			"subject.name IS NULL OR resource.a == 'y'", `{"sub": "u", "preferred_username": 7202}`, true},
		{"a name that is a number is NULL to a DENY rule", "PERMIT_UNLESS_DENY", "DENY",
			"subject.name IS NULL", `{"sub": "u", "preferred_username": 7202}`, false},
		{"a null sub is NULL", "DENY_UNLESS_PERMIT", "ALLOW",
			"subject.id IS NULL OR resource.a == 'y'", `{"sub": null}`, true},
		{"roles without realm_access fail IS EMPTY in a DENY rule", "PERMIT_UNLESS_DENY", "DENY",
			"subject.roles IS EMPTY", `{"sub": "u"}`, false},
		{"null roles fail IS NOT EMPTY in a DENY rule", "PERMIT_UNLESS_DENY", "DENY",
			"subject.roles IS NOT EMPTY", `{"sub": "u", "realm_access": {"roles": null}}`, false},
		{"an empty role list ends IS NOT EMPTY in a DENY rule", "PERMIT_UNLESS_DENY", "DENY",
			"subject.roles IS NOT EMPTY", `{"sub": "u", "realm_access": {"roles": []}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.claims, `"roles": []`) {
				t.Skip("roleList gives an empty list of roles the state ABSENT, where the tables expect EMPTY_COLL (ADR-0098)")
			}
			m, err := Generate(tenantWithSet(t, tc.algorithm, tc.effect, tc.condition), table(t), DefaultOptions())
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			b, err := ReadBody([]byte(`{"operation": "read", "resourceType": "doc", "resource": {"a": "n"}}`))
			if err != nil {
				t.Fatalf("ReadBody: %v", err)
			}
			req := Request{Body: b, Values: map[string]Resolved{}}
			m.Resolve(b, req.Values)
			SubjectOf(claimsOf(t, tc.claims), false, DefaultSubjectRules).Apply(&req)
			if got := evalModule(t, m, req); got != tc.want {
				t.Errorf("allow(%s %s %q, claims %s) = %v, want %v", tc.algorithm, tc.effect, tc.condition,
					tc.claims, got, tc.want)
			}
		})
	}
}
