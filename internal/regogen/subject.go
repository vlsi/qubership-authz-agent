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
	"strconv"
	"strings"

	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/regogen/spectables"
)

// ServiceIDClaim names the claim subject.id of a service account reads.
type ServiceIDClaim string

// The readings of subject.id for a service account.
const (
	// ServiceIDSame reads the claim sub, as for a user.
	ServiceIDSame ServiceIDClaim = "same"
	// ServiceIDClientID reads the claim client_id.
	ServiceIDClientID ServiceIDClaim = "client_id"
	// ServiceIDAzp reads the claim azp.
	ServiceIDAzp ServiceIDClaim = "azp"
	// ServiceIDClientIDEmpty reads the claim client_id, and the empty
	// string where the token has none.
	ServiceIDClientIDEmpty ServiceIDClaim = "client_id_empty"
)

// AnonymousID names what subject.id of an anonymous request reads.
type AnonymousID string

// The readings of subject.id for an anonymous request.
const (
	// AnonymousIDToken reads the id of the token's subject, as for a request
	// that is not anonymous.
	AnonymousIDToken AnonymousID = "token"
	// AnonymousIDSub reads the claim sub, whatever the token's subject is.
	AnonymousIDSub AnonymousID = "sub"
	// AnonymousIDNull gives subject.id the state NULL.
	AnonymousIDNull AnonymousID = "NULL"
)

// SubjectRules holds the readings of the subject that the legacy service's
// answers have not settled yet; every other reading is fixed.
type SubjectRules struct {
	// ServiceID is the knob subject_id_service_claim of the specification.
	ServiceID ServiceIDClaim
	// AnonymousID is the knob anonymous_subject_id of the specification.
	AnonymousID AnonymousID
}

// DefaultSubjectRules are the readings of the specification's agent profile.
var DefaultSubjectRules = SubjectRules{ServiceID: ServiceIDSame, AnonymousID: AnonymousIDToken}

// serviceAccountPrefix starts the preferred_username of a service account.
const serviceAccountPrefix = "service-account-"

// The keys of the subject's members ([Ref.Key]).
var (
	keySubjID             = specKey("subj", "id")
	keySubjName           = specKey("subj", "name")
	keySubjType           = specKey("subj", "type")
	keySubjServiceAccount = specKey("subj", "serviceAccount")
	keySubjScopes         = specKey("subj", "scopes")
	keySubjRoles          = specKey("subj", "roles")
)

// Subject is the subject of a request as a module reads it.
type Subject struct {
	// Values holds the value of subject.id, name, type, serviceAccount,
	// scopes, and roles, by [Ref.Key].
	Values map[string]Resolved
	// Roles holds the text of each role, which a simplified policy matches.
	Roles []string
	// M2M is the value of subject.isM2M.
	M2M bool
	// RolesRefused is set when the claim realm_access.roles is a string, a
	// number, a boolean, an object, or a list that holds a null, a list, or
	// an object (ADR-0095 R19). The caller must deny every resource of such
	// a request without evaluating the policies (ADR-0095 R18): subject.roles
	// is then in state ERROR, which [Project] refuses only for a module that
	// reads subject.roles, and a module that does not read it projects the
	// request.
	RolesRefused bool
}

// SubjectOf reads the subject from the claims of its token. anonymous is set
// for a request that names an anonymous subject; choosing the token and
// checking it are the caller's.
//
// subject.id reads the claim sub, of a service account the claim
// rules.ServiceID names, of an anonymous request what rules.AnonymousID
// names; subject.name reads preferred_username, subject.scopes the claim
// scope, and subject.roles realm_access.roles. The state each of them gets
// for every JSON type of its claim, a missing or null claim included, is the
// table of claim readings: [idClaim], [idOrEmptyClaim], [nameClaim],
// [scopeClaim], and [rolesClaim]. A service account is a subject whose
// preferred_username starts with service-account- or whose claim level is
// m2m in any case; subject.type is SERVICE for it, USER for any other
// subject, and ANONYMOUS for an anonymous request. subject.serviceAccount is
// NULL. subject.isM2M holds for a subject of type SERVICE and for one whose
// claim level is m2m in any case.
func SubjectOf(claims *jsonvalue.Object, anonymous bool, rules SubjectRules) Subject {
	if claims == nil {
		claims = jsonvalue.NewObject()
	}
	t := token{claims: claims}
	s := Subject{Values: make(map[string]Resolved, 6)}
	s.Values[keySubjID] = t.id(anonymous, rules)
	s.Values[keySubjName] = t.read(nameClaim, "preferred_username")
	typ := "USER"
	switch {
	case anonymous:
		typ = "ANONYMOUS"
	case t.service():
		typ = "SERVICE"
	}
	s.Values[keySubjType] = Resolved{State: spectables.StateValue, Value: typ}
	s.Values[keySubjServiceAccount] = Resolved{State: spectables.StateNull}
	s.Values[keySubjScopes] = t.read(scopeClaim, "scope")
	roles := t.read(rolesClaim, "realm_access", "roles")
	s.Values[keySubjRoles] = roles
	s.RolesRefused = roles.State == spectables.StateError
	if l, ok := roles.Value.([]jsonvalue.Value); ok {
		for _, r := range l {
			s.Roles = append(s.Roles, roleText(r))
		}
	}
	s.M2M = typ == "SERVICE" || t.levelM2M()
	return s
}

// Apply sets in req the subject's values, its roles, and subject.isM2M.
func (s Subject) Apply(req *Request) {
	if req.Values == nil {
		req.Values = map[string]Resolved{}
	}
	for k, v := range s.Values {
		req.Values[k] = v
	}
	req.Roles, req.M2M = s.Roles, s.M2M
}

type token struct{ claims *jsonvalue.Object }

// claimType is the JSON type of a claim, a missing claim included.
type claimType int

const (
	claimMissing claimType = iota
	claimNull
	claimString
	claimNumber
	claimBool
	claimList
	claimObject
	claimTypes
)

var claimTypeNames = [claimTypes]string{"missing", "null", "string", "number", "boolean", "list", "object"}

func (c claimType) String() string { return claimTypeNames[c] }

func typeOfClaim(v jsonvalue.Value, ok bool) claimType {
	if !ok {
		return claimMissing
	}
	switch v.(type) {
	case nil:
		return claimNull
	case string:
		return claimString
	case jsonvalue.Number:
		return claimNumber
	case bool:
		return claimBool
	case []jsonvalue.Value:
		return claimList
	}
	return claimObject
}

// claimReading gives a subject attribute its state and value from one claim,
// by the JSON type of the claim. subject.id, name, scopes, and roles take
// their value from a claim only through a claim reading ([token.read]), so
// the state of a claim to which legacy gives no value is set in the readings
// and nowhere else. subject.type and subject.isM2M only test whether a claim
// is a given string, and read it with [token.claim].
type claimReading [claimTypes]func(v jsonvalue.Value) Resolved

// The claim readings of the subject's attributes.
var (
	// idClaim is subject.id: a missing or null claim is NULL, a list is its
	// Java text, and any other value is itself.
	idClaim = claimReading{
		claimMissing: stateOnly(spectables.StateNull), claimNull: stateOnly(spectables.StateNull),
		claimString: itself, claimNumber: itself, claimBool: itself, claimList: javaText, claimObject: itself,
	}
	// idOrEmptyClaim is subject.id under [ServiceIDClientIDEmpty]: idClaim,
	// except that a missing claim is the empty string.
	idOrEmptyClaim = withMissing(idClaim, emptyText)
	// nameClaim is subject.name: idClaim, except that a number is NULL.
	nameClaim = claimReading{
		claimMissing: stateOnly(spectables.StateNull), claimNull: stateOnly(spectables.StateNull),
		claimString: itself, claimNumber: stateOnly(spectables.StateNull), claimBool: itself, claimList: javaText,
		claimObject: itself,
	}
	// scopeClaim is subject.scopes: a string split at white space, and
	// PIP_NULL for a string that holds no scope and for any other claim.
	scopeClaim = claimReading{
		claimMissing: stateOnly(spectables.StatePIPNull), claimNull: stateOnly(spectables.StatePIPNull),
		claimString: splitScopes, claimNumber: stateOnly(spectables.StatePIPNull),
		claimBool: stateOnly(spectables.StatePIPNull), claimList: stateOnly(spectables.StatePIPNull),
		claimObject: stateOnly(spectables.StatePIPNull),
	}
	// rolesClaim is subject.roles: a missing or null claim is PIP_NULL, a
	// null collection; an empty list is EMPTY_COLL; a list of strings,
	// numbers, and booleans is itself. Every other claim is ERROR, the mark of
	// a token whose roles the agent refuses ([Subject.RolesRefused]).
	rolesClaim = claimReading{
		claimMissing: stateOnly(spectables.StatePIPNull), claimNull: stateOnly(spectables.StatePIPNull),
		claimString: stateOnly(spectables.StateError), claimNumber: stateOnly(spectables.StateError),
		claimBool: stateOnly(spectables.StateError), claimList: roleList,
		claimObject: stateOnly(spectables.StateError),
	}
)

// withMissing is r with read for a missing claim.
func withMissing(r claimReading, read func(jsonvalue.Value) Resolved) claimReading {
	r[claimMissing] = read
	return r
}

func stateOnly(st spectables.State) func(jsonvalue.Value) Resolved {
	return func(jsonvalue.Value) Resolved { return Resolved{State: st} }
}

func itself(v jsonvalue.Value) Resolved { return Resolved{State: spectables.StateValue, Value: v} }

func emptyText(jsonvalue.Value) Resolved { return Resolved{State: spectables.StateValue, Value: ""} }

func javaText(v jsonvalue.Value) Resolved {
	return Resolved{State: spectables.StateValue, Value: legacyvalue.Text(v)}
}

func splitScopes(v jsonvalue.Value) Resolved {
	scopes := strings.FieldsFunc(v.(string), isPySpace)
	if len(scopes) == 0 {
		return Resolved{State: spectables.StatePIPNull}
	}
	l := make([]jsonvalue.Value, len(scopes))
	for i, x := range scopes {
		l[i] = x
	}
	return Resolved{State: spectables.StateValue, Value: l}
}

func roleList(v jsonvalue.Value) Resolved {
	l := v.([]jsonvalue.Value)
	if len(l) == 0 {
		return Resolved{State: spectables.StateEmptyColl}
	}
	for _, r := range l {
		switch r.(type) {
		case nil, []jsonvalue.Value, *jsonvalue.Object:
			return Resolved{State: spectables.StateError}
		}
	}
	return Resolved{State: spectables.StateValue, Value: v}
}

// claim is the claim at path: every step but the last names a member of an
// object, and a step that is not an object leaves the claim missing.
func (t token) claim(path ...string) (jsonvalue.Value, bool) {
	var v jsonvalue.Value = t.claims
	for _, name := range path {
		o, ok := v.(*jsonvalue.Object)
		if !ok {
			return nil, false
		}
		if v, ok = o.Get(name); !ok {
			return nil, false
		}
	}
	return v, true
}

// read is the attribute r reads from the claim at path.
func (t token) read(r claimReading, path ...string) Resolved {
	v, ok := t.claim(path...)
	return r[typeOfClaim(v, ok)](v)
}

func (t token) id(anonymous bool, rules SubjectRules) Resolved {
	if anonymous {
		switch rules.AnonymousID {
		case AnonymousIDNull:
			return Resolved{State: spectables.StateNull}
		case AnonymousIDSub:
			return t.read(idClaim, "sub")
		}
	}
	if !t.service() {
		return t.read(idClaim, "sub")
	}
	switch rules.ServiceID {
	case ServiceIDClientID, ServiceIDAzp:
		return t.read(idClaim, string(rules.ServiceID))
	case ServiceIDClientIDEmpty:
		return t.read(idOrEmptyClaim, "client_id")
	}
	return t.read(idClaim, "sub")
}

func (t token) service() bool {
	user, _ := t.claim("preferred_username")
	if s, ok := user.(string); ok && strings.HasPrefix(s, serviceAccountPrefix) {
		return true
	}
	return t.levelM2M()
}

// levelM2M reports whether the claim level is the string m2m in any case.
func (t token) levelM2M() bool {
	level, _ := t.claim("level")
	s, ok := level.(string)
	return ok && strings.ToLower(s) == "m2m"
}

// isPySpace reports the characters at which the specification splits the
// claim scope: those of Python's str.split, which are Go's white space and
// the separators U+001C to U+001F.
func isPySpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0x1c, 0x1d, 0x1e, 0x1f, 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f,
		0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// roleText is the text of a role that a simplified policy matches: a string
// as itself, a number as written, true, false, and null as Python prints
// them (True, False, None), and a list or an object as its Java text.
func roleText(v jsonvalue.Value) string {
	switch v := v.(type) {
	case string:
		return v
	case jsonvalue.Number:
		return string(v)
	case bool:
		return strings.ToUpper(strconv.FormatBool(v)[:1]) + strconv.FormatBool(v)[1:]
	case nil:
		return "None"
	}
	return legacyvalue.Text(v)
}
