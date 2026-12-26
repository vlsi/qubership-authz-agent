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
	"encoding/json"
	"fmt"
	"strings"

	"authz-agent/internal/jsonpath"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/legacyvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// keySubjPermissions is the key of subject.permissions ([Ref.Key]).
var keySubjPermissions = specKey("subj", "permissions")

// pipNamePermissions is the name of the operand the mapping tables give.
const pipNamePermissions = "subject.permissions"

// ResolveSubject sets in req.Values the value of each operand of m that
// the subject's token, the request's headers, and the tenant's mapping
// tables give without a call, as the specification's resolve_subject does
// under the agent profile: a TOKEN PIP from req.Claims, a HEADER PIP from
// req.Headers, and subject.permissions from the MAPPING PIPs
// ([Module.permissions]). A MAPPING PIP read by its own name is ABSENT
// (mapping_own_name=ABSENT), and so is subject.isM2M as an operand of a
// comparison, whose domain holds that state alone.
// subject.entitledResources is left to
// the module, which calls the entitlements service, unless req names no
// such service: then it is ERROR, and the result holds [entitlementsPIP],
// the name the reason of a denial gives that source. A placeholder a PIP's
// request reads takes its value from its source as an operand does:
// ${subject.permissions} from the mapping tables, whether or not a
// condition reads subject.permissions; any other that nothing gives is
// ABSENT. An operand
// req.Values already holds is left as it is.
//
// The knobs of the agent profile these follow, which the export of the
// tables does not carry: header_lookup=fold, header_charset=latin1,
// header_value_ows_trim=true, header_empty_string_is_absent=true,
// header_default_on_empty=true, header_split_comma=true,
// idiom_header_item_split=java, split_drops_trailing_empty=true,
// idiom_header_item_trim=unicode, token_odd_claim=ERROR,
// jsonpath_root_bracket=KEY, token_default_split_comma=true,
// token_absent_state=PIP_EMPTY, on_behalf_token_default=apply,
// pip_set_dedupe=true, idiom_pip_set_key=value, pip_single_as_scalar=true.
func (m *Module) ResolveSubject(req *Request) []string {
	if req.Values == nil {
		req.Values = map[string]Resolved{}
	}
	var unread []string
	for _, r := range m.Refs {
		if r.Pass || r.Path != "" {
			continue
		}
		if _, ok := req.Values[r.Key]; ok {
			continue
		}
		var v Resolved
		switch r.Kind {
		case spectables.KindPIPToken, spectables.KindPIPHeader:
			decl, ok := m.pips(pipName(r.Key))
			if !ok {
				continue
			}
			v = m.locals.read(decl, req)
		case spectables.KindPIPGeneral, spectables.KindPIPFiltered:
			// the module calls them itself
			continue
		case spectables.KindSubjPermissions:
			v = m.permissions(req)
		case spectables.KindPIPMapping, spectables.KindSubjIsM2M:
			v = Resolved{State: spectables.StateAbsent}
		case spectables.KindEntitled:
			if req.Entitlements != "" {
				// the module calls the service itself
				continue
			}
			v = Resolved{State: spectables.StateError}
			// the name a call of the service that is not made goes by
			unread = append(unread, entitlementsPIP)
		default:
			continue
		}
		req.Values[r.Key] = v
	}
	for _, k := range m.placeholders {
		if _, ok := req.Values[k]; ok {
			continue
		}
		if k == keySubjPermissions {
			// the mapping tables give it whether or not a condition reads it
			req.Values[k] = m.permissions(req)
			continue
		}
		req.Values[k] = Resolved{State: spectables.StateAbsent}
	}
	return unread
}

// pipName is the declared name of the PIP whose operand key is key,
// ["subj", "<name without subject.>"].
func pipName(key string) string {
	var parts []string
	if json.Unmarshal([]byte(key), &parts) != nil || len(parts) != 2 {
		return ""
	}
	return "subject." + parts[1]
}

// headerPIP is the value of a HEADER PIP: the request header the
// declaration names, by its name in any case, or else the declaration's
// default value, split at commas into a list of trimmed items.
func headerPIP(decl *policyir.PIP, headers map[string]string) Resolved {
	return readHeader(decl, headers, nil)
}

func readHeader(decl *policyir.PIP, headers map[string]string, source *localSource) Resolved {
	hv, ok := headers[strings.ToLower(decl.Header)]
	if ok {
		hv = latin1(hv)
		hv = strings.Trim(hv, " \t")
	}
	if hv == "" {
		if source != nil {
			return source.fallback
		}
		hv, ok = defaultText(decl.DefaultValue)
	}
	if !ok || hv == "" {
		return Resolved{State: spectables.StatePIPEmpty}
	}
	return pipList(splitItems(hv))
}

// latin1 reads the bytes of a header value as ISO-8859-1, each byte one
// character, as the legacy service's servlet container reads them.
func latin1(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteRune(rune(s[i]))
	}
	return b.String()
}

// selectedToken is the value of the TOKEN PIP of source for the selection
// sel of its claim; body is set for a placeholder of requestAttributes.
func selectedToken(sel jsonpath.Result, source *localSource, body bool) Resolved {
	missing := false
	switch sel.Kind {
	case jsonpath.KindMissing, jsonpath.KindNullParent, jsonpath.KindIndexOutOfBounds:
		missing = true
	case jsonpath.KindMany:
		l, _ := sel.Value.([]jsonvalue.Value)
		missing = len(l) == 0
	case jsonpath.KindOne:
		missing = sel.Value == nil
	case jsonpath.KindTooLarge:
		return Resolved{State: spectables.StateError, refusedBy: readRefusal{kind: refusedWork}}
	default:
		return Resolved{State: spectables.StateError}
	}
	if missing {
		if body && sel.Kind == jsonpath.KindMany && !source.hasDefault {
			return Resolved{State: spectables.StateEmptySel}
		}
		return source.fallback
	}
	if l, ok := sel.Value.([]jsonvalue.Value); ok {
		return pipList(l)
	}
	return Resolved{State: spectables.StateValue, Value: sel.Value}
}

// claimPath returns the claim of TOKEN PIP decl compiled, a path from the
// root of the claims with or without its $: nil for a blank claim, and an
// error for a claim outside the jsonPath subset. The compiled path comes
// from the cache of [regobuiltins.CompileRootKeyPath], so a request reuses
// it while the cache holds it.
func claimPath(decl *policyir.PIP) (*jsonpath.Path, error) {
	claim := decl.Claim
	if strings.TrimSpace(claim) == "" {
		return nil, nil
	}
	path := "." + claim
	if strings.HasPrefix(claim, "$") {
		path = claim[1:]
	}
	p, err := regobuiltins.CompileRootKeyPath(path)
	if err != nil {
		return nil, fmt.Errorf("claim %q of PIP %s: %w", decl.Claim, decl.Name, err)
	}
	return p, nil
}

// tokenDefault returns the text of the defaultValue that TOKEN PIP decl gives
// for a missing claim; ok is false where it gives none. A default applies
// only where Python counts its JSON value true ([truthy]), so null, false, 0,
// "", [], and {} give none, and the text is the one [defaultText] gives.
func tokenDefault(decl *policyir.PIP) (string, bool) {
	if decl.DefaultValue == "" {
		return "", false
	}
	v, err := jsonvalue.Decode([]byte(decl.DefaultValue))
	if err != nil || !truthy(v) {
		return "", false
	}
	return defaultText(decl.DefaultValue)
}

// defaultText is the text of a declaration's defaultValue, the compacted
// JSON policyir keeps, as the specification's str() gives it; ok is false
// for an absent or null default.
func defaultText(raw string) (string, bool) {
	if raw == "" || raw == "null" {
		return "", false
	}
	v, err := jsonvalue.Decode([]byte(raw))
	if err != nil {
		return "", false
	}
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		if x {
			return "True", true
		}
		return "False", true
	}
	return legacyvalue.Text(v), true
}

// splitItems splits a comma-separated value as Java's String.split does,
// trailing empty items dropped, and trims each item of white space.
func splitItems(s string) []jsonvalue.Value {
	parts := strings.Split(s, ",")
	for len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	out := make([]jsonvalue.Value, len(parts))
	for i, p := range parts {
		out[i] = strings.TrimFunc(p, isPySpace)
	}
	return out
}

// pipList is a list a PIP gives, its repeats dropped: PIP_EMPTY for none,
// the value itself for one, a list also, and the PIP list for more.
func pipList(l []jsonvalue.Value) Resolved {
	l = dedupe(l)
	switch len(l) {
	case 0:
		return Resolved{State: spectables.StatePIPEmpty}
	case 1:
		return Resolved{State: spectables.StateValue, Value: l[0]}
	}
	return Resolved{State: spectables.StateValue, Value: l, PIPList: true}
}
