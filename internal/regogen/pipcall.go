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
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/types"

	"authz-agent/internal/jsonpath"
	"authz-agent/internal/jsonvalue"
	"authz-agent/internal/policyir"
	"authz-agent/internal/regobuiltins"
	"authz-agent/internal/regogen/spectables"
)

// A GENERAL or FILTERED PIP is a function of the module, pip_<Var>, whose
// value is the PIP's record; a clause that reads the PIP binds the record
// from it:
//
//	pip_<Var> := nc.pip.record(q, pip_send(q), <ID>) if q := input.pip_requests[<ID>]
//
// Go builds q before the query: the request nc.http.send sends, or {"state":
// <state>} where the agent makes no call, so the network is reached only from a
// clause that needs the PIP. nc.pip.record reads the response as the
// specification's general_value and resolve_pip do under the agent profile and
// returns the record. The rules of the request and of the response follow the
// specification's knobs of the agent profile, which the export of the tables
// does not carry; pipKnobs names each.

// pipSendText is the function every module with a GENERAL or FILTERED PIP
// carries, after a blank line.
const pipSendText = "pip_send(q) := null if q." + queryState + "\n\npip_send(q) := nc.http.send(q) if not q." + queryState + "\n"

// pipText returns the function of the PIP of r.
func pipText(r *Ref) string {
	return fmt.Sprintf("pip_%s := nc.pip.record(q, pip_send(q), %s) if q := input.%s[%s]\n\n", r.Var,
		lit(r.ID), memberPIPRequests, lit(r.ID))
}

// compileReplyPath returns the path nc.pip.record selects from the body of the
// response of decl, without the $, as text and compiled: the jsonPath of a
// declaration of type JSON (jsonpath_types=JSON), where a path without $ starts
// at the root (jsonpath_no_dollar=ROOT) and a leading ['key'] step selects the
// member key ([jsonpath.CompileRootKey]); [rootPath] for the jsonPath $, which
// selects the whole body; "" and nil for a declaration whose body is the value.
// It fails for a path outside the subset [jsonpath] accepts.
func compileReplyPath(decl *policyir.PIP) (string, *jsonpath.Path, error) {
	jp := decl.JSONPath
	if jp == "" || decl.ReturnType != "JSON" {
		return "", nil, nil
	}
	switch {
	case jp == rootPath:
		// The empty path selects the root.
	case strings.HasPrefix(jp, "$"):
		jp = jp[1:]
	case !strings.HasPrefix(jp, "["):
		jp = "." + jp
	}
	path, err := jsonpath.CompileRootKey(strings.TrimPrefix(jp, rootPath))
	if err != nil {
		return "", nil, fmt.Errorf("jsonPath %q of PIP %s: %w", decl.JSONPath, decl.Name, err)
	}
	return jp, path, nil
}

// rootPath is the path of [compileReplyPath] that selects the whole body. Any other
// path starts with a step, . or [.
const rootPath = "$"

var (
	placeholderRE     = regexp.MustCompile(`\$\{([^}]+)\}`)
	fullPlaceholderRE = regexp.MustCompile(`^\$\{([^}]+)\}$`)
)

// The knobs of the specification's agent profile that the request and the
// response of a GENERAL or FILTERED PIP follow, with their values in this
// file, so that a search finds what a change of the profile touches:
//
//	remote_pip_subjects=observed, remote_pip_anonymous=ABSENT, remote_pip_refused=ERROR,
//	absent_request_attributes=null, request_attr_other_source=text, request_attr_in_text=as_written,
//	request_attr_list=as_written, request_attr_is_m2m=value,
//	request_attr_roles_empty=null, request_attr_resource_type=text,
//	request_attr_empty_pip=null, request_attr_empty_coll=empty, request_attr_local_raw=HEADER,
//	pip_http_method=doc, absent_url=NULL, url_null_value=as_written, url_resource_placeholder=ERROR,
//	url_reading=JAVA_URI, idiom_url_value_text=java, pip_forward_auth=own, pip_forward_tenant=param,
//	pip_forward_declared=present, pip_forward_trim=true, pip_forward_reserved=fixed,
//	header_lookup=fold, idiom_general_json=strict, jsonpath_types=JSON, json_without_jsonpath=body,
//	jsonpath_no_dollar=ROOT, jsonpath_selects_null=NULL, jsonpath_number_is_value=false,
//	general_object_state=PIP_NULL, general_string_state=PIP_NULL, raw_json_string=BODY,
//	general_bool_is_error=true, general_number_is_error=true, general_scalar_subset_value=true,
//	general_single_non_string_is_error=true, general_single_number_is_odd=true,
//	general_single_list_is_odd=true, pip_set_dedupe=true, idiom_pip_set_key=value,
//	pip_single_as_scalar=true, pip_one_call_per_request=false
//
// The functions depart from the profile seven times:
//
//   - A body that is not empty and is not one JSON value, such as an HTML
//     page or truncated JSON, fails the PIP, where the profile and the
//     recorded answers read it as a JSON string body, and so a null source.
//   - A url gets a value for ${subject.id} alone, and only a value of the
//     characters of [urlValueError] ([callURL]); any other placeholder or
//     value fails the PIP without a call, where the profile calls the url as
//     written, # or ? in the value included.
//   - That value is the subject's own id, where the profile reads a HEADER
//     PIP the tenant declares as subject.id.
//   - A url that [regobuiltins.CheckURL] refuses, such as one with a % that
//     starts no escape in its path, fails the PIP, where the profile calls
//     it. So does a url that puts ${subject.id} right after a %, or after a %
//     and one hex digit, which [callURL] refuses before it puts the value
//     in.
//   - A declaration that names Accept-Encoding or TE does not forward the
//     caller's: the agent reads the answer, so it asks for the codings it
//     decodes.
//   - Against pip_one_call_per_request=false, nc.http.send answers an equal
//     request of one decision request from its cache, so a PIP that two
//     operands read is called once. No answer is reused across decision
//     requests, whatever the declaration's cacheable says.
//   - Against request_attr_roles_empty=null, ${subject.roles} in
//     requestAttributes is [] where the claim realm_access.roles is []; it is
//     null, as in the profile, where the claim is missing or null.

// pipPlaceholders returns the keys of the subject's operands that a call of
// the plan plan of decl puts into its request, which [Project] needs in
// [Request.Values]. The url puts in the subject's id alone ([callURL]); the
// requestAttributes count only where the call sends them ([callPlan].body),
// and a placeholder of theirs that [attrPIP] names reads [Request.Headers]
// or [Request.Claims] instead.
func pipPlaceholders(decl *policyir.PIP, plan *callPlan, pips func(string) (*policyir.PIP, bool)) []string {
	var exprs []string
	var keys []string
	if slices.ContainsFunc(placeholderRE.FindAllStringSubmatch(decl.URL, -1), func(m []string) bool {
		return m[1] == urlPlaceholder
	}) {
		keys = append(keys, specKey("subj", strings.TrimPrefix(urlPlaceholder, "subject.")))
	}
	for _, a := range plan.body {
		mapAttrPlaceholders(a.value, func(expr string) jsonvalue.Value {
			exprs = append(exprs, expr)
			return nil
		})
	}
	for _, expr := range exprs {
		attr, ok := strings.CutPrefix(expr, "subject.")
		if !ok || attr == "isM2M" {
			continue
		}
		if _, ok := attrPIP(expr, pips); ok {
			continue
		}
		if k := specKey("subj", attr); !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	return keys
}

// callPlan is what the declaration of a GENERAL or FILTERED PIP alone
// decides about its call ([planCall]). It is the one source of what a call
// sends: the placeholders a request resolves ([pipPlaceholders]), the body
// [pipCall] builds, whether the call reads the item of a bulk request
// ([pipReadsItem]), and what the load checks ([gen.fitPIP]) all read body.
type callPlan struct {
	// sources holds one selection per placeholder. reply selects the
	// response, with jp identifying it in the generated rule.
	sources  map[string]bodyFit
	jp       string
	reply    *jsonpath.Path
	replyErr error
	// method is the HTTP method of the call.
	method string
	// body holds the requestAttributes a call sends, decoded, by key in
	// order, where sends is set; nil otherwise.
	body []callAttr
	// sends is set where a call carries its requestAttributes: the agent
	// makes it, its method is not GET, and [callURL] takes its url.
	sends bool
	// nullBody is set where the declaration has no requestAttributes, so a
	// call that sends them sends null.
	nullBody bool
	// noURL is set where the declaration has no url, so the agent makes no
	// call and the record has the state of a null body.
	noURL bool
	// refused says why no call can carry the declaration, "" where one can;
	// the record of such a call is ERROR, as of a failed source.
	refused string
	// urlErr says why [callURL] refuses the url of every call, nil where it
	// takes it: only ${subject.id} gets a value, of characters that complete
	// no escape, so a url refused for the value of [anyURLValue] is refused
	// for every value.
	urlErr error
}

// callAttr is one member of the requestAttributes of a call.
type callAttr struct {
	key   string
	value jsonvalue.Value
}

// planCall is the declaration half of [pipCall]: the method and the
// requestAttributes of every call of decl, whether the declaration alone
// keeps the agent from making it, and whether the call sends its
// requestAttributes. A requestAttributes value that is not JSON and an
// httpMethod that is not an HTTP token ([validMethod]) refuse every call,
// since the agent cannot send it. The generator plans each declaration once
// ([gen.plan]), and a module keeps the plans ([Module.plans]).
func planCall(decl *policyir.PIP, pips func(string) (*policyir.PIP, bool)) *callPlan {
	p := &callPlan{nullBody: decl.RequestAttributes == nil}
	p.jp, p.reply, p.replyErr = compileReplyPath(decl)
	var attrs []callAttr
	for _, k := range slices.Sorted(mapsKeys(decl.RequestAttributes)) {
		v, err := jsonvalue.Decode([]byte(decl.RequestAttributes[k]))
		if err != nil {
			// policyir keeps a value as compacted JSON
			p.refused = fmt.Sprintf("requestAttributes %q is not JSON", k)
			return p
		}
		attrs = append(attrs, callAttr{k, v})
	}
	method := decl.HTTPMethod
	if method == "" {
		method = "POST"
	}
	// the declared token is checked before the case is changed: ToUpper maps
	// letters outside ASCII, such as ſ (U+017F), to ASCII ones
	p.method = strings.ToUpper(method)
	switch {
	case decl.URL == "":
		p.noURL = true
	case !validMethod(method):
		p.refused = fmt.Sprintf("the httpMethod %q is not an HTTP method", decl.HTTPMethod)
	default:
		_, p.urlErr = callURL(decl.URL, anyURLValue)
	}
	p.sends = p.refused == "" && !p.noURL && p.method != "GET" && p.urlErr == nil
	if p.sends {
		p.body = attrs
		p.sources = make(map[string]bodyFit)
		for _, a := range attrs {
			mapAttrPlaceholders(a.value, func(expr string) jsonvalue.Value {
				if _, ok := p.sources[expr]; !ok {
					p.sources[expr] = bodySource(expr, pips)
				}
				return nil
			})
		}
	}
	return p
}

// validMethod reports whether m is an HTTP token (RFC 9110, section 5.6.2),
// as a method must be for the HTTP client to send it.
func validMethod(m string) bool {
	if m == "" {
		return false
	}
	for i := 0; i < len(m); i++ {
		if !tokenChar(m[i]) {
			return false
		}
	}
	return true
}

// tokenChar reports whether c is a tchar of RFC 9110, section 5.6.2.
func tokenChar(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' ||
		strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// pipCall returns the q of the PIP of r on req: the request object of
// nc.http.send, or the q of [stateCall] for a call the agent does not make:
// ERROR for one [planCall] refuses, a [refusedCall] for one whose url
// [callURL] refuses, and a [refusedBodyCall] for one whose requestAttributes
// read a value that a limit refuses.
func pipCall(r *Ref, req *Request) *ast.Term {
	decl, plan := r.pip, r.plan
	if st, refused := remoteRefused(req); refused {
		return stateCall(decl.Name, st)
	}
	if plan.refused != "" {
		return stateCall(decl.Name, spectables.StateError)
	}
	if plan.noURL {
		// no url, no call: the state of a null body
		return stateCall(decl.Name, spectables.StatePIPNull)
	}
	method := plan.method
	// a call that sends no body, a GET among them, substitutes nothing
	var body *ast.Term
	var key, expr string
	var refused readRefusal
	if plan.sends {
		key, body, expr, refused = plan.requestBody(req)
	}
	url, err := callURL(decl.URL, func(string) jsonvalue.Value { return urlID(req) })
	if err != nil || refused.kind != "" {
		sentBody := ""
		if plan.sends {
			if text, ok := body.Value.(ast.String); ok {
				sentBody = string(text)
			} else {
				sentBody = body.String()
			}
		}
		digest := regobuiltins.CallDigest(jsonvalue.Encode(urlID(req)), sentBody)
		if err != nil {
			return refusedCall(decl.Name, err.Error(), digest)
		}
		why := policyir.Textf("${%s} in requestAttributes: %s", expr, refused.text())
		return refusedBodyCall(decl.Name, refused.kind, why.String(), digest)
	}
	headers := tenantHeaders(req)
	for _, name := range strings.Split(decl.Headers, ",") {
		name = strings.TrimFunc(name, func(r rune) bool { return r <= ' ' })
		low := strings.ToLower(name)
		if name == "" || ownHeaders[low] {
			continue
		}
		if v, ok := req.Headers[low]; ok {
			headers.Insert(ast.StringTerm(low), ast.StringTerm(v))
		} else if low == "incoming-token" && req.IncomingToken != "" {
			headers.Insert(ast.StringTerm(low), ast.StringTerm(req.IncomingToken))
		}
	}
	items := [][2]*ast.Term{
		ast.Item(ast.StringTerm("method"), ast.StringTerm(method)),
		ast.Item(ast.StringTerm("url"), ast.StringTerm(url)),
		ast.Item(ast.StringTerm("headers"), ast.NewTerm(headers)),
		ast.Item(ast.StringTerm("raise_error"), ast.BooleanTerm(false)),
		ast.Item(ast.StringTerm("pip"), ast.StringTerm(decl.Name)),
	}
	if plan.sends {
		items = append(items, ast.Item(ast.StringTerm(key), body))
	}
	return ast.ObjectTerm(items...)
}

// requestBody keeps a large request as one JSON string, shared by PIPs
// that send the same body for this resource. Small requests keep their
// structured form so a Rego mock can inspect individual attributes. It also
// returns the first placeholder of requestAttributes whose value a limit
// refuses, with the refusal, for which the call must not be made.
func (p *callPlan) requestBody(req *Request) (string, *ast.Term, string, readRefusal) {
	var attrs jsonvalue.Value
	var expr string
	var refused readRefusal
	if !p.nullBody {
		o := jsonvalue.NewObject()
		for _, a := range p.body {
			v, at, why := substituteAttr(a.value, req, p.sources)
			if refused.kind == "" {
				expr, refused = at, why
			}
			o.Set(a.key, v)
		}
		attrs = o
	}
	body := jsonvalue.NewObject()
	body.Set("requestAttributes", attrs)
	if _, small := jsonvalue.EncodeLimit(body, 1024); small {
		return "body", jsonTerm(body), expr, refused
	}
	text := jsonvalue.EncodeRequest(body)
	term := req.preparedBodies[text]
	if term == nil {
		term = ast.StringTerm(text)
		if req.preparedBodies == nil {
			req.preparedBodies = make(map[string]*ast.Term)
		}
		req.preparedBodies[text] = term
	}
	return regobuiltins.EncodedBody, term, expr, refused
}

// urlID returns the value ${subject.id} puts into the url of a call for
// the subject of req, nil where [noValue] gives subject.id no value there.
func urlID(req *Request) jsonvalue.Value {
	id := req.Values[keySubjID]
	if noValue(nvSubjectScalar, id.State, inURL) != formValue {
		return nil
	}
	return id.Value
}

// urlPlaceholder is the one placeholder a url of a PIP gets a value for.
const urlPlaceholder = "subject.id"

// callURL returns the url to call for a PIP declared with url, with
// ${subject.id} replaced by what value returns for it. value returns nil
// where the subject has no value.
//
// callURL returns an error, and the agent makes no call, where:
//
//   - the url holds another placeholder, which the legacy service either
//     refuses at save or leaves as written;
//   - the url holds ${subject.id} before its path, where the value would
//     name the host the agent's token goes to;
//   - the url holds ${subject.id} in its fragment, which the request does
//     not carry;
//   - the url before ${subject.id} holds a % that two hex digits do not
//     follow ([regobuiltins.OpenEscapes]): right before the placeholder, a
//     value put in would complete the escape;
//   - ${subject.id} has no value, or a value [subjectIDText] refuses;
//   - [regobuiltins.CheckURL] refuses the url built.
//
// The error names the placeholder, or the first character of the value it
// refuses, and not the value, which comes from the caller.
func callURL(url string, value func(expr string) jsonvalue.Value) (string, error) {
	path := urlPathStart(url)
	fragment := len(url)
	if i := strings.IndexByte(url[path:], '#'); i >= 0 {
		fragment = path + i
	}
	var b strings.Builder
	last := 0
	for _, loc := range placeholderRE.FindAllStringIndex(url, -1) {
		b.WriteString(url[last:loc[0]])
		last = loc[1]
		m := url[loc[0]:loc[1]]
		if m[2:len(m)-1] != urlPlaceholder {
			return "", fmt.Errorf("the url holds %s, and only ${%s} gets a value in a url", m, urlPlaceholder)
		}
		if loc[0] < path {
			return "", fmt.Errorf("the url holds %s before its path, where no value is put", m)
		}
		if loc[0] > fragment {
			return "", fmt.Errorf("the url holds %s in its fragment, where no value is put", m)
		}
		// a value put right after % or % and one hex digit would complete
		// the escape, so the url up to here has to pass as it stands
		if regobuiltins.OpenEscapes(url[:loc[0]]) {
			return "", fmt.Errorf("the url holds a %% that two hex digits do not follow before %s", m)
		}
		v := value(urlPlaceholder)
		if v == nil {
			return "", fmt.Errorf("%s has no value to put in the url", m)
		}
		s, err := subjectIDText(v)
		if err != nil {
			return "", fmt.Errorf("the value of %s %w", m, err)
		}
		b.WriteString(s)
	}
	b.WriteString(url[last:])
	s := b.String()
	if err := regobuiltins.CheckURL(s); err != nil {
		return "", err
	}
	return s, nil
}

// subjectIDText returns the text that the value v of subject.id puts into a
// url, or why none does: v is not a string, or [urlValueError] refuses it.
// ADR-0098 R16 and R18 ask for a string, so the number 7 is refused where
// the string "7" is not.
func subjectIDText(v jsonvalue.Value) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", errors.New("is not a string")
	}
	return s, urlValueError(s)
}

// urlValueError returns why the text s of a value does not go into a url,
// nil where it does: it is empty, it is . or .., or it holds a character
// other than the unreserved ones of RFC 3986, A to Z, a to z, 0 to 9, -, .,
// _, and ~. Such a value stands as written where percent-encoding would
// give the same text, so the url is the one the legacy service calls; and it
// can make no other path, query, or fragment of the url than the one the
// declaration writes.
func urlValueError(s string) error {
	switch s {
	case "":
		return errors.New("is empty")
	case ".", "..":
		return fmt.Errorf("is %q, which names another segment of the path", s)
	}
	for _, r := range s {
		if !unreserved(r) {
			return fmt.Errorf("holds %q, which a value in a url may not hold", string(r))
		}
	}
	return nil
}

// unreserved reports whether r is an unreserved character of RFC 3986.
func unreserved(r rune) bool {
	return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' ||
		r == '-' || r == '.' || r == '_' || r == '~'
}

// urlPathStart returns the offset in url, a url as a declaration writes it,
// where its path begins: past the host of a url with a scheme, and the end of
// a url without a scheme of its own, so that [pipCall] puts no value into
// such a url.
func urlPathStart(url string) int {
	if i := strings.Index(url, "://"); i >= 0 {
		if j := strings.IndexAny(url[i+3:], "/?#"); j >= 0 {
			return i + 3 + j
		}
	}
	return len(url)
}

// ownHeaders are the headers of a PIP call, by lower-case name, that the
// agent sets and a declaration does not forward from the caller: the
// agent's token, the tenant, the request id, and the content codings the
// agent reads the answer in. A caller's Accept-Encoding would ask the PIP
// for a coding such as br that the agent cannot decode, and fail the PIP.
var ownHeaders = map[string]bool{"authorization": true, "tenant": true, "x-request-id": true,
	"accept-encoding": true, "te": true}

func mapsKeys(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// tenantHeaders returns the headers every call the agent makes for req
// starts from: the tenant of req in Tenant, or none where req has no tenant.
func tenantHeaders(req *Request) ast.Object {
	headers := ast.NewObject()
	if req.Tenant != "" {
		headers.Insert(ast.StringTerm("Tenant"), ast.StringTerm(req.Tenant))
	}
	return headers
}

// subjectCall returns the q of the call the agent makes to the service at
// base for the subject of req, for the source pip: a GET with no body and
// with [tenantHeaders], of the url that joins base, before, the subject.id
// of req, as written, and after. Without base or a subject.id
// value ([noValue] gives formFail for every state without one, ADR-0098 R18),
// it returns a [stateCall] of state ERROR. An id that [subjectIDText] refuses,
// as it does for a placeholder in the url of a PIP, gives a [refusedCall], so
// the refusal counts under the outcome url.
func subjectCall(req *Request, pip, base, before, after string) *ast.Term {
	id := req.Values[keySubjID]
	if base == "" || noValue(nvSubjectScalar, id.State, inPath) != formValue {
		return stateCall(pip, spectables.StateError)
	}
	seg, err := subjectIDText(id.Value)
	if err != nil {
		return refusedCall(pip, "subject.id "+err.Error(), regobuiltins.CallDigest(base, jsonvalue.Encode(id.Value)))
	}
	url, err := subjectURL(base, before, seg, after)
	if err != nil {
		return refusedCall(pip, err.Error(), regobuiltins.CallDigest(base, jsonvalue.Encode(id.Value)))
	}
	return ast.ObjectTerm(
		ast.Item(ast.StringTerm("method"), ast.StringTerm("GET")),
		ast.Item(ast.StringTerm("url"), ast.StringTerm(url)),
		ast.Item(ast.StringTerm("headers"), ast.NewTerm(tenantHeaders(req))),
		ast.Item(ast.StringTerm("raise_error"), ast.BooleanTerm(false)),
		ast.Item(ast.StringTerm("pip"), ast.StringTerm(pip)))
}

// subjectURL joins the url of a [subjectCall]: base without its trailing
// slashes, before, the path segment seg of the subject, and after. It returns
// an error, and the agent makes no call, where base holds a query or a
// fragment, which would take in the appended path, or where
// [regobuiltins.CheckURL] refuses the url built.
func subjectURL(base, before, seg, after string) (string, error) {
	if i := strings.IndexAny(base, "?#"); i >= 0 {
		return "", fmt.Errorf("the url holds %q, and the agent appends the path of the call to it: "+
			"declare the url without a query and a fragment", base[i:i+1])
	}
	url := strings.TrimRight(base, "/") + before + seg + after
	if err := regobuiltins.CheckURL(url); err != nil {
		return "", err
	}
	return url, nil
}

// queryState names the member of the q of a call the agent does not make that
// holds the state of its record.
const queryState = "state"

// queryBody names the member of the q of a call the agent refuses to make for
// its requestAttributes that holds the kind of the refusal
// ([refusedBodyCall]).
const queryBody = "attributes"

// queryWhy names the member of the q of a refused call that holds the reason
// ([refusedCall]).
const queryWhy = "why"

// stateCall returns the q of a call of the source pip the agent does not
// make, whose record has the state st.
func stateCall(pip string, st spectables.State) *ast.Term {
	return ast.ObjectTerm(ast.Item(ast.StringTerm(queryState), ast.StringTerm(string(st))),
		ast.Item(ast.StringTerm("pip"), ast.StringTerm(pip)))
}

// refusedCall returns the q of a call of the source pip the agent does not
// make because its url, or a value put into it, is refused for why: its
// record has the state ERROR, and [failedCall] logs why. call is the
// [regobuiltins.CallDigest] of the call, which tells refused calls apart
// and carries no value of the caller.
func refusedCall(pip, why, call string) *ast.Term {
	q := stateCall(pip, spectables.StateError)
	q.Value.(ast.Object).Insert(ast.StringTerm(queryWhy), ast.StringTerm(why))
	q.Value.(ast.Object).Insert(ast.StringTerm("call"), ast.StringTerm(call))
	return q
}

// refusedBodyCall is [refusedCall] for a call of pip that the agent does not
// make because a limit of kind refuses a value its requestAttributes read.
func refusedBodyCall(pip string, kind refusalKind, why, call string) *ast.Term {
	q := refusedCall(pip, why, call)
	q.Value.(ast.Object).Insert(ast.StringTerm(queryBody), ast.StringTerm(string(kind)))
	return q
}

// callState returns the state of q, a call the agent does not make, and
// true; false for a call it makes.
func callState(q *ast.Term) (spectables.State, bool, error) {
	s := q.Get(ast.StringTerm(queryState))
	if s == nil {
		return "", false, nil
	}
	st, ok := s.Value.(ast.String)
	if !ok {
		return "", false, fmt.Errorf("the state %v is not a string", s)
	}
	return spectables.State(st), true, nil
}

// failedCall returns the function [sourceRecord] calls where the record of
// the call q ends in state ERROR, whether the call was not made, failed, or
// answered what the source cannot read: it records the source q names as
// failed ([regobuiltins.NoteFailed]), so that the reason of a denial names it,
// and, for a call refused for its url ([refusedCall]), logs why
// ([regobuiltins.NoteRefused]), or for its requestAttributes
// ([regobuiltins.NoteRefusedBody]).
func failedCall(bctx rego.BuiltinContext, q *ast.Term) func() {
	return func() { noteFailedCall(bctx.Context, q) }
}

// noteFailedCall records the source the call q names as failed in ctx and,
// for a refused call, logs why: the work of [failedCall], for a
// caller outside a built-in such as check/filter's substitution.
func noteFailedCall(ctx context.Context, q *ast.Term) {
	t := q.Get(ast.StringTerm("pip"))
	if t == nil {
		return
	}
	pip, _ := t.Value.(ast.String)
	if w := q.Get(ast.StringTerm(queryWhy)); w != nil {
		why, _ := w.Value.(ast.String)
		if k := q.Get(ast.StringTerm(queryBody)); k != nil {
			kind, _ := k.Value.(ast.String)
			regobuiltins.NoteRefusedBody(ctx, q, string(pip), string(kind), string(why))
			return
		}
		regobuiltins.NoteRefused(ctx, q, string(pip), string(why))
		return
	}
	regobuiltins.NoteFailed(ctx, string(pip))
}

// remoteRefused returns the state of a GENERAL or FILTERED PIP the agent
// does not call for the subject of req: ABSENT for an anonymous request,
// ERROR for a service account or a token whose claim level is m2m or
// external, compared without regard to case.
func remoteRefused(req *Request) (spectables.State, bool) {
	if req.Anonymous {
		return spectables.StateAbsent, true
	}
	claims := req.Claims
	if claims == nil {
		claims = jsonvalue.NewObject()
	}
	t := token{claims: claims}
	level, _ := claims.Get("level")
	s, _ := level.(string)
	if t.service() || strings.EqualFold(s, "external") {
		return spectables.StateError, true
	}
	return "", false
}

// substituteAttr returns the value v of requestAttributes with a string that
// is one placeholder of the subject or the resource replaced by its value, as
// [mapAttrPlaceholders] finds them. It also returns the first placeholder
// whose value a limit refuses, with the refusal.
func substituteAttr(v jsonvalue.Value, req *Request, sources map[string]bodyFit) (jsonvalue.Value, string, readRefusal) {
	var first string
	var refused readRefusal
	out := mapAttrPlaceholders(v, func(expr string) jsonvalue.Value {
		val, why := placeholderValue(expr, req, sources[expr])
		if why.kind != "" && refused.kind == "" {
			first, refused = expr, why
		}
		return val
	})
	return out, first, refused
}

// mapAttrPlaceholders returns v with each string that is one placeholder of
// the subject or the resource, in v or in an object v holds at any depth,
// replaced by f of the placeholder's expression. A placeholder of another
// source, a string with a placeholder among other text, and a list stay as
// written.
func mapAttrPlaceholders(v jsonvalue.Value, f func(expr string) jsonvalue.Value) jsonvalue.Value {
	switch x := v.(type) {
	case string:
		m := fullPlaceholderRE.FindStringSubmatch(x)
		if m == nil || !strings.HasPrefix(m[1], "subject.") && !strings.HasPrefix(m[1], "resource") {
			return x
		}
		return f(m[1])
	case *jsonvalue.Object:
		o := jsonvalue.NewObject()
		for _, k := range x.Keys() {
			e, _ := x.Get(k)
			o.Set(k, mapAttrPlaceholders(e, f))
		}
		return o
	}
	return v
}

// placeholderValue returns the value expr, which starts with subject. or
// resource, puts into the requestAttributes of a call, nil for none, as the
// specification's lookup_placeholder reads it, and the refusal of the value
// ([Resolved.refusedBy]). [bodySource] decides what expr reads: a PIP that
// [attrPIP] names gives the value as its declaration reads it; any other
// subject placeholder reads the subject as a condition does
// ([subjectPlaceholder]).
func placeholderValue(expr string, req *Request, ph bodyFit) (jsonvalue.Value, readRefusal) {
	switch ph.kind {
	case bodySubject:
		return subjectPlaceholder(expr, req)
	case bodyResourceType:
		return "${resourceType}", readRefusal{}
	case bodyResource:
		val, why := bodyValue(nvResource, ph.resource(req.Body))
		if o, ok := val.(*jsonvalue.Object); ok && o != nil {
			val = nil
		}
		return val, why
	}
	fit, p := ph.fit, ph.fit.decl
	if fit.state != "" {
		// an isolated declaration, which gives no value
		return bodyValue(fit.src, Resolved{State: fit.state})
	}
	if p.Type == policyir.PIPHeader {
		// the header as it stands, unsplit, or the default
		if h := req.Headers[strings.ToLower(p.Header)]; h != "" {
			return h, readRefusal{}
		}
		noHeader, _ := bodyValue(nvHeader, Resolved{State: spectables.StatePIPEmpty})
		if ph.local.failsWithoutLookup() {
			return bodyValue(nvHeader, ph.local.fallback)
		}
		if p.DefaultValue == "" {
			return noHeader, readRefusal{}
		}
		d, err := jsonvalue.Decode([]byte(p.DefaultValue))
		if err != nil {
			return noHeader, readRefusal{}
		}
		return d, readRefusal{}
	}
	// the claim, whether or not a condition reads the PIP; a claim path
	// that selects no element, without a default, is an empty selection
	// (request_attr_token_empty_selection=empty)
	return bodyValue(nvToken, ph.local.token(req.Claims, true))
}

// bodyKind is what a placeholder of requestAttributes reads ([bodySource]).
type bodyKind int

const (
	// bodySubject reads the subject, as a condition does.
	bodySubject bodyKind = iota
	// bodyPIP reads a PIP that [attrPIP] names.
	bodyPIP
	// bodyResourceType puts in the placeholder ${resourceType} as written.
	bodyResourceType
	// bodyResource reads a path of the resource, or the whole resource.
	bodyResource
)

// bodyFit is what the declarations decide about a placeholder of
// requestAttributes ([bodySource]).
type bodyFit struct {
	kind bodyKind
	// fit is what [declSource] gives for the PIP a bodyPIP placeholder reads.
	fit sourceFit
	// path selects a resource value. It is nil for the whole resource and for
	// a path outside the subset.
	path *jsonpath.Path
	// local is the source of the TOKEN or HEADER PIP a bodyPIP placeholder
	// reads, nil for an isolated declaration.
	local *localSource
	// err is set where the path of a bodyResource placeholder, or the claim
	// of the TOKEN PIP a bodyPIP placeholder reads, is outside the subset
	// package jsonpath reads.
	err error
	// whole is set for the placeholder ${resource}, which reads the whole
	// resource.
	whole bool
}

// bodySource is the declaration half of [placeholderValue]: what the
// declarations decide about the placeholder expr of requestAttributes, which
// starts with subject. or resource. A subject placeholder reads the PIP that
// [attrPIP] names, as [declSource] gives it, and the subject otherwise. A
// TOKEN PIP that is not isolated reads its claim through [claimPath], a PIP
// that is not isolated has its source prepared by [newLocalSource], and a
// resource placeholder its path through [regobuiltins.CompilePath].
func bodySource(expr string, pips func(string) (*policyir.PIP, bool)) bodyFit {
	switch {
	case strings.HasPrefix(expr, "subject."):
		p, ok := attrPIP(expr, pips)
		if !ok {
			return bodyFit{kind: bodySubject}
		}
		out := bodyFit{kind: bodyPIP, fit: declSource(expr, pips)}
		if out.fit.state == "" {
			out.local = newLocalSource(p)
		}
		if out.fit.state == "" && p.Type == policyir.PIPToken {
			_, out.err = claimPath(p)
		}
		return out
	case expr == "resourceType":
		return bodyFit{kind: bodyResourceType}
	}
	path := strings.TrimPrefix(expr, "resource")
	if path == "" {
		return bodyFit{kind: bodyResource, whole: true}
	}
	c, err := regobuiltins.CompilePath(policyir.ResourcePath(path))
	return bodyFit{kind: bodyResource, path: c, err: err}
}

// resource returns the value of the bodyResource placeholder ph over the
// resource of b: ABSENT where b carries none or the path is outside the
// subset.
func (ph bodyFit) resource(b Body) Resolved {
	switch {
	case !b.HasResource:
		return Resolved{State: spectables.StateAbsent}
	case ph.whole:
		return Resolved{State: spectables.StateValue, Value: b.Resource}
	case ph.err != nil:
		return Resolved{State: spectables.StateAbsent}
	}
	return selection(b.Resource, ph.path)
}

// attrPIP returns the PIP that the placeholder expr of requestAttributes
// reads as its declaration reads it, and false where expr reads the subject
// or no such PIP: a HEADER PIP of that name, whatever the name, which puts in
// the text of its header (request_attr_local_raw=HEADER), and a TOKEN PIP
// whose name is not a built-in attribute of the subject. A TOKEN PIP named
// like a built-in attribute, such as subject.id, gives no value: the
// specification's lookup_placeholder reads that name from the subject
// (resolve_subject), as a condition does. An isolated declaration
// ([policyir.PIP.Isolated]) of a name that is not a built-in attribute is
// named too: it has no type, and its value is ERROR ([declSource]).
func attrPIP(expr string, pips func(string) (*policyir.PIP, bool)) (*policyir.PIP, bool) {
	p, ok := pips(expr)
	if !ok {
		return nil, false
	}
	_, builtin := policyir.SubjectOperand(expr).(policyir.Subject)
	switch {
	case p.Type == policyir.PIPHeader:
		return p, true
	case p.Type == policyir.PIPToken, p.Isolated != "":
		return p, !builtin
	}
	return nil, false
}

// subjectPlaceholder returns the value the subject placeholder expr puts into
// the requestAttributes of a call, nil for none, read from the subject alone,
// never from a PIP the tenant declares under that name: requestAttributes
// take every placeholder [attrPIP] does not name this way. It returns the
// refusal of [bodyValue] too.
func subjectPlaceholder(expr string, req *Request) (jsonvalue.Value, readRefusal) {
	if expr == "subject.isM2M" {
		return req.M2M, readRefusal{}
	}
	v, ok := req.Values[specKey("subj", strings.TrimPrefix(expr, "subject."))]
	if !ok {
		return nil, readRefusal{}
	}
	return bodyValue(subjectSource(expr), v)
}

// bodyValue returns the value a placeholder whose source src resolved to v
// puts into a call: its value, or the form [noValue] gives for a call's
// body, [] for formEmpty and nil otherwise. It also returns v.refusedBy: a
// value a limit refused has no form, and the call is not made.
func bodyValue(src nvSource, v Resolved) (jsonvalue.Value, readRefusal) {
	if v.refusedBy.kind != "" {
		return nil, v.refusedBy
	}
	switch noValue(src, v.State, inBody) {
	case formValue:
		return v.Value, readRefusal{}
	case formEmpty:
		return []jsonvalue.Value{}, readRefusal{}
	}
	return nil, readRefusal{}
}

// jsonTerm returns the term of a JSON value.
func jsonTerm(v jsonvalue.Value) *ast.Term {
	switch x := v.(type) {
	case nil:
		return ast.NullTerm()
	case bool:
		return ast.BooleanTerm(x)
	case jsonvalue.Number:
		return ast.NumberTerm(json.Number(x))
	case string:
		return ast.StringTerm(x)
	case []jsonvalue.Value:
		terms := make([]*ast.Term, len(x))
		for i, e := range x {
			terms[i] = jsonTerm(e)
		}
		return ast.ArrayTerm(terms...)
	case *jsonvalue.Object:
		o := ast.NewObject()
		for _, k := range x.Keys() {
			e, _ := x.Get(k)
			o.Insert(ast.StringTerm(k), jsonTerm(e))
		}
		return ast.NewTerm(o)
	}
	return ast.NullTerm()
}

// PIPRecordDecl declares nc.pip.record as generated modules call it.
var PIPRecordDecl = &ast.Builtin{
	Name: "nc.pip.record",
	Decl: types.NewFunction(types.Args(
		types.Named("q", types.A), types.Named("response", types.A), types.Named("id", types.S)),
		types.Named("record", types.NewObject(nil, types.NewDynamicProperty(types.S, types.A)))),
}

func pipRecordFunction() func(*rego.Rego) {
	return rego.Function3(&rego.Function{Name: PIPRecordDecl.Name, Decl: PIPRecordDecl.Decl},
		func(bctx rego.BuiltinContext, q, resp, id *ast.Term) (*ast.Term, error) {
			return answerRecord(bctx, PIPRecordDecl.Name, q, resp, id, func(r Read) (Resolved, error) {
				return pipResolve(bctx, resp, r.pipPath)
			})
		})
}

// answerRecord returns the record of the operand id for the value resolve
// reads from resp, the answer to the call q, by the built-in fn. The record is
// kept for the input, and for an item of a bulk request shared with the
// items whose calls get one answer ([records.answer]); it counts against the
// memory of the decision request. Each item notes the failure of a shared
// record for itself. A refusal counts once for each distinct call.
func answerRecord(bctx rego.BuiltinContext, fn string, q, resp, id *ast.Term,
	resolve func(Read) (Resolved, error)) (*ast.Term, error) {
	in, r, err := operandOf(bctx, fn, id)
	if err != nil {
		return nil, err
	}
	if r.Ref == nil {
		return nil, rego.NewHaltError(fmt.Errorf("%s(%v) of an operand the request does not read", fn, id))
	}
	failed := failedCall(bctx, q)
	if st, ok, err := callState(q); err != nil {
		return nil, fmt.Errorf("%s: %w", fn, err)
	} else if ok {
		return sourceRecord(r, Resolved{State: st}, failed, func(refusal) {}).term(nil), nil
	}
	var pip ast.String
	if t := q.Get(ast.StringTerm("pip")); t != nil {
		pip, _ = t.Value.(ast.String)
	}
	build := func(failed func(), refused func(refusal)) (rec Record, err error) {
		v, err := resolve(r)
		if err != nil {
			return rec, err
		}
		if cannotFitRecord(bctx.Context, r, v) {
			refused(refusal{reason: regobuiltins.RefusedTooBigRecord})
			failed()
			return record(r, Resolved{State: spectables.StateError}), nil
		}
		return sourceRecord(r, v, failed, refused), nil
	}
	key, body := recordKey(fn, resp, r)
	return in.records.answer(bctx.Context, key, regobuiltins.CallKey(bctx.Context, q), body, string(pip), failed, build)
}

// replyPath returns the path jp as the module compiled it at load, and compiles
// it where the evaluation has no module.
func replyPath(bctx rego.BuiltinContext, jp string) (*jsonpath.Path, error) {
	if bctx.Context != nil {
		if in, ok := bctx.Context.Value(inputKey{}).(*Input); ok && in.module != nil {
			if p := in.module.replyPaths[jp]; p != nil {
				return p, nil
			}
		}
	}
	return regobuiltins.CompileRootKeyPath(strings.TrimPrefix(jp, rootPath))
}

// pipResolve returns the value of a GENERAL or FILTERED PIP whose call
// answered resp, an object of nc.http.send: ERROR for an answer
// [regobuiltins.ReadAnswer] reads as failed, a null body for an empty one,
// and otherwise the value the body or its path jp selects, read as the
// specification's resolve_pip reads it.
func pipResolve(bctx rego.BuiltinContext, resp *ast.Term, jp string) (Resolved, error) {
	var path *jsonpath.Path
	if jp != "" {
		var err error
		path, err = replyPath(bctx, jp)
		if err != nil {
			return Resolved{}, err
		}
	}
	return readPIPResponse(bctx, resp, path, maxValueElements+1)
}

// readPIPResponse keeps at most stop distinct elements for a record, as
// [readPIPValue] does.
func readPIPResponse(bctx rego.BuiltinContext, resp *ast.Term, path *jsonpath.Path, stop int) (Resolved, error) {
	v, st, err := selectPIPValue(bctx, resp, path)
	if err != nil || st != "" {
		return Resolved{State: st}, err
	}
	return readPIPValue(v, stop), nil
}

// selectPIPValue returns the value of the answer resp that path selects, the
// whole body for a nil path. An answer without a value has its state in place
// of the value: ERROR for a failed call and PIP_NULL otherwise.
func selectPIPValue(bctx rego.BuiltinContext, resp *ast.Term, path *jsonpath.Path) (jsonvalue.Value, spectables.State, error) {
	ans, err := regobuiltins.ReadAnswer(bctx, resp)
	if err != nil {
		return nil, "", fmt.Errorf("nc.pip.record: %w", err)
	}
	if ans.Failed {
		return nil, spectables.StateError, nil
	}
	if ans.Body == nil {
		return nil, spectables.StatePIPNull, nil
	}
	if path != nil {
		sel := path.Select(ans.Body)
		if sel.Kind != jsonpath.KindOne || sel.Value == nil {
			return nil, spectables.StatePIPNull, nil
		}
		return sel.Value, "", nil
	}
	switch ans.Body.(type) {
	case *jsonvalue.Object, string:
		// an object or a string as the whole body reads as a null body
		return nil, spectables.StatePIPNull, nil
	}
	return ans.Body, "", nil
}

// readPIPValue reads v, the value that the answer of a PIP gives, and keeps at
// most stop distinct elements of a list. One past the limit is enough for
// sourceRecord to refuse the value. A filter passes zero to read all distinct
// elements. An answer that repeats one value, a list included, gives that value.
func readPIPValue(v jsonvalue.Value, stop int) Resolved {
	switch x := v.(type) {
	case []jsonvalue.Value:
		if len(x) == 1 {
			switch x[0].(type) {
			case nil, bool, *jsonvalue.Object, jsonvalue.Number, []jsonvalue.Value:
				// [null], [true], [{"k": "v"}], [5], [[1]]: a collection operator
				// reads the list, any other operator a failed PIP
				return Resolved{State: spectables.StateSingleOdd, Value: x}
			}
		}
		l := dedupeUntil(x, stop)
		switch len(l) {
		case 0:
			return Resolved{State: spectables.StatePIPEmpty}
		case 1:
			return Resolved{State: spectables.StateValue, Value: l[0]}
		}
		return Resolved{State: spectables.StateValue, Value: l, PIPList: true}
	}
	return Resolved{State: spectables.StateValue, Value: v}
}

// dedupe returns l without the repeats of an element, the first of each
// kept: a number is one element by its value, so 5 and 5.0 are one, and any
// other element is one by [typedKey]. Legacy keys every element, a number
// included, by its JSON type and text, so for it a GENERAL answer [5, 5.0]
// is two values, where for the agent it is the one value 5. The value kept
// is the first spelling as written, not a normalized number. A number longer
// than maxTextBytes is one element by its text, so it is not dropped as the
// repeat of a shorter spelling and its record is refused ([record]) whichever
// comes first.
func dedupe(l []jsonvalue.Value) []jsonvalue.Value {
	return dedupeUntil(l, 0)
}

// dedupeUntil stops at stop distinct elements, or reads all of l for zero.
// A long list of repeats only needs storage for the distinct values.
func dedupeUntil(l []jsonvalue.Value, stop int) []jsonvalue.Value {
	size := min(len(l), 16)
	seen := make(map[string]bool, size)
	out := make([]jsonvalue.Value, 0, size)
	for _, e := range l {
		k := ""
		if n, ok := e.(jsonvalue.Number); ok && len(n) <= maxTextBytes {
			// Cache only the first spelling of each distinct number.
			if seen["m"+string(n)] {
				continue
			}
			if d, ok := jsonvalue.ParseDecimal(string(n)); ok {
				k = "n" + d.String()
				if !seen[k] {
					seen["m"+string(n)] = true
				}
			}
		}
		if k == "" {
			k = typedKey(e)
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, e)
			if len(out) == stop {
				break
			}
		}
	}
	return out
}
