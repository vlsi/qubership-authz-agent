# Treat a value the agent could not read as unknown, and read each value once per request

## Status

Proposed

<!-- markdownlint-disable-next-line MD001 -->
#### Owner

vlsi

#### Participants and approvers

- The owner of the policy decision code (`vlsi`) set these principles on 2026-10-21 and approves this record.
- The Netcracker/qubership-authz-agent maintainers (kichasov).

#### Related ADRs

- [authz-agent-ADR-0083: Compare operands as the Java values legacy reads, and a number by value](20261024-authz-agent-adr-0083-operands-as-java-values.md)
- [authz-agent-ADR-0090: Read the legacy configuration export through one strict reader](20261025-authz-agent-adr-0090-one-strict-reader-for-the-legacy-export.md)
- [authz-agent-ADR-0092: Accept any verified token in Authorization and limit a caller that is not M2M to its tenant](20261029-authz-agent-adr-0092-tokens-in-authorization.md)
- [authz-agent-ADR-0096: Choose the token the agent sends by `M2M_AUTH_MODE`](20261105-authz-agent-adr-0096-token-the-agent-sends.md)
- [authz-agent-ADR-0097: Answer as legacy access-control, and depart from it only to narrow access or by a recorded decision](20261107-authz-agent-adr-0097-departures-from-legacy.md)
- [authz-agent-ADR-0099: Answer check/filter with exactly the rows that a check of each row would allow](20261107-authz-agent-adr-0099-filter-as-a-check-of-each-row.md)
- [authz-agent-ADR-0100: Reject a tenant's candidate snapshot whole when it holds a form the agent cannot evaluate](20261107-authz-agent-adr-0100-forms-the-agent-cannot-evaluate.md)
- [authz-agent-ADR-0104: Describe the two trusted providers in a fixed directory of provider files](20261123-authz-agent-adr-0104-trusted-provider-files.md)

## Context

A decision reads values from sources outside the agent: PIPs, the permission scope service, User Management, and the
entitlements service. Any of them can fail, and legacy reacts by source. When a PIP that the condition of an applicable
rule reads fails, legacy answers 200 and denies the resource. Under `PERMIT_UNLESS_DENY` and `DENY_OVERRIDES` it
denies even where another rule allows it: the parity case `failed-pip-beside-allow-permit-unless-deny`, request
`failed-allow-beside-allow`, records `"decision": false`. Under the other two algorithms the answer depends on which
rule legacy evaluates first, and repeated recordings answered both ways. When the
User Management lookup fails, legacy answers 500 to the whole request, so one failed call fails every item of a bulk
request (`g72-ob-bulk-lookup-500`). It answers 500 as well when the permission scope service fails or returns a body it
cannot read. Where a condition reads two sources, the legacy answer depends on which one it read first, which ADR-0097
calls a defect of meaning.

The policy language has negation without a `not`: `!=`, `NOT IN`, `NOT CONTAINS`, `NOT MATCH`, a DENY rule under
`PERMIT_UNLESS_DENY` or `DENY_OVERRIDES`, and `subject denied`.

Legacy keeps the answers of a PIP declared cacheable between requests.

Legacy reads a GENERAL PIP response with status 200 whose body is not JSON as it reads the body `null`, so
`subject.x IS NULL` holds when the PIP answers with plain text or an HTML page of a proxy (`q15-a-text-body-is-null`,
`g75-body-html`, `g75-body-text`, `g75-body-truncated`). It reads a response with any other 2xx status as a failure,
whatever its body: with a PIP that answers 204 and no body, the DENY rule `subject.x == 'x'` under
`PERMIT_UNLESS_DENY` denies the resource, which `null` would leave allowed (`o78s-204-empty-eq-deny`).

For a request with a `userId`, legacy first checks that the subject of the request may act for another user, by deciding
the operation `VIEW_AS_ANOTHER_USER` on the resource type `OnBehalfOfUserAuthorization` for that subject, and then
decides the request for the user that the `userId` names. In that check a TOKEN PIP does not give the claim of the
subject's own token: where the only rule that grants the operation is an ALLOW rule `subject.x == 'finance'` over a
claim that the token holds, the check denies (`r63ob-check-token`, `ob75-check-token`, requests `read-as-a-user`), while
the same subject that asks for the operation directly, without a `userId`, is allowed (`ob75-check-token`, request
`authorization-check`). Both goldens send the token with the claim in `Incoming-Token`, beside an M2M token in
`Authorization`.

Legacy takes the roles of a subject from the claim `realm_access.roles`. Where the token has no such claim, it reads
them as `null`, not as an empty list (`r36gaps-ra-no-roles`). `subject.roles IS EMPTY OR resource.a == 'y'` then denies
a resource with `a` equal to `y` (`r29gaps-user-without-roles`). A DENY rule with the condition `subject.roles IS EMPTY`
denies too, so legacy fails the whole decision (`ic72-sub-array`, whose token has a `sub` that is a list, and legacy
reads no roles from it). `subject.roles CONTAINS 'X'` is false there and the rest of the condition is evaluated
(`ic72-sub-array`). By the source code of legacy, `IS NOT EMPTY` fails the whole decision there as `IS EMPTY` does,
`NOT CONTAINS`, `NOT CONTAINS ANY`, and `IS NOT SUBSET` are true there, and the claim `[]` is an ordinary empty list,
over which `IS EMPTY` and `NOT CONTAINS 'X'` are true. No golden records these answers.

## Decision

We will evaluate a value the agent could not read as unknown in three-valued logic, allow only what does not depend on
it, answer 200, and read each value from its source at most once per request and never from an earlier request.

### Terms

- **Source**: a PIP, the permission scope service, User Management, or the entitlements service.
- **Source failure**: an outgoing call to a source that ends in a transport error, in the expiry of its timeout, at an
  open circuit breaker, or without a current agent token to present, a response that R5, R6, R15, R17, R19, or R20 reads
  as a failure, or a call that the agent does not make because R16, R18, R20, or R24 makes it a source failure.
- **Unknown value**: a value that is one of these:
  1. the value of a source whose call ended in a source failure, or of a PIP that the agent does not call for a
     subject of the type `SERVICE` (R28);
  2. a value of a PIP that the tenant's policy data does not declare;
  3. an attribute of the resource during `check/filter`;
  4. the result of `subject allowed` or `subject denied` over a decision that depends on an unknown value;
  5. the decision of a policy set that legacy never evaluates, as ADR-0100 defines it;
  6. a value of a PIP that ADR-0090 rule 2 isolates;
  7. the decision of a policy set that ADR-0090 rule 2 isolates, or of a policy or a policy set that ADR-0100 R10 or
     ADR-0100 R13 isolates;
  8. the result of a comparison on which legacy fails with an exception that drops its decision for the resource, over a
     value that the source returned normally, an attribute of the resource, or the roles of a token, such as `IS EMPTY`
     or `IS NOT EMPTY` over a PIP body `null` or over the `subject.roles` of a subject without roles, or an operator
     that legacy cannot apply to an attribute of the resource that is `null`, and the result that ADR-0083 R11 or
     ADR-0098 R21 makes a failed value. A number or a boolean that a PIP returned does not by itself make the result
     such a value, because ADR-0083 R12 compares it as an attribute of the resource. The result of a comparison that
     ADR-0083 R14 decides, because it reads an absent attribute, that ADR-0083 R15 decides, because it is `MATCH` or
     `NOT MATCH` over an operand that is not a string, that ADR-0083 R16 decides, because it reads one value from a PIP
     with several values, that ADR-0083 R17 makes false, because it reads the literal `null`, that ADR-0098 R18 decides,
     because it reads the entitlements of a subject of the type `SERVICE` or `ANONYMOUS`, or that ADR-0098 R27 decides,
     because it reads a PIP that the agent does not call for an anonymous subject, is not such a value;
  9. a value over a limit of R20, or a list that ADR-0083 R13 refuses, which a source other than the permission scope
     service returned, the tenant's MAPPING tables grant as the subject's permissions, or the `defaultValue` of a HEADER
     or TOKEN PIP gives;
  10. the selection of a jsonPath over the resource or over the claims of a token that stops at the work limit of the
      agent (R26).
- **Failed value**: an unknown value of item 1, 2, 6, 8, 9, or 10 in the definition of **Unknown value**. Items 4, 5,
  and 7 are unknown values that are not failed values: R2 alone decides a resource that depends on them.
- **Subject of the type `SERVICE`**: a subject that R30 gives this type.
- **Subject without roles**: a subject whose token has no claim `realm_access.roles`, or has `null` in it. A subject
  whose claim is `[]` is not one: its roles are an empty list.
- **Key**: a source together with the request it sends: the URL, the method, the headers, and the body.
- **Requester**: for a request with a `userId`, the subject that the same request has without it. The requester's token
  is the token that gives this subject, whether it came in `Authorization` or in `Incoming-Token`.

### Rules

#### Evaluation

- **R1** (`translate`). A condition is evaluated in Kleene's three-valued logic. A comparison with an unknown value is
  unknown, `AND` is false when any operand is false, and `OR` is true when any operand is true. A comparison that
  ADR-0083 R14, ADR-0083 R15, ADR-0083 R16, ADR-0083 R17, ADR-0098 R18, ADR-0098 R27, or, in a target, ADR-0098 R21
  makes false is false, also where an operand or its result would otherwise be an unknown value.
- **R2** (`translate`). A resource is allowed only if it is allowed for every value that each unknown value could take.
  Otherwise it is denied. R3, R11, and R23 deny some resources that this rule alone would allow.
- **R21** (`translate`). A comparison that reads `subject.permissionScope.<key>` at a node that no set with `iterate`
  over the permission scope encloses has no scope to read. A set with `iterate` does not enclose its own target. In the
  condition of a rule, the result of such a comparison is a failed value (item 8 of the unknown values) unless
  ADR-0083 R14, ADR-0083 R16, ADR-0098 R18, or ADR-0098 R27 makes the comparison false, so R11 denies where the
  condition stays unknown, whatever the effect of the rule. Legacy denies too
  (`r13-scope-outside-iterate-in-a-deny-rule`, `r13-scope-condition-outside-iterate-beside-a-predicate`). In a target,
  such a comparison is false, and every other comparison of the target keeps its value: with a failed `subject.g`,
  `subject.permissionScope.region IS EMPTY OR subject.g == 'x'` is unknown, and in `check/filter`
  `subject.permissionScope.region IS EMPTY OR resource.a == 'y'` is unknown through `resource.a`.
- **R3** (`handler`). A source failure, an `iterate` over the permission scope for which the policy data declares no
  PIP, and a policy or a policy set of item 5 or 7 of the unknown values that a request reaches, never make a check
  route answer 500. The answer is 200, and each resource gets its decision under R2. A request with `obligations=true`
  for a subject without roles gets 200 too. Where obligations are on in the agent, as
  `access-control.obligations.enabled` set to `true` turns them on in legacy, the agent denies every resource of the
  request, whatever the policies give. Where they are off, as they are in an agent that does not support them,
  `obligations=true` changes nothing, and each resource gets the decision that it gets without the parameter. Legacy
  answers 500 with obligations on (`p61o-108-no-roles`, `p62o-108-no-roles`), so the denial allows nothing more under
  ADR-0097 R5. With obligations off, the source code of legacy does not read the roles, and `obligations=true` changes
  no decision of `check/resource` for a subject with roles (`p60o-101-v2-feature-off`); no golden records a subject
  without roles there. The goldens `p61o-108-no-roles` and `p62o-108-no-roles` come from a stand with obligations on, so
  against them an agent with obligations off allows more (R12 item 9).
- **R11** (`translate`). A rule whose condition is unknown under R1 because of a failed value denies, whatever
  the effect of the rule and whatever the other rules and the combining algorithms give. It denies where the rule is
  applicable, and also where its target, or the target of a policy or a set above it, is an unknown target
  of a node that can deny, as ADR-0099 defines both terms:
  1. `check/resource` denies the resource as a whole. A condition whose value R1 settles without the failed value,
     such as an `OR` with another true operand, gives no such denial.
  2. `check/filter` denies exactly the rows on which the rule can apply and its condition is unknown under R1, with the
     failed value unknown and each attribute of the resource taken from the row, and admits the rows the tree allows
     minus those rows. `subject.x == 'v' OR resource.a == 'y'` with a failed `subject.x` denies the rows where `a` is
     not `y`, and leaves the rows where `a` is `y` to the rest of the tree, which admits them only where another rule
     allows them. Where a dialect cannot write the denied rows, that dialect gets `null`, and the answer follows
     ADR-0099 R5. ADR-0099 R14 states that no dialect writes rows that depend on a comparison of a condition or a target
     with an attribute of the resource.
- **R4** (`translate`). A resource denied under ADR-0098 R2 because of an unknown value, under ADR-0098 R11, under
  ADR-0098 R23, or under ADR-0099 R10 because a target is an unknown target through a failed value, gets the denial
  reason `PIP resolution failed`, with the names of the sources that failed, of the PIPs of item 2 or 6, of the PIPs
  that R28 leaves uncalled, of the policies and policy sets of item 5 or 7 whose decision it depends on, of the operator
  and the operand of item 8, of the source or the operand `subject.permissions` that gave a value of item 9, or of the
  operand of item 10.
- **R12** (`translate`). These departures can allow a resource that legacy denies, and they are departures that allow
  more under ADR-0097 R5:
  1. a condition whose value R1 settles without the failed value, such as `subject.x == 'v' OR resource.a == 'y'` with a
     failed `subject.x` and `a` equal to `y`, allows where legacy stops at the failed operand and denies (R11). A rule,
     a policy, or a policy set whose target holds without the failed value can apply in the same way, and no golden
     records whether legacy applies it;
  2. a request that legacy answers with 400, 404, or 500 because the User Management lookup failed or its URL does not
     parse (R24), or with 500 because the permission scope service failed, because the request reaches an `iterate` over
     the permission scope and the policy data declares no PIP for it (`r28reach-scope-no-pip-permit-unless-deny`), or
     because the request reaches a policy set that legacy never evaluates, gets 200, and each resource that does not
     depend on the failed source, the scope, or the set gets its decision (R3);
  3. a PIP value read afresh for each request can allow where legacy denies from a value it kept from an earlier
     request (R10);
  4. a request that legacy refuses with 400 because a loaded policy set reads a PIP that the domain does not declare,
     gets 200, and each resource whose conditions do not read that PIP gets its decision (R8);
  5. a target such as `subject.permissionScope.region IS EMPTY OR resource.a == 'y'`, outside an `iterate`, holds for a
     resource with `a` equal to `y`, so an ALLOW rule under it can allow, where legacy stops at the first operand and
     does not apply the node (R21);
  6. for a subject of the type `SERVICE` or `ANONYMOUS`, a condition over `subject.entitledResources` can hold through
     the operator `IS NULL`, or through another operand of an `OR`, such as
     `subject.entitledResources.of('doc').as('owner') CONTAINS resource.id OR subject.type == 'SERVICE'`, so an ALLOW
     rule with it can allow, where legacy, by its source code, ends the rule at the entitlements. A rule, a policy, or a
     policy set whose target holds in one of these ways can apply in the same way. Where the other operand of the
     comparison is a failed value, the false result allows more too if legacy fails the whole decision there. No golden
     records any of these cases (R18);
  7. for a subject of the type `ANONYMOUS`, a condition over a GENERAL or FILTERED PIP can hold through another operand
     of an `OR`, such as `subject.p == 'v' OR resource.a == 'y'` with `a` equal to `y`, so an ALLOW rule with it can
     allow, where legacy ends the rule at the PIP (`r29pipfield-remote-allow`, `r30open-remote-filtered-allow`, requests
     `anonymous-a-y`). A rule, a policy, or a policy set whose target holds without the comparison can apply in the same
     way, and no golden records whether legacy applies it (R27);
  8. a requester that passes the check of R29 only because of the value that R29 gives a TOKEN PIP, from a claim or from
     its `defaultValue`, gets the decision for the user, where legacy denies the request. An ALLOW rule
     `subject.x == 'finance'` over a TOKEN PIP lets the requester pass in this way (`r63ob-check-token`,
     `ob75-check-token`, requests `read-as-a-user`), and so can a DENY rule that would apply without the claim, such as
     `subject.x IS NULL`, which no golden records;
  9. in an agent with obligations off, a request with `obligations=true` for a subject without roles gets the decision of
     the policies, where legacy with obligations on answers 500 (R3).

#### Telemetry

- **R13** (`handler`). A decision request in which a source failure denied some resource writes one `WARN` line,
  whatever the number of resources it denied. The line names the failed sources and the kind of failure, and carries
  the request ID. Lines with the same source and kind of failure are rate-limited, so an outage writes a bounded number
  of lines whatever the traffic.
- **R14** (`client`, `translate`). The agent counts the calls to sources by the tenant, the source, and the outcome,
  where the outcome is success or the kind of failure, one outcome per call. A call that the agent does not make because
  its URL, or a value put into it, does not meet R16 counts too, with a kind of failure of its own, and so does a call
  that R20 keeps the agent from making because of a value that its `requestAttributes` read. The exception is a call
  that R18 keeps the agent from making because `subject.id` is `null` or absent. A second counter counts, by the tenant,
  the source, and the reason, the values that the agent read from a successful call, or that the tenant's MAPPING tables
  grant under the source `subject.permissions`, and then refused: a record over the limit of R19 item 2, a value over a
  limit of R20, or a list that ADR-0083 R13 refuses. The rate of failed calls of a source is computable from the first
  counter, and the share of its successful calls whose value was refused from the two together. Together they answer how
  often a source fails.

#### Reading a source

- **R5** (`client`). The agent reads each class of response of a source as legacy reads it, and a class that legacy
  reads as an error is a source failure. A class that legacy reads as a value is a source failure only where the
  contract of the source shows that the class means a failure: a golden of the source, a recorded answer of a released
  version of it, or an answer of the team that owns it. R15, R17, and R19 are the exceptions: each makes a response a
  source failure without such a contract. ADR-0098 R20 and ADR-0083 R13 depart from the first sentence too: a value in a
  response with status 200 that is over a limit of R20, or a list that ADR-0083 R13 refuses, is a failed value of item
  9, not a source failure, except in an answer of the permission scope service, which R20 makes a source failure.
- **R6** (`client`). A 404 from the permission scope service is a source failure. Legacy reads it as an empty scope.
- **R15** (`client`). A response of a PIP is a value only when its status is 200. A response with status 200 whose body
  has at least one byte and is not one JSON value, such as plain text, an HTML page, or a truncated document, is a
  source failure, where legacy reads it as `null`. A response with status 200 and a body of zero bytes is the value
  `null`. A response with any other 2xx status, such as 204, is a source failure, whatever its body.
- **R16** (`client`, `snapshot`). The only placeholder that gets a value in the URL of a PIP call is `${subject.id}`, in
  the path or the query. Its value goes in as written, and has to be a non-empty string of the characters `A`–`Z`,
  `a`–`z`, `0`–`9`, `.`, `_`, `~`, and `-` that is not `.` or `..`. Where the URL holds any other placeholder, a
  placeholder outside its path and its query, a `${subject.id}` right after `%` or after `%` and one hexadecimal digit,
  or a value outside that set, the agent makes no call, the PIP has a source failure, and a log record, written once per
  PIP and kind of refusal, names the PIP and the placeholder, the first character it refuses, or that the value is
  empty, `.`, or `..`. The agent checks no value for a PIP that R27 or R28 leaves uncalled for the subject, and such a
  PIP has no source failure. A URL that, with the value put in, is not an absolute `http` or `https` URL with a host, or
  that `java.net.URI` does not parse, such as one that holds a space or `{`, is a source failure on every call. Each
  call that this rule keeps the agent from making counts under R14, and the log record is apart from the line of R13,
  which the agent writes as well where the source failure denied some resource. Where the URL itself is refused, the
  tenant still loads, and the internal `/health` names the PIP and the reason among the failures of the load.
- **R17** (`client`). Every outgoing request of the agent, such as a call to a source, the pull from the policy source,
  or the lookup in tenant-manager, follows a redirect only to the scheme, host, and port of the URL it was sent to, and
  follows a limited number of redirects. There are two exceptions. A request for the client credentials token of the
  agent, as ADR-0096 defines it, follows no redirect: the agent sends nothing to the `Location` of any 3xx answer, and
  the request fails. ADR-0104 R23 decides a request for the keys of a token issuer. A redirect to another scheme, host,
  or port, including from `http` to `https` on port 443, and a redirect past the limit are not followed: the agent sends
  nothing to its `Location`, and the request fails, which for a source is a source failure. A request whose method is
  not GET follows only a 303, which the agent sends again as a GET that carries the body and the `Content-Type` of the
  first request, and does not follow a 301, 302, 307, or 308, as in legacy (`p75s-301-loc`, `p75s-302-loc`,
  `p75s-303-loc`, `p75s-307-loc`, `p75s-308-loc`). Legacy follows a redirect of the entitlements service to another host
  or port (`p75e-302-loc`, `p75e-303-loc`, `p75e-307-loc`), and the agent does not: this is a narrowing departure, which
  allows nothing more under ADR-0097 R5.
- **R18** (`client`, `translate`). The call that reads the permission scope and the call to the entitlements service put
  the value of `subject.id` into their path, and that value has to meet R16 as the value of `${subject.id}` does. The
  entitlements service is called for a subject of the type `USER` only. For `SERVICE` and `ANONYMOUS` the agent makes no
  call, whatever `subject.id` holds and whether or not the service is configured. This is not a source failure: a
  comparison that reads `subject.entitledResources` is false under every operator other than `IS NULL`, the negated
  operators such as `!=` and `NOT CONTAINS` included, `IS NULL` is true, and the agent evaluates the rest of the
  condition or of the target. The comparison is false also where the other operand is a failed value or an attribute of
  the resource during `check/filter`. By its source code (`SubjectEntitledResourcesDataProvider`), legacy ends the rule
  at a comparison over the entitlements of such a subject under every operator, `IS NULL` included, and R12 item 6
  states where the agent allows more; no golden records it. The type of the subject does not affect the permission
  scope. Where `subject.id` is `null` or absent, the agent makes neither the call that reads the permission scope nor,
  for a `USER`, the call to the entitlements service, and the source has a source failure. Legacy puts the string `null`
  into the path: the permission scope service then fails, and the entitlements service answers with no entitlements,
  which legacy reads as an empty list. The check is new behavior under ADR-0097 R6. For the entitlements of a `USER` it
  is a narrowing departure, which allows nothing more under ADR-0097 R5: the agent denies where a condition over an
  empty list allows. For the permission scope service legacy fails too, and R12 item 2 states the answer.
- **R27** (`client`, `translate`). For a subject of the type `ANONYMOUS` the agent calls no GENERAL or FILTERED PIP, as
  in legacy. This is not a source failure: a comparison that reads a value of the PIP is false under every operator
  other than `IS NULL`, the negated operators such as `!=` and `NOT IN` included, `IS NULL` is true, and the agent
  evaluates the rest of the condition or of the target. The comparison is false also where the other operand is a failed
  value or an attribute of the resource during `check/filter`. A PIP that the tenant's policy data does not declare, or
  that ADR-0090 rule 2 isolates, still gives a failed value (items 2 and 6 of the unknown values). Legacy ends the rule
  at `==` and `IS EMPTY` over such a PIP (the `anonymous-*` requests of `r29pipfield-remote-*` and
  `r30open-remote-filtered-*`), and R12 item 7 states where the answers differ. No golden records another operator, a
  target, or a failed value on the other side. If legacy ends the rule at `IS NULL` too, the true result allows more
  under ADR-0097 R5, and so does the false result if legacy fails the whole decision at a failed value on the other
  side. If legacy makes a negated operator true where its left operand is `null` or an empty list, as in
  `resource.x != subject.p` with an `x` of `null`, a DENY rule with it applies in legacy and not in the agent, which
  allows more too.
- **R28** (`client`). For a subject of the type `SERVICE` the agent calls no GENERAL or FILTERED PIP, as legacy does for
  the subjects that the goldens record, and the value of each such PIP that a condition, a target, or a placeholder
  reads is a failed value (item 1 of the unknown values). This is not a source failure, because the source is healthy: a
  denial through such a PIP alone writes no line of R13, a line that R13 writes for another source does not name the
  PIP, and R14 counts no call. In a condition, legacy denies there, whatever the effect of the rule and also beside a
  true operand of an `OR` (the `m2m-*` requests of `r29pipfield-remote-*` and `r30open-remote-filtered-*`), and R12 item
  1 states where the agent allows more. The goldens record this for a service account with the role `ROLE_M2M` and for a
  user token whose claim `level` is `m2m`, in lower or upper case, or `external` (`r29pipfield-level-*`,
  `r30open-remote-level-*`). They do not record it for a target or a placeholder that reads such a PIP, or for the other
  subjects of the type `SERVICE`: a user token with the role `ROLE_M2M` or the `level` `key-manager` (`ts72-role-m2m`,
  `ts72-level-key-manager`), and a Kubernetes service account token. If legacy calls the PIP for them, the agent can
  deny where legacy allows by the value. The agent calls the PIP for a service account that has the type `USER` under
  R30. No golden counts the calls of a PIP for such an account, but the answers of legacy to `check/filter` for one
  (`r78c-rcell-bare-name-eq-bare`, `r78c-rcell-bare-name-eq-or`) fit only a PIP whose value legacy read.
- **R30** (`translate`). A subject has the type `SERVICE` when the token that gives the subject is an M2M token under
  ADR-0092 R6, ADR-0092 R7, or ADR-0092 R21, or an identity-provider token whose claim `level` has the value `external`,
  compared without regard to case. The exception is a request with `Authorization-Type: anonymous` and without
  `Incoming-Token`: its subject has the type `ANONYMOUS`, whatever the token in `Authorization`
  (`op69-anon-m2m-type-anonymous-or`, `op69-anon-m2m-type-anonymous-deny`). Beside an `Incoming-Token` the header does
  not make the subject anonymous (`op69-anon-user-type-anonymous-or`). A name with the prefix `service-account-` alone
  does not give the type `SERVICE`: such a subject has the type `USER` (`ts72-service`). The goldens record the type
  `SERVICE` for the role `ROLE_M2M` (`ts72-role-m2m`) and for a `level` of `external` (`ts72-level-external`),
  `key-manager` (`ts72-level-key-manager`), and `m2m` (`r68ts-level-m2m`) in lower case. For `M2M` in upper case they
  record only that legacy does not call a PIP (`r30open-remote-level-*`). They record neither the type for `external` or
  `key-manager` in another letter case nor the type for a Kubernetes token, for which the source code and the library
  tests of legacy give `SERVICE`.
- **R24** (`client`). The call to User Management puts the value of the `userId` parameter of the request into its path.
  For a non-empty value that does not meet R16 as the value of `${subject.id}` has to, the agent makes no call, and User
  Management has a source failure.
- **R29** (`handler`, `translate`). For a request with a `userId`, the check that the requester may act for that user,
  which is the decision of the operation `VIEW_AS_ANOTHER_USER` on the resource type `OnBehalfOfUserAuthorization` for
  the requester, reads a TOKEN PIP from the requester's token. The PIP has the value that it has when the requester asks
  for that operation without a `userId`, its `defaultValue` included. The decision for the user that the `userId` names
  does not read the requester's token: as in legacy, a TOKEN PIP has the value there that it has for a token without the
  claim when the PIP declares no `defaultValue` (`r63ob-subject`, request `read-claim-caller`, for `==`, and
  `g72-ob-token-default` for `CONTAINS`). In the check, legacy denies where an ALLOW rule with `==` reads the claim
  (`r63ob-check-token`, `ob75-check-token`), and R12 item 8 names the departure. For a TOKEN PIP in the check, no golden
  records a DENY rule, an operator other than `==`, such as `!=` or `IS NULL`, a `defaultValue`, or a requester whose
  token is the one in `Authorization`.
- **R19** (`client`, `translate`). A response with status 200 of a PIP, the permission scope service, or the
  entitlements service that exceeds a limit of the agent is a source failure. No setting changes the limits. The goldens
  do not record the legacy answer to such a response. The limits are:
  1. a body whose length after decompression is over the limit;
  2. a body that would take the memory of the answers one decision request keeps, and of the records the agent derives
     from them, past the limit. The agent estimates an answer from its body before decoding it, and counts a record when
     an item of the request first derives it. The call whose body takes the sum past the limit fails for that decision
     request, and the answers kept before it stay values, so a body that fits on its own can fail after earlier calls of
     the request. A record that would take the sum past the limit fails its source for each item of the request that
     reads it. Which source fails, and with it the answer, can depend on when each call of the request finishes reading
     its body and when each item of a bulk request derives its records. The records of the passes of the permission
     scope count once for the decision request, and where they do not fit, the permission scope fails for the decision
     request. This item is an exception to ADR-0097 R3;
  3. a body whose lists and objects are nested deeper than the limit;
  4. an answer of the permission scope service with more policies than the limit.
- **R20** (`client`, `translate`). A value that a condition reads, which a source returned or the tenant's MAPPING
  tables grant as the subject's permissions, is a failed value of item 9 when it is over one of the limits of this rule.
  So is the `defaultValue` of a HEADER or TOKEN PIP, which comes from the policy data, on a request that takes it. The
  header or the claim that such a PIP reads is a value that the request carries, and R25 decides it. A value of a pass
  of the permission scope that is over one of them, or a list of a pass that ADR-0083 R13 refuses, is instead a source
  failure of the permission scope service for the decision request, so every iterate over the scope fails. No setting
  changes the limits. The goldens do not record the legacy answer to such a value. The limits cover:
  1. the number of elements, counting the elements of its lists and the members of its objects at every level of
     nesting;
  2. the length in bytes of one string, member key, or number;
  3. the length in bytes of all strings, member keys, and numbers together, at every level of nesting.

  A PIP whose `requestAttributes` read the `defaultValue` of a HEADER or TOKEN PIP, directly or through a mapping key of
  `${subject.permissions}`, has a source failure on a request that takes that `defaultValue` where it is over one of
  these limits: the agent makes no call, and sends no `null` in place of the value. The same holds for a jsonPath
  selection over the claims or the resource that stops at the agent's work limit. A value the agent does not have, such
  as a claim that the token lacks, goes in as `null`. This paragraph does not apply to a PIP that R27 or R28 leaves
  uncalled for the subject.
- **R25** (`translate`, `handler`). A request to a check route, `check/filter` included, in v1 and in v2, is refused
  with 400 when a condition or a target reads a value that the request carries, in its body, a token, or a header, and
  that value is over one of the limits of R20. The roles of a token are such a value, and the roles that User Management
  returns are a value of a source, which R20 decides. One such value refuses the whole request, every other item of a
  bulk request included, and no item gets a decision. The message names the operand, the limit, and, where the value
  belongs to one item of a bulk request, the item. A request reads the value in every condition and target of a node
  that R22 does not exclude, whatever the other operands there give, so `resource.a == 'y' OR resource.b == 'z'` with an
  oversized `b` refuses the request also where `a` is `y`. The limit is new behavior under ADR-0097 R6, and the goldens
  do not record the legacy answer to such a value.
- **R26** (`translate`). A jsonPath over the resource, or over the claims of a token, that stops at the work limit of
  the agent gives a failed value (item 10 of the unknown values) and does not refuse the request: only a resource whose
  decision depends on the value is denied, under R2 or R11, and every other item of a bulk request gets its decision.
  The limit is new behavior under ADR-0097 R6, and the goldens do not record the legacy answer to such a jsonPath.
- **R7** (`client`). Every outgoing call to a source has a timeout.
- **R8** (`snapshot`). A policy set that reads a PIP the tenant's policy data does not declare is named in the `/health`
  of the internal listener. Only the conditions that read that PIP get an unknown value. The exception is the
  permission scope that a set with `iterate` reads, which R23 decides. ADR-0100 R6 states what the `/health` of the
  public listener returns.

#### What a request reads

- **R22** (`translate`). The agent decides from targets alone that a node cannot apply to a request because of its
  resource type or its operation: the target of the node and the targets of the nodes above it. A condition does not
  count: a rule with the target `true` and the condition `resourceType == 'doc' AND resource.b == 'z'` can apply to a
  request for the type `user`, so the agent checks `resource.b` against its limits (R25), and may call the sources that
  the condition reads, for that request.
- **R23** (`translate`). A request reads the permission scope where the target of a set with `iterate` over it and the
  targets of the sets above it are not false. The targets of the nodes below that set do not count. Where the read
  fails, or the policy data declares no PIP for the permission scope, `check/resource` denies the resource and
  `check/filter` answers `DENY`, whatever the nodes below that set and the sets beside it give, also where every node
  below excludes the request.

#### Calls per request

- **R9** (`client`). Within one decision request, the agent sends each key at most once. The items of a bulk request
  share the calls, and User Management is called once per `userId`.
- **R10** (`client`). The agent keeps no value of a source from one decision request to the next, including the value of
  a PIP that legacy declares cacheable.

### Justification

Three-valued logic makes the answer independent of the order in which sources are read, which ADR-0097 R3 requires (R1).
An allow that holds for every possible value of the unknown is safe to give, and any other is a denial (R2).

A failed source affects only the resources that read it, and the status no longer depends on whether a failed operand
happened to be read (R3). The named reason lets a caller tell a failure from a policy denial (R4). The owner decided on
2026-12-26 that, where obligations are on, a request with `obligations=true` for a subject without roles answers 200
with a denial, which allows nothing more than the 500 of legacy. Where they are off, `obligations=true` asks for nothing
that needs the roles, so the policies decide (R3).

During an outage, every request that reads the failed source fails the same way, so one line per request, with the rate
bounded per source and kind of failure, tells the operator which source failed. Its request ID joins the failure to the
request (R13). The counters answer whether to wait or to call the team that runs the source; a second counter is needed
because a value is refused only after its call has counted as a success (R14).

Projects rely on the denial of legacy at a condition that fails on a source, so the owner decided on 2026-11-09 to keep
it (ADR-0097 R1). Whether the condition depends on the failed value is settled by R1, so the order of operands still
does not change the answer (R11).

The owner decided on 2026-11-09 where R11 stops. A PIP that the tenant does not declare, or that the reader isolates, is
a fault that a condition reads in the same way as a failed call, so it is a failed value and R11 denies through it. A
set that legacy never evaluates, an isolated set, and `subject allowed` over a decision that depends on a failed value
are a nested decision that is unknown, so R2 decides them: a resource is allowed only where the answer does not depend
on that decision.

Legacy drops the decision of the resource at some comparisons, such as `IS EMPTY` over a PIP body `null`, as it does for
a failed PIP, although the source answered normally. Reading such a comparison as `false` would make a DENY rule over it
inapplicable and open access that legacy denies, so the owner decided on 2026-11-10 that its result is a failed value
(item 8), and R11 denies through it.

Legacy throws on a read of the permission scope before any `iterate` has loaded it, and in a target the exception makes
the node not applicable, as the golden `r14-scope-outside-iterate-in-a-rule-target-deny` and its neighbors record.
Because `OR` stops at its first true operand, swapping the operands changes the legacy answer for
`resource.a == 'y' OR subject.permissionScope.region IS EMPTY`, a defect of meaning of ADR-0097. The owner decided on
2026-12-22 that only the comparison over the scope is false (R21).

Legacy selects nodes by their targets and reads a condition only after them. It loads the permission scope once the
target of the set holds, before it looks at any node below, and answers 500 to the whole request when that load fails.
The owner decided on 2026-12-22 to keep the selection by targets (R22) and the point at which the scope is read (R23). A
policy author who wants a rule to cost nothing for other resource types writes the type in the target.

The agent changes how it reacts to a failure, not what a response means, so a source's answers keep the meaning legacy
gave them (R5). The permission scope service never returns 404 by its contract: its release of 2026-10-12, called with a
production identity provider, answers 200 with an empty list to a subject without assignments, in a group or not, and
answered no request with 404. A 404 therefore comes from something other than the service, and reading it as an empty
scope would hide the fault (R6).

A proxy error page or the answer of a broken service is a fault, not an answer that the attribute has no value. Reading
such a body as `null`, as legacy does, lets `IS NULL` grant access and a DENY rule over the PIP stay silent because a
service failed, so the owner decided on 2026-11-26 that a body that is not JSON is a failure. Under R2 a failed value
allows only what every value allows, `null` included, so the agent never allows through a failed value a resource that
it would deny with `null`. A body of zero bytes with status 200 is the usual answer of a service that has nothing to
return, so it stays `null`. Every other 2xx status is a failure, as in legacy, so a PIP has one success status (R15).

A value with `/`, `?`, `#`, or `&` changes which resource a PIP call reads: it adds a path segment, starts a query or a
fragment, or adds a parameter, and the call goes there with the agent token. Legacy substitutes only `${subject.id}`
into a URL, and where it ends the URL and the `sub` holds `#` or `?`, the goldens show legacy calling the resource named
by the text before that character (`r28subj-user-04-url`, `r28subj-user-05-url`), which is a defect of legacy, not a
behavior to keep. The owner decided on 2026-11-30 that `${subject.id}` is the only placeholder of a URL, and that its
value passes an allowlist of the unreserved characters of RFC 3986. For such a value, writing it as is and
percent-encoding it give the same bytes, so the agent sends what legacy sends wherever it calls. The owner decided on
2026-12-22 not to widen that allowlist. A list of refused characters would let through `;`, which servers read as the
end of a path segment, and `+` and `=` in a query. An empty value leaves the segment out, `.` and `..` move the path,
and a value right after `%` completes an escape such as `%2F`, so each names another resource. A URL that `java.net.URI`
does not parse names no resource, and legacy makes no call for the braces of `r34gaps-url-with-double-braces`. The
refusals are new behavior under ADR-0097 R6 (R16).

The permission scope service and the entitlements service take the subject in their path, so the same allowlist protects
them (R18). In the path to User Management, legacy looks up the user `parity` for the `userId` `parity?63` or
`parity#63` (`r63ob-encoding`), and so decides for another user than the one the request names (R24). A subject without
an identifier has no scope and no entitlements to read, and the owner decided on 2026-12-01 that the agent does not ask
for the scope or the entitlements of a subject called `null`. Reading the answer of the entitlements service as an empty
list would grant what a condition allows to a user with no entitlements (R18).

The entitlements service stores the entitlements of users, so a call for a service or an anonymous subject would send an
identifier that names no user, and an outage of the service would deny a subject that legacy decides without it. The
owner decided on 2026-12-26 that a comparison over the entitlements of such a subject has the same result as one over an
absent attribute (R18). A PIP that the agent does not call for an anonymous subject has not failed, and whether legacy
allows through an `OR` over it depends on which operand it reads first, so the owner decided on 2026-12-26 that a
comparison over it is false, as over an absent attribute (R27). For the subjects of the type `SERVICE` that the goldens
record, legacy does not call the PIP either, but it denies the resource as it does for a PIP that failed, so for every
subject of that type the agent treats the value as failed and not as absent. The owner decided on 2026-12-26 that no
`WARN` line reports it (R28). The type follows the claims that the goldens record and not the name of the account,
because `ts72-service` shows that legacy reads a service account without them as a `USER` (R30).

A redirect to another host or port would send the call, and the agent token with it, where the configuration did not
point, and one from `http` to `https` changes the server that answers; limiting the number of redirects ends a loop. The
owner decided on 2026-12-02 that this holds for the entitlements service too, where legacy follows such a redirect. A
request for the client credentials token carries the secret of the client, so the owner decided on 2026-12-26 that it
follows no redirect, one to the same host and port included (R17).

The check that a requester may act for another user asks about the requester, and the requester's token describes the
requester, so a policy can grant that right by a claim, such as a department. The owner decided on 2026-12-26 that the
check reads the claim. The decision for the user is about somebody else, so the requester's claims stay out of it, as in
legacy (R29).

One decision request has to fit the memory and the time of one decision. The agent holds every answer of a request until
the request ends, decoded, and builds one pass of every iterate for each policy of the permission scope, so a source
that answers 200 with a large or deeply nested body could make one request take the memory of the process. A limit turns
such an answer into a source failure that affects only the resources that read it (R19). The owner decided on 2026-12-07
that the limit on the answers of one request may make the answer depend on when each call finishes reading its body and
when each item of a bulk request derives its records, against ADR-0097 R3: the limit is a guard of the memory of the
process, reached only by a request whose answers the agent estimates to be over it (R19 item 2).

Comparing a value takes a record several times its size, more for many small elements, so a value that a condition reads
is bounded too, and only the conditions that read it fail, except in the permission scope, whose passes the agent builds
for every iterate at once. A PIP that got `null` in place of a value the agent refused would answer another question
than the policy asks, and the agent would decide by that answer, so it does not make the call. The caller cannot correct
a `defaultValue`, which comes from the policy data as the MAPPING tables do, so it fails only the conditions that read
it (R20).

A value over a limit that the request carries is an error of the caller, as a malformed body is, so it refuses the
request instead of denying a resource. The owner decided on 2026-12-26 that one such value refuses the whole request, a
bulk request included, whether the body, a token, or a header carries it (R25). The owner decided on the same date to
deny only the resources that depend on a jsonPath that stops at the work limit (R26).

A call without a timeout can hold a request for as long as the source does not answer, so every call has one, and its
expiry is a failure like any other (R7). An undeclared PIP is a configuration error that lasts until someone fixes the
data, so `/health` shows it rather than only the reason of each denial (R8).

One call per key keeps a condition that reads a value twice consistent within a request, and keeps a bulk request from
calling a source once per item (R9). A value kept between requests can be stale and makes an answer depend on an earlier
request, and no source offers a way to invalidate it (R10).

### Alternatives considered

- **A1. Read a failed value as `false`.** Rejected by R1: a DENY rule that reads the value stops applying, and a deny
  list lets the request through.
- **A2. Let a failed value fail the decision of the resource whenever a condition reads it, as a strict built-in error
  does.** Rejected by ADR-0098 R11 and ADR-0097 R3: whether the failed value is read at all depends on the index, the
  order of clauses, and the evaluator's early exit, so `pipA OR pipB` would get different answers from equivalent
  modules.
- **A3. Answer 500 to the whole request when the User Management lookup or the permission scope service fails, as legacy
  does.** Rejected by R3: one failed call would fail every item of a bulk request.
- **A4. Keep the values of a cacheable PIP between requests, as legacy does.** Rejected by R10.
- **A5. Let a rule whose condition depends on a failed value deny only through the combining algorithm.** Rejected by
  R11: an allowing sibling under `PERMIT_UNLESS_DENY` would allow the resource, where legacy denies it
  (`failed-allow-beside-allow`).
- **A6. Write a `WARN` line for each denied resource.** Rejected by R13: during an outage, a bulk request would write a
  line for each of its items, at the rate of the traffic.
- **A7. Read the whole target as false wherever it is not true, when one of its comparisons reads the permission scope
  outside an `iterate`.** Rejected by R21: it would drop a DENY rule when another source of the target fails, and would
  let `check/filter` admit rows that `check/resource` denies.
- **A8. Percent-encode `subject.id` in the path of the permission scope and entitlements calls, or `userId` in the path
  of the User Management call, instead of refusing it.** Rejected by R18 and R24: legacy writes the value as it is, so
  an encoded value does not reproduce its call either.
- **A9. Leave the requester's token unread also in the check that the requester may act for another user, as legacy
  does.** Rejected by R29: an ALLOW rule with `==` that grants that right to requesters whose token holds a given claim
  value would never apply, and nothing tells the policy author why.
- **A10. Answer 500 to a request with `obligations=true` for a subject without roles, as legacy does with obligations
  on.** Rejected by R3: nothing failed there, and one such answer would tell the caller about a fault that does not
  exist.

## Consequences

Negative:

- A request that legacy answers with 400, 404, or 500 because the User Management lookup failed or its URL does not
  parse, or with 500 because the permission scope service failed, gets 200 and a denial of the resources that depend on
  the source (R12).
- Without a cache between requests, a source gets one call per key per decision request, which is more calls than legacy
  sends for a cacheable PIP. A parity case whose golden holds a value that legacy took from its cache gets a different
  answer from the agent, which can allow more (R10).
- A permission scope service that answers 404 makes the agent deny where legacy reads an empty scope (R6).
- An entitlements service that redirects to another host or port makes the agent deny where legacy follows the redirect
  and reads its answer (R17).
- A `USER` whose `subject.id` is `null` or absent makes the agent deny where legacy reads its entitlements as an empty
  list (R18).
- A PIP that answers 200 with a body that is not JSON makes the agent deny where legacy reads `null` (R15). With the PIP
  answering the text `v`, `subject.x IS NULL OR resource.a == 'y'` allows a resource with `a` equal to `n` in legacy and
  denies it in the agent; with `a` equal to `y` both allow. The request `true-value` of `q15-a-text-body-is-null`
  records the legacy answer.
- An answer over a limit of R19 is a source failure. A value over a limit of R20 fails the conditions that read it, and
  one in the permission scope fails the scope. The goldens do not record the legacy answer to either.
- A request for one resource type can check a value or call a source that only a rule for another type needs, where that
  rule names its type in the condition. A value of the request over a limit then refuses the request (R22, R25).
- One item of a bulk request whose `resource` holds a value over a limit of R20 refuses the whole request with 400, so
  the caller gets no decision for the other items either. A token or a header with such a value refuses every request
  that carries it and in which a condition or a target reads the value, also where the answer does not depend on the
  value (R25).
- A failed permission scope service can deny a request that every node below the `iterate` excludes (R23).
- A `subject.id` that is empty (`g75-url-sub-empty`), or that holds a character outside the set of R16, such as the `:`
  of an id that an identity provider builds from several parts, makes the permission scope, the entitlements, and each
  PIP whose URL holds `${subject.id}` fail (R16, R18). A `userId` with such a character makes the User Management lookup
  fail, also where legacy finds the user, as with `parity+63` (R24).
- A request whose subject comes from a Kubernetes service account token has a source failure of the permission scope
  (R16, R18). As in legacy, such a token without `Incoming-Token` gives one of two subjects. Without
  `Authorization-Type: anonymous`, the subject has the type `SERVICE` and a `subject.id` of `null`, so the agent calls
  no GENERAL or FILTERED PIP for it, and a condition that depends on one denies (R28). With that header, it has the type
  `ANONYMOUS`, and its `subject.id` is the whole `sub`, such as `system:serviceaccount:ns:app`, whose `:` R16 refuses.
  No golden records either subject.
- A policy that grants the right to act for another user by a claim of the requester's token grants it in the agent and
  not in legacy (R12). Where a condition over the claim uses `!=` or `IS NULL`, or its rule is a DENY rule, the agent
  can also deny the requester where legacy lets the requester act for the user, if legacy reads the PIP in the check as
  it does in the decision for the user. No golden records it (R29).
- Where obligations are on, a subject without roles is denied in a request with `obligations=true` also where a policy
  without a condition on roles allows it, while the same request without `obligations=true` is decided by the policies
  (`r36gaps-ra-no-roles`). A Kubernetes token has no claim `realm_access.roles`, so its subject is denied in every such
  request (R3).
- A resource that one rule allows is denied when the condition of another applicable rule depends on a failed source
  (R11), as in legacy under `PERMIT_UNLESS_DENY` and `DENY_OVERRIDES`.
