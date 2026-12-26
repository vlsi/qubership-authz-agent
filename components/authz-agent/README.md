# authz-agent service

The authorization agent as one Go service: the embedded Rego policies and the OPA library behind a Fiber server from
the Qubership core libraries, with the loops that feed the policies in the same process. This is the design recorded
in ADR 0080 under `docs/decisions`.

## What the service contains

- `internal/engine`: compiles the embedded policies (`policies/`) and evaluates them over an in-memory store. They hold
  the checks of the caller and of the subject's token that admit every check request.
- `internal/authn`: the trusted providers. At start it fetches every provider's signing keys, through OIDC discovery
  or from a `jwksUri`, and publishes them as `data.authn`, indexed by key id and by provider; it reloads the file
  when it changes, and its outcome drives `/health` under the bootstrap rules: strict mode wants every provider,
  permissive mode wants one, and a provider marked `required` has to be there in either.
- `internal/pull`: the policies and PIPs. Every interval it fetches the v3 configuration of the policy source with
  the agent's token and builds each tenant's policies from it. The first successful load makes the service ready.
- `internal/snapshot`: the decisions of the check routes. It generates one Rego module for each tenant from that
  tenant's part of the configuration, compiles it, and publishes it for that tenant alone, so a tenant whose module
  fails keeps its previous snapshot while the others are published.
- `internal/m2m`: the agent's own token, obtained from the identity provider with client credentials and refreshed
  before it expires, or read from a file another party keeps current. The pull and the PIP calls send it. Without a
  current token, before the first one or once it expired after failed refreshes, neither the pull nor a PIP call is
  made.
- `internal/legacy`: the routes of the legacy check API: the request body and headers each route accepts, and the
  response shape it answers with.
- `internal/server`: the routes, on two listeners. The public surface carries the nine check routes,
  `GET /api-version`, `/health`, and `404 {"message":"not found"}` for every other path. The internal surface
  carries `/health`, `/ready`, `/api-version`, and `/prometheus`. No route reads or writes a store document: only
  the loops in the process write the store.
- `main.go` and `config.go`: configuration from environment variables.

The chart assembles the agent Pod as this one container.

## Configuration

| Variable | Default | Required | Meaning |
| --- | --- | --- | --- |
| `LOG_LEVEL` | `info` | No | Level of the platform logger: `debug`, `info`, `warn`, `error`, or `fatal`. A non-empty `LOGGING_LEVEL_ROOT` takes precedence over it. The agent checks no other variable that the logger reads |
| `AUTHZ_PUBLIC_ADDR` | `0.0.0.0:8080` | No | Listen address of the public surface |
| `AUTHZ_HTTP_ADDR` | `0.0.0.0:8181` | No | Listen address of the internal surface: the probes, the metrics, and `/api-version` |
| `AUTHZ_TRUSTED_PROVIDERS_FILE` | `/etc/authz/trusted-providers.json` | No | The trusted providers; empty runs without them |
| `AUTHZ_JWKS_BOOTSTRAP_REQUIRED` | `true` | No | Strict mode: every provider has to bootstrap; `false` wants one |
| `AUTHZ_JWKS_HTTP_TIMEOUT` | `5` | No | Seconds per discovery or JWKS request, at least `1` |
| `AUTHZ_JWKS_HTTP_RETRIES` | `3` | No | Attempts per request, from `1` to `100` |
| `AUTHZ_TRUSTED_PROVIDERS_RELOAD_INTERVAL` | `30` | No | Seconds between checks of the file for a change; `0` never reloads |
| `AUTHZ_TENANT_MANAGER_URL` | empty | No | Base URL of tenant-manager. When discovery for a trusted provider fails, the agent looks up the last path segment of its issuer as a tenant display name and retries discovery under the realm name that tenant-manager returns. Empty disables the lookup, so a provider whose issuer ends in a tenant display name does not bootstrap, and its discovery failure ends with `if '<segment>' is a tenant display name, set AUTHZ_TENANT_MANAGER_URL to the address of tenant-manager so that the agent can look up its realm name`. The chart sets it from its `AUTHZ_TENANT_MANAGER_URL` value, `http://tenant-manager:8080` by default. With lookup enabled, the agent also resolves `AUTHZ_DEFAULT_TENANT` and answers 503 on `/ready` until it succeeds. With lookup disabled, it uses the display name as the ID |
| `AUTHZ_PAP_CLIENT_SOURCE_URL` | empty | No | Base URL of the policy source; empty disables the pull |
| `AUTHZ_PAP_CLIENT_PULL_INTERVAL` | `30` | No | Seconds between pulls; `0` disables the pull |
| `AUTHZ_DEFAULT_TENANT` | `default` | No | Display name of the tenant a check request is decided in when it names none in the `tenant_id` parameter or the `Tenant` header ([The tenant of a request](#the-tenant-of-a-request)); resolved to the tenant ID through `AUTHZ_TENANT_MANAGER_URL`. White space around the name is ignored. An empty name stops the start |
| `AUTHZ_PIP_TIMEOUT` | `2` | No | Seconds a policy waits for one call of a PIP, at least `1`; a call that takes longer is a failed PIP, as is a response whose status is other than 200 ([Status codes and redirects of a PIP](#status-codes-and-redirects-of-a-pip)), whose body exceeds the limit of a PIP response or would take the answers of the decision request past their memory limit ([Limits](#limits)), or whose body is not empty and is not one JSON value, such as an HTML page or truncated JSON. A request may wait for several calls in turn: [How long a request waits for a PIP](#how-long-a-request-waits-for-a-pip) |
| `AUTHZ_ENTITLEMENTS_URL` | empty | No | Base URL of the entitlements service, which a condition on `subject.entitledResources` calls with a GET of `/api/v3/user-entitlements/user/<subject id>` and the tenant of the decision in the `Tenant` header, once per decision request, within `AUTHZ_PIP_TIMEOUT` and without retries. Empty makes such a condition's operand fail, and the item is denied; the `debug` line of the decision gives the reason `PIP resolution failed: subject.entitledResources` |
| `M2M_AUTH_MODE` | `legacy` | No | `legacy`, `hybrid`, or `k8s`. Chooses the token that the agent sends ([ADR-0096](../../docs/decisions/20261105-authz-agent-adr-0096-token-the-agent-sends.md) R2); in `hybrid` the agent logs its choice at the start (R21) |
| `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` | empty | In `legacy`, and in `hybrid` while no file is present at `/var/run/secrets/tokens/netcracker/token` at the start | Token endpoint of the agent's client credentials token (ADR-0096 R20), a URL. Empty is the same as unset: while the Required condition holds, the start stops with a message that names `IDENTITY_PROVIDER_URL`, from which the chart builds it (R19), and says that a run without the chart sets it whole; otherwise the agent does not use it |
| `AUTHZ_CLIENT_CREDENTIALS_CLIENT_ID_FILE` | `/etc/secret/username` | No | The file that holds the client id; empty takes the default. While the agent sends its client credentials token, a file that it cannot use stops the start (ADR-0096 R20) |
| `AUTHZ_CLIENT_CREDENTIALS_CLIENT_SECRET_FILE` | `/etc/secret/password` | No | The file that holds the client secret; empty takes the default. While the agent sends its client credentials token, a file that it cannot use stops the start (ADR-0096 R20) |
| `AUTHZ_CLIENT_CREDENTIALS_RENEW_BEFORE_SECONDS` | `60` | No | Seconds before its expiry at which the client credentials token is renewed, at least `0`; the renewal comes no earlier than half the token's lifetime and no later than a tenth of it before the expiry. With a smaller value, `0` included, a token that lives 300 seconds is renewed 30 seconds before its expiry. A renewal that takes longer than the time left leaves the agent without a token until it completes |

A variable set to the empty string switches its feature off where the table says so. An unset variable takes the
default, and so does an empty number, an empty listen address, an empty `AUTHZ_JWKS_BOOTSTRAP_REQUIRED`, an empty
`LOG_LEVEL`, and an empty `M2M_AUTH_MODE`.

A number is an integer in decimal digits with an optional sign. A number of seconds is at most `9223372036`, about 292
years, which is the longest duration Go holds. A listen address is `<host>:<port>`, where the host is empty, an IP
address, or a host name, and the port is from `0` to `65535`; `0` picks a free port. A URL is an `http` or `https` URL
with a host, a port from `1` to `65535` if it has one, and no user, query, or fragment, written in the characters a URL
allows without escaping, so a space is written as `%20`. `AUTHZ_JWKS_BOOTSTRAP_REQUIRED` is `true` or `false`. The
scheme of a URL, `AUTHZ_JWKS_BOOTSTRAP_REQUIRED`, `LOG_LEVEL`, and `M2M_AUTH_MODE` are read without regard to case.

The agent checks the variables in the table as
[ADR-0107](../../docs/decisions/20261125-authz-agent-adr-0107-agent-checks-its-own-settings.md) R2 states. As ADR-0107
R6 states, it also refuses a variable whose name begins with `AUTHZ_` in any case and is none of them, such as a setting
spelled in lower case; the variables of a Kubernetes Service and those of authz-policy-admin are exempt. A refusal stops
the start: the agent logs one line, at any log level, and exits with status 1 before it listens. The line names each
refused variable with the values it accepts. For a URL it names the rule the value breaks in place of the value, which
can hold a password, and states the URL form once at the end. For example:

```text
configuration: AUTHZ_PAP_CLIENT_PULL_INTERVAL="2s": expected an integer number of seconds from 0 to 9223372036
configuration: AUTHZ_PAP_CLIENT_SOURCE_URL has a query; each URL setting expects an http or https URL with a host, a port from 1 to 65535 if it has one, and no user, query, or fragment, in the characters RFC 3986 allows
configuration: authz_pap_client_pull_interval is set, but the agent has no setting of this name: expected AUTHZ_PAP_CLIENT_PULL_INTERVAL
```

A listen address can have that form and still fail to bind, for example when its host name does not resolve or its port
is in use. The agent then stops when it opens its listeners, which it does after the trusted providers' bootstrap has
ended, whatever its outcome. The line names the variable, at any log level:

```text
public listener on AUTHZ_PUBLIC_ADDR="0.0.0.0:8080": listen tcp 0.0.0.0:8080: bind: address already in use
```

The agent and the base image's entrypoint read these files at fixed paths, and the deployment puts them there:

| Path | What |
| --- | --- |
| `/var/run/secrets/tokens/netcracker/token` | The token that the agent sends in `k8s`, and in `hybrid` when a file is present here at the start (ADR-0096 R2): the projected token for the audience `netcracker`, which the chart mounts here. The agent reads it again every 15 seconds (R22) |
| `/tmp/cert` | Private CA certificates in `.crt`, `.cer`, and `.pem` files, added to the system trust store by the base image's entrypoint when the container starts; see [Trusting a private CA](#trusting-a-private-ca) |

The base image's entrypoint also reads `SIGTERM_EXIT_DELAY` (default `10`, not read by the agent and not set by the
chart): seconds between `SIGTERM` and its delivery to the agent; see [Stopping the agent](#stopping-the-agent).

The policy source is the only way policies reach the agent. A pull that fails keeps the published snapshots and is
retried on the next tick. The first failure writes a warning with its cause, a failure with another cause writes
another, and a failure the same as the previous one is logged at `debug`. After a run of failed pulls, the first pull in
which the source answers and both documents parse writes an info line such as `policies: pulled from
http://policy-admin:8080 again after 3 failed pulls over 1m30s`; it does not say that any tenant got a new snapshot,
which the warnings of a partial load report. A pull also fails when a document is larger than the policy source response
allows ([Limits](#limits)).

`authz_agent_policy_last_successful_pull_timestamp_seconds` on `/prometheus` is the Unix time of the last pull in which
the source answered and both documents parsed, whether the agent accepted the policies of every tenant, of some, or of
none. It has no series until the first such pull, and while the pull is disabled. An alert on `time()` minus this value,
at a threshold you choose, shows how long a replica has gone without reading the source, during which it allows what
newer policies revoke. It does not show that the pulled policies are in use: `authz_agent_policy_tenants` counts a tenant
whose candidate is rejected as `stale` where it keeps its previous snapshot, and as `none` where it has no snapshot.

At the default level the service reports what it could not do: a policy that failed to evaluate or a document it
could not store. `debug` adds a line per decision, per rejected legacy request, per unmatched route and per policy
load. A decision that denies is not a failure of the agent, so only its `debug` line reports it. The line carries the
tenant, the number of decisions, how many of them deny, and the reasons of the denials, the only place that gives them:

```text
decision path=authorize tenant=default decisions=3 denied=1 reason="PIP resolution failed: subject.g; PIP \"subject.g\" answered 204; only 200 is read"
```

For check/filter it carries `result` in place of the numbers, and `reason` where the subject's token or its roles were
refused, the tenant has no published policies, a predicate reads a source that failed, or the filter is
[over its size limit](#the-size-of-a-filter). Any other `DENY` carries `result` alone, including one where a condition
reads a source that failed; `authz_agent_pip_calls_total` counts such a failed call. For a refused caller, the line
carries the `status` of the answer. The tenant is the value of the `tenant_id` parameter or of the `Tenant` header, or
the default tenant. The line holds no claim, no other header, and no value of the resource.

A request refused because its caller may not name the tenant, or because the default tenant has no ID yet, writes this
line instead:

```text
request refused path=/access/v1/check/resource tenant=default status=403 reason=CALLER_TENANT_MISMATCH
```

The lines about a request write an unprintable character of its tenant or its path escaped, such as a line break as
`\n`, so a request cannot start a line of its own in the log.

A request whose handler panics is answered 500 and counted in `authz_agent_handler_panics_total` on `/prometheus`,
labeled with the port it came to (`surface`: `internal` or `public`) and the matched route pattern. The first panic
raised at a place in the code is logged at error with its stack; later panics there are logged at `debug`, without a
stack.

A line written about one request carries its ID under `request_id`, the same ID the response carries in `X-Request-Id`.
The warnings about a PIP and about a filter over its size limit are the exception: each reports on a PIP or a tenant
rather than on one request, and prints `request_id=-`. Each call of a PIP, the entitlements service, or the permission
scope carries the request ID in `X-Request-Id` too.

`GET /health` is 200 once the trusted providers meet the bootstrap rules, and 503 with the reason and its details until
then. On the internal port, its `snapshots` member lists each tenant of the last policy load: whether it is `ready`, the
snapshot it answers from, the sets, policies, and PIPs it cannot evaluate (`failures`), what the load left out
(`dropped`), and the `rejected` reason of a candidate that was not published; its `orphans` member lists the elements
that name no tenant, except a top-level set of status `INACTIVE`, `DRAFT`, or `ARCHIVED`, which the agent leaves out.
How a request is decided over a part under `failures` is in [Parts the agent cannot
evaluate](#parts-the-agent-cannot-evaluate). A load writes a warning for each element under `orphans` or `dropped`, each
part under `failures`, and each tenant whose candidate is rejected, unless the previous load had the same one. An
element is the same when its kind, its ID, and the reason match, whatever its position in the document; the warning and
`/health` name a set or a PIP declaration by its position in this load's document. A tenant keeps its previous snapshot
when a new candidate is rejected; a tenant rejected on its first load is not ready and denies every check request. The
gauge `authz_agent_policy_tenants` on `/prometheus` counts the tenants by the snapshot they answer from: `current`,
`stale` (an earlier snapshot, after a rejected candidate), or `none`. The gauge `authz_agent_policy_tenants_failing`
counts the tenants whose snapshot has a part listed under `failures`; such a tenant is counted as `current` or `stale`
too. `GET /ready`, on the internal port, adds the policies: 503 with the same details until a load gives every tenant
the source names a snapshot, then 200 `{"status":"ready"}`. The 503 reason is `no snapshot accepted yet for tenants
<tenants>` while a tenant rejected on its first load holds readiness back, and `policies not loaded yet` before any
load. With `AUTHZ_TENANT_MANAGER_URL` set, `/ready` also waits until tenant-manager resolves `AUTHZ_DEFAULT_TENANT` to
its tenant ID, with the reason `default tenant "<name>" not resolved via tenant-manager yet`; the `debug` line of a
check request refused for want of that ID names the same state by the reason code `DEFAULT_TENANT_NOT_TRANSLATED`. The
agent retries the lookup after 1, 2, 4, 8, and then every 10 seconds. It logs one warning for each of the first 16 ways
the lookup fails, such as a refused connection or an HTTP 404, and each further way at `debug`. When the lookup switches
back to a way of failing it has already warned of, it logs that at `debug`; a failure the same as the previous one logs
nothing. Once the name resolves, it logs at info how many attempts failed and how long they took. The reason names each
unmet condition, separated by semicolons. `GET /health` does not wait for tenant-manager. Until tenant-manager resolves
the name, every check route answers 503 with an empty body and `Retry-After: 60` to a request that needs the ID of the
default tenant: one that names no tenant by `tenant_id` or `Tenant`, and one whose token in `Authorization` is not an
M2M token and has no non-empty `tenant-id` claim, whichever tenant the request names. The policy data held under the
name is never used for such a request. A request that names its tenant, from an M2M caller or from a caller whose
`tenant-id` claim names that tenant, is decided as usual. Once ready, the service stays ready: a pull that fails later,
or a later load that rejects a tenant, keeps the published snapshots and both verdicts. An empty
`AUTHZ_PAP_CLIENT_SOURCE_URL` or an `AUTHZ_PAP_CLIENT_PULL_INTERVAL` of `0` disables the pull, and `/ready` then answers
200 as soon as the trusted providers meet the bootstrap rules and the default tenant is resolved, with no policies
loaded.

`GET /health` on the public port gives the same status, 200 `healthy` or 503 `unhealthy`, and counts the tenants
instead of naming them: `tenants`, `served` (with a published snapshot), `rejected` (whose latest candidate was
rejected), and `failing` (whose snapshot has a part listed under `failures`). It names no tenant and no reason.

### How long a request waits for a PIP

A decision request has no deadline of its own: `AUTHZ_PIP_TIMEOUT` bounds each call of a PIP, the entitlements
service, or the permission scope separately, from the connection attempt to the end of the response. When the called
service does not answer, such as one that accepts the connection and never responds or one whose host drops the
packets, a request waits up to about

```text
(ceil(items / 4) × per-item calls + shared calls) × AUTHZ_PIP_TIMEOUT
```

- `items` is the number of items in a bulk request, with each operation of a bulk/operations item counted as one item,
  and 1 for `check/resource` and `check/filter`. The agent evaluates up to 4 items of one request at a time
  ([Limits](#limits)).
- `per-item calls` is the largest number of PIP calls one item makes whose request differs from item to item, such as
  a FILTERED PIP or `requestAttributes` that carry resource values. An item makes these calls one after another.
- `shared calls` counts the calls made once per request: the entitlements service, the permission scope, and each PIP
  whose request is the same for every item. A failed call is not repeated within the request.

A bulk request of 50 items, each reading one FILTERED PIP with a request of its own that is never answered, waits about
13 × 2 = 26 seconds with the default timeout. The agent does not cancel these calls when the caller disconnects, so a
caller that gives up and retries adds the calls of its new request to those still waiting. A deadline for the whole
request is tracked in [issue #372](https://github.com/Netcracker/qubership-authz-agent/issues/372).

An agent that receives `SIGTERM` or `SIGINT` accepts no new connection and exits after at most 10 seconds. It answers
a request in flight that ends within that time. A request that waits longer, such as the bulk request above, gets no
answer.

### The url of a PIP

The `url` of a GENERAL or FILTERED PIP may hold one placeholder, `${subject.id}`, in its path or its query. Its value
goes into the url as written. It has to be a string of the characters `A`–`Z`, `a`–`z`, `0`–`9`, `-`, `.`, `_`, and `~`
that is not empty, `.`, or `..`; a number or a boolean is refused. For any other value the agent makes no call and the
source fails. A warning names the PIP, its tenant by ID and, for an invalid character, the first character it refused.

```text
PIP "subject.g" of tenant "default": call not made (the value of ${subject.id} holds "?", which a value in a url may not hold), so the PIP fails
```

The agent warns once for each PIP and kind of reason, whatever character it names. The permission scope and
entitlements services hold the subject ID in their path to the same rule, and count a URL refusal for a supplied
ID the agent refuses. An absent or null ID makes no call and counts no URL refusal.

Any other placeholder in a url, such as another attribute of the subject, a HEADER or TOKEN PIP, or `${resource.id}`,
gets no value, and neither does `${subject.id}` in the host or in the fragment. The agent lists such a PIP under
`failures` at load and never calls it, so every condition that reads it finds the source failed. The same holds for a
URL with a scheme other than `http` or `https`, no host, a port above 65535, or invalid syntax. After substitution the
URL must also pass the check the agent makes before every call. It refuses a space, `"`, `<`, `>`, `\`, `^`,
`` ` ``, `{`, `|`, `}`, a control character, a Unicode space such as U+00A0 or U+3000, a second `#`, and a `%` that two
hex digits do not follow. It refuses `[` and `]` in the path, and before the path anywhere but around an IP address that
is the whole host. The reason under `failures` says what it refused, as in
`the url holds "\u00a0", which a url may not hold`.
`requestAttributes` are not limited this way: their values go into the JSON body of the request. Where a limit refuses
a value that they read, the agent makes no call and the PIP fails, instead of sending `null`. This covers a jsonPath
selection over the claims or the resource that stops at the [work limit](#limits), and a `defaultValue` of a HEADER or
TOKEN PIP over a [value limit](#the-limits-on-the-size-of-a-value) on a request that needs the default, also through a
mapping key that `${subject.permissions}` reads. A value the agent does not have still goes in as `null`. The agent
warns of such a refusal once for each PIP and kind of limit, the work limit or the `defaultValue`, for as long as the
process runs. Neither the interval of the other PIP warnings nor the record of a later `ok` call applies to it.

The agent appends the path of its call to the `url` of a PERMISSION_SCOPE PIP, so that URL may hold no `?` and no `#`.
A URL it refuses fails the permission scope of every request.

### Status codes and redirects of a PIP

A PIP, the entitlements service, and the permission scope are read only from an answer with status 200. Any other status
fails the source, 204 and every other 2xx included: a DENY rule over a failed PIP applies, an operand on
`subject.entitledResources` fails, and so does an iterate over the permission scope. The agent records an internal
reason for a denial, for example `PIP resolution failed: subject.g; PIP "subject.g" answered 204; only 200 is read`.
The resource check and bulk APIs return the decision without that reason; the `debug` line of the decision gives it.
To diagnose a source failure, check the
PIP counters and warnings. A warning shows the URL without its user information, query or fragment and cuts it to the
length in [Limits](#limits). The agent shows a URL as `<hidden: may hold a password>` if it has an `@` outside its user
information or names a user under a scheme other than `http` and `https`.

A call follows a redirect (301, 302, 303, 307, or 308 with a `Location`) when all of these hold:

- the `Location` names the host of the url the call started from;
- the `Location` keeps the scheme and the port of that url, so a move from `http` to `https` is not followed;
- the request it answers is a GET, or the redirect is a 303;
- the call has not yet followed as many redirects as [Limits](#limits) allows.

The agent sends its token on each request it follows. A request that follows a redirect is a GET with the body and the
`Content-Type` of the call, so a POST answered 303 sends its `requestAttributes` again to the `Location`. A redirect
that breaks a condition fails the source, with no request to its `Location`, and the reason names the condition:
`another host`, `another port`, `another scheme`, the method, such as `only a 303 of a POST is followed`, or `more
than 5 redirects`, as in
`PIP "subject.g" answered 302 with a redirect that is not followed: another host`.

The pull from `AUTHZ_PAP_CLIENT_SOURCE_URL` and the lookups at `AUTHZ_TENANT_MANAGER_URL` follow a redirect under the
same conditions. A pull or a lookup that meets another redirect fails. Its log line, a warning for the pull and the
default tenant and an info line for a realm, carries an error that names the url that answered with the redirect, the
status, the origin of the `Location`, the condition it breaks, and the setting to change. The url the agent sent is
shown whole, unless it has an `@` in its path: the start refuses a setting whose URL has a user. A redirect target
appears only by its origin because the server that redirected wrote its path. After a redirect the error also names the
original URL, as in `the redirect target on http://pap:8080 (from http://pap:8080/access/v3/config/pips)`.
A URL with an `@` outside its user information, in the path, query, or fragment, may hold part of a password in
what is read as its host. That URL and every URL a redirect made after it, is shown as `<hidden: may hold a password>`,
the `Location` of the refused redirect included, even on another host. The rule also covers an `@` in a dot segment
that resolving the `Location` drops. The error reads as in:

```text
fetch pips: http://policy-admin:8080/access/v3/config/pips answered 302 with a redirect to https://policy-admin:8443, which is not followed: another scheme; set AUTHZ_PAP_CLIENT_SOURCE_URL to a base url whose routes answer without a redirect
```

A lookup names its route, the name it looks up, and `AUTHZ_TENANT_MANAGER_URL`:

```text
http://tenant-manager:8080/api/v4/tenant-manager/registration/tenants?dns=acme answered 302 with a redirect to http://other:8080, which is not followed: another host; set AUTHZ_TENANT_MANAGER_URL to a base url whose routes answer without a redirect
```

A fetch or a lookup that fails otherwise names the url that failed, shown by the same rule. Where that url is hidden,
the error names only the kind of failure, such as `connection refused` or `the host name did not resolve`, since the
text of a DNS or connection error names the host and the port. A redirect whose `Location` does not parse fails with
an error such as `answered 302 with a Location that does not parse`, which quotes none of the `Location`. A pull that
fetches both documents and fails to load them reports `load snapshots:` and the cause.

An `AUTHZ_CLIENT_CREDENTIALS_TOKEN_URL` with an `@` in its path is shown as `<hidden: may hold a password>` too, in the
lines the agent logs at the start and in the warning of a failed token fetch. That warning then names only the kind of a
connection failure, and gives the status of an answer without its body, since a server can repeat the URL there.

`authz_agent_pip_calls_total` on `/prometheus` counts the calls of a PIP, the entitlements service, and the permission
scope by `tenant`, `pip`, and `outcome`. Equal calls of one decision request count once, and a call whose decision
request ended first, cancelled or past its deadline, is not counted. The outcomes are `ok` (status 200 with an empty
body or one JSON value), `status` (any other status), `body` (status 200 with a body that is not JSON, or a permission
scope of a shape the agent cannot read), `timeout`, `transport`, `too_big` (a body over the limit of a PIP response, one
whose estimated memory would exceed the budget of the decision request, or a permission scope with too many
policies, see [Limits](#limits)), `redirect` (a redirect not followed), `no_token`,
`url` (no call made, see [The url of a PIP](#the-url-of-a-pip)), or `request_attributes` (no call made, because a limit
refuses a value that `requestAttributes` read). Every outcome but `ok` fails the source, and the
warning for a permission scope names what is at fault.

`authz_agent_pip_answers_refused_total` counts by `tenant`, `pip`, and `reason` the values of a source that the agent
read and then refused, though the call that brought it counts `ok`. The reasons are `too_big_record` (a record that
would take what the decision request keeps past its limit, see [Limits](#limits)), `index` (a list too big to look up,
see [The limit on looking up spellings of one number](#the-limit-on-looking-up-spellings-of-one-number)), and
`too_big_value` (too many elements or too many bytes in strings, member keys and numbers, individually or in total, see
[The limits on the size of a value](#the-limits-on-the-size-of-a-value)). A refusal fails the source for the decision
request, except that `index` fails a source other than the permission scope only for the decisions that need the lookup
in this list, which a list on the left of `IS SUBSET` or `IS NOT SUBSET` can need
([the table](#the-limit-on-looking-up-spellings-of-one-number) says when); the other items of a bulk request read the
value. A refusal counts once for each call whose answer the agent refused, and a call that failed counts none. Its `pip`
can also be `subject.permissions`, the mapping tables, which make no call. A source whose calls count `ok` while this
counter grows answers, and the agent cannot use what it answers. A refusal writes a warning at most once per interval
for each source and reason, and leaves the state of the source as it was, so the next `ok` call writes no informational
record:

```text
PIP "subject.g" of tenant "default": a value of the source holds a list whose elements are equal and written differently, such as the numbers "1" and "1.0" written as strings, so looking a value up among them would take more than 16 steps, so the source fails for each decision that needs this lookup, which a list on the left of IS SUBSET or IS NOT SUBSET can need; make the source write equal elements the same way
```

The log tells PIPs apart by their name and tenant. The first failure of a PIP by a status other than 200, a body that is
not JSON, a timeout, a transport error, a body over a limit, or a redirect writes a warning that names its url, and so
does a failure of another kind or from another origin. A `no_token` failure writes no warning, and a `url` failure
writes the warning that section shows. The warning of a timeout that `AUTHZ_PIP_TIMEOUT` set names the setting and
what to change:

```text
PIP "subject.g" of tenant "default": the call of http://pip:8080/groups failed (no response within 2s, set by AUTHZ_PIP_TIMEOUT), so the PIP fails until a call of it answers; make the service answer within 2s, or raise AUTHZ_PIP_TIMEOUT if its calls take longer
```

The warning of a redirect the agent does not follow names the url that answered with it, the status, and the origin of
the `Location`. The url of the PIP is shown without its user information, query, and fragment, and a url a redirect
made by its origin alone, followed by the original URL, as in
`the redirect target on http://pip:8080 (from http://pip:8080/groups)`. A URL the pull hides is hidden by the same
rule, and the cause of a failure beside it names only the kind of failure:

```text
PIP "subject.g" of tenant "default": http://pip:8080/groups answered 302 with a redirect to http://other:8080, and the agent does not follow it (another host), so the PIP fails; set the url of the PIP to the address that answers
```

A redirect the agent follows writes a warning too, once for each PIP and origin of the `Location`. Since it names only
that origin, it says where to read the address:

```text
PIP "subject.g" of tenant "default": http://pip:8080/groups redirects to a url on http://pip:8080, and the agent follows it; set the url of the PIP to the final Location that a call of http://pip:8080/groups gets with the PIP's configured HTTP method, the agent's token and the same query and body
```

A call of that PIP that counts as `ok` after a failure warning writes an informational record. A way of failing is
the outcome and the origin (scheme, host, and port) of the url that failed or, for a redirect, of its target.
Ways also differ by the status of a `status` failure, the reason for a `redirect` failure, the fault in a permission
scope, and whether `AUTHZ_PIP_TIMEOUT` caused a timeout. A 500 and a 503 from one origin are two ways.
A PIP writes at most one warning per interval for each way it fails, where the ways past the limit share one,
and one informational record per interval. This bounds the log even when a PIP alternates between success and failure.
A change inside that interval is written by the first call of the PIP after it. The counter is not limited this way.

`authz_agent_pip_redirects_total` counts the redirects by `tenant`, `pip`, and `outcome`: `followed`, `another_host`,
`another_port`, `another_scheme`, `method`, or `too_many`. The agent keeps a bounded list of the PIPs whose failures it
warns of, and one bounded list for the warnings of followed redirects, refused URLs, and refused `requestAttributes`
together. Past a bound it writes no warning for a new one, and the counters still count; [Limits](#limits) gives both
bounds and the interval between warnings. A PIP that redirects at all should have its url set to the final address, the one that answers 200. The
entitlements service and the permission scope service take a base URL, to which the agent appends
its own path: `AUTHZ_ENTITLEMENTS_URL`, and the url of the `PERMISSION_SCOPE` PIP. Their warnings name that setting and
ask for a base URL.

### Parts the agent cannot evaluate

The internal `/health` lists under `failures` each part of a tenant that the agent cannot evaluate, such as a PIP the
tenant does not declare, a PIP whose url gets no value, an isolated set or policy, or a set the legacy service never
evaluates. The rest of the tenant is served, and the part decides a check request as its kind does:

- A missing or unusable PIP gives a failed value, as a PIP whose call failed does. A rule whose condition depends
  on that failure denies the resource. If only the `defaultValue` of a HEADER or TOKEN PIP exceeds a
  [value limit](#the-limits-on-the-size-of-a-value), the failure applies only when the request needs the default.
- A set or a policy under `failures` has an unknown decision wherever its target lets it apply: a resource whose answer
  depends on it is denied, and one that the other parts decide whatever it gives is decided by them.

The internal reason starts with `PIP resolution failed`, followed, where it has names to give, by `:` and a
sorted list of the sources the denial may rest on: the PIPs whose call failed during the request, the sources that
failed before evaluation, such as `subject.entitledResources` when no entitlements URL is set and no call is made, and
every part under `failures` that a policy reads which may apply to the type and the operation of the resource, a policy
as `policy <id>` and a set as `set <id>`, as in `PIP resolution failed: policy p, subject.g`. A policy may apply where
its targets on the resource type and the operation allow it; what else they test, such as a role or an attribute, is not
weighed. A policy of another operation of the type counts too where one of those policies asks for that operation with
`subject allowed` or `subject denied`. A part that fails only on a request that needs a `defaultValue` over a value limit is left out of that list: the
source is named only where the request needed the default. A part marked `"filter": true`, such as a parameter of a customPredicate, is
read only by check/filter, and a check request neither depends on it nor names it in its reason. A filter request that
reaches its rule under targets that hold answers DENY. Where a target on the rule's path is unknown, the rule counts as
one whose condition is unknown, and the combining algorithms combine it with its siblings.

### Policy data the agent isolates or rejects

A `target`, `condition`, `combiningAlgorithm`, `effect`, `status`, `type`, or `ruleType` that is empty or holds only
characters up to U+0020 isolates its node: a field of a rule or a policy isolates the policy, and a field of a set
isolates the set. The node is a part the agent cannot evaluate ([Parts the agent cannot
evaluate](#parts-the-agent-cannot-evaluate)), and `/health` lists it with the reason `the <field> is blank`, after the
rule that holds it where a rule does, as in `isolated: rule "r1": the condition is blank`. Leave the field out instead
to get its default. Issue [#406](https://github.com/Netcracker/qubership-authz-agent/issues/406) asks for goldens of
legacy's answer.

A warning of the tree and a form of a rejected candidate in `/health` name the node by its path from the top-level set
down, as in `set "a" > set "b" > set "c" > set "d" > policy "p" > rule "r"`. A form of a comparison the agent cannot
translate, or of a PIP that a condition reads, names only the innermost set, the policy, and the rule, as in `set "d" >
policy "p" > rule "r" > rule_condition`; a form of a PIP declaration names the PIP, as in `pip "subject.g"`. An element
under `dropped` names it by the same path in its own notation, as in `policy set 0 "a": policy set "b": policy "p"`.
Nothing inside a set deeper than the limit ([The depth of policy sets](#the-depth-of-policy-sets)) is noted.

An entry under `failures` names only the ID of the node's own set, and of its policy or its PIP where it has one,
unquoted, as in `{"set": "b", "policy": "p", "reason": "isolated: ..."}`. The warning a load writes for such a part
names it the same way: `policy set b: policy p: isolated: ...`.

In all of these, an ID or a name longer than its limit ([Limits](#limits)) is cut and followed by `…`, after the closing
quote where the ID is quoted. A condition, a jsonPath, or an error that a reason or a form quotes keeps, where longer
than its limit, its start and its end, with ` … ` between them. The reason of a failure and the text of a form are cut
at their limit too. The `rejected` reason gives the number of forms and the first form, cut at its limit.
See `rejected.forms` for the full list.

## The tenant of a request

A check request is decided by the policies of one tenant: the tenant whose ID the `tenant_id` query parameter names,
else the one the `Tenant` header names, else the default tenant, `AUTHZ_DEFAULT_TENANT` resolved to its ID. A repeated
parameter or header has its last value, and an empty one counts as absent.

The token in `Authorization` limits the tenants a caller may name. An M2M token, as
[ADR-0092](../../docs/decisions/20261029-authz-agent-adr-0092-tokens-in-authorization.md) defines it, may name any
tenant. Any other token may name only the tenant of its `tenant-id` claim, or the default tenant when the token has no
such claim or an empty one; a claim that is not a string matches no tenant. A request that names another tenant is
answered 403 with an empty body. A request admitted without a token in `Authorization` may name any tenant.

A tenant with no published policies, such as an ID the policy source does not know, denies every item, for the
reason `no policies are published for tenant <id>` in the `debug` line: `check/resource` answers `false`, a bulk route
allows no id, and `check/filter` answers `DENY`. Until tenant-manager resolves the name of the default tenant, a request
that names no tenant, and a request whose token in `Authorization` is not an M2M token and has no non-empty `tenant-id`
claim, are answered 503, as described under `/ready` above.

A subject token whose `realm_access.roles` claim is a string, a number, a boolean, an object, or a list with a `null`, a
list, or an object among its elements denies every item, whatever the policies of the tenant allow, and the agent calls
no PIP for it (R18 and R19 of
[ADR-0095](../../docs/decisions/20261029-authz-agent-adr-0095-refuse-before-policy-evaluation.md), as #226 amends it):
`check/resource` answers `false`, a bulk route allows no id, and `check/filter` answers `DENY`.
Each item, and the filter, gets the reason `realm_access.roles of the subject token is a string, a number, a boolean, an object, or a
list with a null, a list, or an object element`, also in a tenant without published policies. A missing claim, or one
whose value is `null`, reads as a subject without roles. The subject token is the `Incoming-Token`, or the token in
`Authorization` when the request has no `Incoming-Token` or names an anonymous subject. The agent does not yet check the
roles of a token in `Authorization` that does not give the subject; ADR-0095 R2 refuses such a token, and one that
gives the subject, with 401 `TOKEN_ROLES_INVALID`, which #477 tracks.

## Which policies apply to a request

A policy whose target rules out a request cannot change its decision or cause the agent to read more data or call
another source. For example, adding a policy for documents that reads the permission scope leaves checks and filters
for users unchanged. In a bulk request that includes both users and documents, the documents can still require that
call. This assumes the tenant's shared declarations stay the same.

Only targets rule a policy out by the resource type or the operation: the target of the rule, of its policy, and of the
sets above them. A condition does not count. A rule with the target `true` and the condition
`resourceType == 'doc' AND resource.b == 'z'` can apply to a request for the type `user`, so for that request the agent
checks `resource.b` against the [limits on a value](#the-limits-on-the-size-of-a-value), and may call the sources that
the condition reads. To keep a rule out of requests for other types or operations, put the resource type and the
operation in a target.

When a target might apply, the agent checks the values its conditions may read. Reordering alternatives of an `OR`
does not let a request bypass a [value limit](#the-limits-on-the-size-of-a-value).

## Comparisons in conditions

The rules by which a condition compares two values are
[ADR-0083](../../docs/decisions/20261024-authz-agent-adr-0083-operands-as-java-values.md). The ones below change what a
policy author can write and what a client can receive.

### Case

`==`, `!=`, `IN`, `NOT IN`, `CONTAINS`, `NOT CONTAINS`, `CONTAINS ANY`, `NOT CONTAINS ANY`, `IS SUBSET`, and
`IS NOT SUBSET` compare two strings ignoring case: `"abc"` equals `"ABC"`, and `'x' IN resource.l` holds for
`l = ["X"]`. The same holds for an element of a list compared with a string.

Two lists, or two objects, compare exactly: a string inside keeps its case, a number inside equals only a number of the
same value, and the names of the members of an object keep their case. So `resource.l == resource.m` is false for `l =
["X"]` and `m = ["x"]`, and for `l = [5]` and `m = ["5"]`, and true for `l = [5]` and `m = [5.0]`. `==` and `!=`
compare the outer lists as sets: their order and repeats do not matter, while each element compares exactly, so a list
inside keeps its order and repeats: `[1, 2] == [2, 1, 1]` holds, and `[[1, 2]] == [[2, 1, 1]]` does not. A list or an
object that is an element of a list compares the same way where `IN`, `CONTAINS`, `CONTAINS ANY`, or `IS SUBSET`
compares it with another list or object.

`MATCH` and `NOT MATCH` are the only tests of a string with case. A pattern compares a string exactly only when it
holds none of `*`, `?`, `.`, and the pair `()`, which match more than themselves, and none of `(`, `)`, `[`, `]`, `{`,
`}`, `+`, `^`, `$`, `|`, and `\`, which keep their meaning in a regular expression.

The regular expression a pattern stands for follows the RE2 syntax of the Go `regexp` package, not that of Java. A
pattern that this syntax refuses, such as `a)|(b` or the backreference `(a)\1`, leaves its policy out of
the evaluation: the decision of the policy, or of the set whose target holds the pattern, is unknown under its target,
and the tenant's other policies are evaluated as usual. A set of simplified policies with such a pattern in a condition
is a part the agent cannot evaluate as a whole ([Parts the agent cannot evaluate](#parts-the-agent-cannot-evaluate)).
The tenant then counts as `failing`. The internal `/health` lists the isolated node under both `dropped` and `failures`.

An operand written `subject.<name>` reads the subject: a built-in attribute such as `subject.roles`, a key such as
`subject.permissionScope.region`, or a PIP of that name. An operand that is none of these, such as `subject.roles[0]`,
`subject.x-y`, or `subject.a.`, leaves its policy, the set whose target holds it, or its set of simplified policies out
of the evaluation in the same way. In both `dropped` and `failures` the reason starts with `isolated:` followed by the
rule name if the operand occurs in a rule, as in `isolated: rule "r1": operand subject.roles[0] names no subject
attribute, subject.permissionScope.<key>, or PIP`. To read the resource, write `resource.subject.roles[0]`. To check
a role, write `subject.roles CONTAINS 'admin'`. The admin refuses an invalid operand on upload. A `MATCH` pattern
written `subject.x-y` is the text of the pattern.

A comparison with `subject.isM2M`, such as `subject.isM2M == true`, is never true. The condition `subject.isM2M` alone
tests whether the token is M2M. The internal `/health` lists each such comparison under the tenant's `warnings`. The
load that finds it logs it once, and a later load logs it again only where a policy or a rule with no ID is inserted
before it.

A comparison with `subject.permissionScope.<key>` reads a value only inside a set with `iterate` over the permission
scope, and the target of that set is outside it. Outside, the comparison is false in a target, and the rest of the
target keeps its value: a rule with the target `subject.permissionScope.region CONTAINS 'r1' OR resource.a == 'x'`
applies where `resource.a` is `x`. In a condition it fails, as a comparison with a PIP whose call failed does.

A `null` in a list that a PIP returns fails `IN` and `NOT IN` with that list on the right, and `CONTAINS` and `NOT
CONTAINS` with it on the left. It fails `CONTAINS ANY` and `NOT CONTAINS ANY` with it on the left, unless the list on
the right holds a `null` too. The list `[null]` that a GENERAL or FILTERED PIP returns fails `CONTAINS ANY` on the left
whatever the right holds. A longer list of `null` alone, and one of any length in a claim, is read as the value `null`
and not as a list. A rule whose condition depends on such a comparison denies the resource, and check/filter answers
DENY. Return the list without the `null`. The two paragraphs below name the operands that make the comparison false
whatever the other list holds: a PIP with several values that is read as one value, and the word `null`.

A PIP that returns several different values, such as the header `v,w`, equals no single value. `==`, `!=`, `<`, `<=`,
`>`, `>=`, `IS NULL`, and `IS NOT NULL` over it are false. So are `IN`, `NOT IN`, `MATCH`, and `NOT MATCH` with it on
the left, and `CONTAINS` and `NOT CONTAINS` with it on the right. The rest of the condition or of the target keeps its
value, also when the other operand failed. To test such a PIP, use an operator that reads a list, such as
`subject.p CONTAINS 'v'`. A value that the PIP repeats, as in `v,v`, is that one value.

The word `null` in a comparison reads the attribute of the resource named `null`. Where the resource has no such
attribute, or it is `null` or `[]`, `resource.x == null` and `resource.x != null` are both false. To test for a missing
value, write `resource.x IS NULL` or `resource.x IS NOT NULL`. On the right of `MATCH` and `NOT MATCH`, `null` is the
text of the pattern.

A rule with no `effect` counts as `NOT_APPLICABLE`: it neither permits nor denies, so under `PERMIT_UNLESS_DENY` the
resource it was written to deny is allowed. The internal `/health` lists each such rule under the tenant's `warnings`.
The load that finds it logs it once, and a later load logs it again only where a policy or a rule with no ID is
inserted before it.

### A DENY rule that empties a list

A `DENY` rule without a predicate, such as `rsqlPredicate`, can make `check/filter` answer `DENY`, so that the
application shows an empty list. This happens where the target or the condition of the rule reads an attribute of the
resource, or holds `subject allowed` or `subject denied`: the agent knows that the rule may deny some rows, and not
which. The load that finds such a rule writes a warning:

```text
policies: tenant default: set "s" > policy "p" > rule "r": the DENY rule depends on the resource and has no predicate, so check/filter can answer DENY because of it
```

To keep the other rows in the list, give the rule a predicate that selects the rows it denies. A predicate removes the
warning but does not keep the rows in two cases:

- The target of a policy or a set above the rule reads an attribute of the resource. Move that comparison to the target
  of the rule.
- The condition of the rule holds `subject allowed` or `subject denied`, and the decision it asks for depends on the
  resource. Write the comparisons with the resource that decide it into the condition instead.

The agent warns where a policy or a set above the rule is `PERMIT_UNLESS_DENY`, which allows every row that nothing
denies, or is `DENY_OVERRIDES` and holds something else that can allow rows. It evaluates no condition for this, so the
rule may leave the answer as it is for some subjects, or for all. The warning changes no decision. The internal
`/health` lists each such rule under the tenant's `warnings`. The load that finds it logs it once, and a later load logs
it again only where a policy or a rule with no ID is inserted before it.

## Limits

The agent bounds what one request, one source call, and one pull may cost, and what it writes about them. Of the limits
in the tables, only the wait for a source has a setting, `AUTHZ_PIP_TIMEOUT`. The limits fall into groups by what they
protect. The bodies, the limits on a value, and the memory of the answers bound the memory one decision request takes.
The other limits bound the time of a decision, the shape of what the agent reads, the pull, and the text it writes.

**A request.** The body bounds the memory of the decoded request: a body of many small objects takes up to about 60
times its size once decoded. The agent checks the values of all items in a bulk request before deciding any item.
It builds the records for those decisions a few items at a time. The index of a list that a condition compares stays
for the whole request, so a list that several items compare is indexed once. The answer of a comparison stays as long,
except for a comparison with a value of a pass of `iterate` in a bulk request: the answer for a value of the resource
stays until the operations on that resource are decided, and the answer for the operation or the type is not kept.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Body of a request to either port on the wire, and the body of a public check route other than `check/filter` after each decompression step | 4 MiB | 413 before JSON parsing | `components/authz-agent.maxRequestBody` |
| Codings `Content-Encoding` lists for a public check route that reads the body. The agent decodes `gzip`, `deflate` and `br`, listed in the order they were applied; `identity` is accepted and does not count | 2 | 400, also for a coding the agent does not decode, and for a body a coding cannot be undone from. Other routes ignore the header | `components/authz-agent/internal/server.maxContentCodings` |
| UTF-8 bytes of each dialect of the answer to a filter, and of the compact JSON of `customFilterCondition` | 1 MiB | `check/filter` answers `DENY` for the whole filter, counted under `authz_agent_filters_refused_total`: [The size of a filter](#the-size-of-a-filter) | `internal/regogen.maxFilterBytes` |
| Decisions one check request asks for | 1000 | 400: [The limit on the items of a request](#the-limit-on-the-items-of-a-request) | `components/authz-agent/internal/legacy.maxItems` |
| Bytes of the ids of a `bulk/operations` request, each id in UTF-8 counted once for each operation of its item or entry | 1 MiB | 400 before any item is decided: [The limit on the items of a request](#the-limit-on-the-items-of-a-request) | `components/authz-agent/internal/legacy.maxOperationIDBytes` |
| Items of one request the agent decides at a time | 4 | Further items wait: [How long a request waits for a PIP](#how-long-a-request-waits-for-a-pip) | `components/authz-agent/internal/snapshot.defaultBulkWorkers` |

**A value a condition reads.** The three limits bound the record the agent builds of each value it compares, wherever
the value comes from: the request body, a token claim, a header, the roles of the token, the permissions of the
MAPPING tables, the answer of a PIP or of the entitlements service, or one pass of the permission scope.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Elements of one value, counted at every level of nesting; bytes of each string, member key, and number in it; bytes of all of them | 10000; 65536 bytes; 1 MiB | 400 for a value the request carries; the source fails for a value a source gives, counted under `authz_agent_pip_answers_refused_total` with the reason `too_big_value`: [The limits on the size of a value](#the-limits-on-the-size-of-a-value) | `internal/regogen.maxValueElements`, `internal/regogen.maxTextBytes`, `internal/regogen.maxValueText` |

**The answers of the sources.** A source is a PIP, the entitlements service, or the permission scope service. The
body of a response bounds one answer, and the memory of one request bounds how many answers and records it keeps.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Body of a response of a source | 2 MiB | The source fails, with the outcome `too_big` | `internal/regobuiltins.maxResponseBody` |
| Memory of the answers one decision request keeps, and of the records the agent derives from them, the passes of the permission scope included | 128 MiB | The source whose answer or record would take the sum past the limit fails for this request, with the outcome `too_big` or the refusal `too_big_record`; what was kept before it stands: [The memory of the answers of a request](#the-memory-of-the-answers-of-a-request) | `internal/regobuiltins.maxRequestDecoded` |
| Policies of one answer of the permission scope, each one pass of every iterate. The body of 2 MiB comes first where the policies take over about 200 bytes each | 10000 | The permission scope fails, with the outcome `too_big`, so an iterate over it fails, and the agent writes a warning | `internal/regogen.maxScopePasses` |
| Wait for one call of a source | 2 s | The source fails; `AUTHZ_PIP_TIMEOUT` sets the wait, 1 second or more: [How long a request waits for a PIP](#how-long-a-request-waits-for-a-pip) | `internal/regobuiltins.DefaultTimeout` |
| Redirects one call follows: of a source, the policy source, or tenant-manager | 5 | The call fails with `more than <n> redirects`, `<n>` being this limit: [Status codes and redirects of a PIP](#status-codes-and-redirects-of-a-pip) | `internal/httpclient.MaxRedirects` |

**The work of evaluating.** These limits bound the time of a decision, not its memory.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Steps of looking a value up among the elements of a list on the left of `IS SUBSET` or `IS NOT SUBSET` whose right side can change while the list stays the same | 16 | 400 for a value the request carries; the source fails for a value a source gives, counted under `authz_agent_pip_answers_refused_total` with the reason `index`: [The limit on looking up spellings of one number](#the-limit-on-looking-up-spellings-of-one-number) | `internal/regogen.maxLookup` |
| Work of one jsonPath selection over the resource: a multiple of the weight of the resource, one for each value plus the length of each string, member key, and number, and an amount added to it | 4; 4096 | The path reads as a failed source, so a resource whose decision depends on it is denied with a reason that starts with `PIP resolution failed`. A PIP whose `requestAttributes` read it is not called | `internal/jsonpath.budgetFactor`, `internal/jsonpath.budgetFloor` |

**The shape of what the agent reads.** These limits refuse a document nested too deep to be a real one.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Levels of nested lists and objects in a JSON value: the entire body of a check request, the answer of a source, or the groups of the `rsqlPredicate` or `mongodbPredicate` of a rule | 10000 | 400 with the message that lists the rules of a readable body, for a request; the source fails, with the outcome `body`, for an answer; a predicate is refused as one that does not parse | `internal/jsonvalue.MaxDepth` |
| Levels of nested policy sets, a top-level set being at level 1 | 8 | The tenant is rejected whole: [The depth of policy sets](#the-depth-of-policy-sets) | `internal/policyir.MaxSetDepth` |

**The pull, the default tenant, and the stop.** These limits bound the work outside a decision request.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| Body of one response of the policy source, `policySets` or `pips` | 32 MiB | The pull fails, and every tenant keeps its snapshot: [The size of a policy source response](#the-size-of-a-policy-source-response) | `components/authz-agent/internal/pull.maxSourceBody` |
| Wait for one response of the policy source | 30 s | The pull fails, and every tenant keeps its snapshot | `components/authz-agent/internal/pull.DefaultHTTPTimeout` |
| Time a stopping agent waits for the requests in flight, on both ports together | 10 s | The connection of a request still running is closed without an answer: [How long a request waits for a PIP](#how-long-a-request-waits-for-a-pip) | `components/authz-agent.shutdownTimeout` |
| Wait for one lookup of `AUTHZ_DEFAULT_TENANT` in tenant-manager | 10 s | The lookup fails and is retried, and `/ready` answers 503 until one succeeds | `components/authz-agent.defaultTenantLookupTimeout` |
| 200 answer of tenant-manager to the lookup of `AUTHZ_DEFAULT_TENANT` | 4096 bytes | A longer 200 answer is not a tenant ID, and `/ready` answers 503 until a lookup succeeds | `components/authz-agent/internal/tenantmanager.maxAnswer` |
| Tenant ID that tenant-manager answers to the lookup of `AUTHZ_DEFAULT_TENANT` | 128 bytes | The answer is not a tenant ID, and `/ready` answers 503 until a lookup succeeds | `components/authz-agent/internal/tenantmanager.maxIDLength` |

**Text the agent cuts, and warnings it limits.** These limits bound what a response, a reason, or the log quotes, and
how often the agent warns. Nothing fails over them.

| Limit | Value | Over the limit | Constant |
| --- | --- | --- | --- |
| A condition, a jsonPath, or an error that a reason or a form quotes, and a reason in the `debug` line of a decision | 512 bytes | The start and the end are kept, with ` … ` between them | `internal/policyir.maxExcerpt` |
| The reason of a failure or the text of a form | 4096 bytes | The start and end remain, with ` … ` between them | `internal/policyir.MaxText` |
| An ID or a name in `/health` or in a warning of a load | 64 bytes | The rest is left out, and `…` follows. Where a failure names a MAPPING PIP or a key of its table, ` (sha256 ` and the first 8 hex digits of the SHA-256 of the whole name or key follow, more digits where two faults would still read the same, so two of them the cut makes equal stay apart | `internal/policyir.maxQuoted` |
| Body of a policy source answer other than 2xx that the error of the pull quotes | 256 bytes | The rest is left out, and `and more` follows the quote | `components/authz-agent/internal/pull.maxErrorBody` |
| A url in a warning of a PIP, or the origin of a redirect in a warning or an error | 256 bytes | The rest is left out, and `...` follows the url | `internal/httpclient.MaxURLText` |
| Spellings of equal elements that the 400 of a lookup names | 4 | The others are counted, as in `and 12 more` | `internal/regogen.maxNamedElements` |
| Bytes of each spelling that the 400 of a lookup quotes | 40 bytes | The start and end remain, with `…` between them | `internal/regogen.maxElementText` |
| PIPs whose failures the agent warns of, and the warnings it writes once, counted together: of followed redirects, refused urls, and refused `requestAttributes` | 1024 each | A new PIP or a new warning writes no line; the counters still count | `internal/regobuiltins.maxWarned` |
| Distinct reasons of denials that the `debug` line of one request quotes | 4 | The others are counted, as in `and 2 more` | `components/authz-agent/internal/server.maxLoggedReasons` |
| Time between two warnings of one PIP that fails the same way | 60 s | The warning waits for the first call after the interval | `internal/regobuiltins.recordInterval` |
| Time between two warnings of one tenant about a filter over its size limit | 60 s | The warning waits for the first such filter after the interval; the counter still counts | `components/authz-agent/internal/snapshot.filterWarnInterval` |
| Ways of failing of one PIP that get an interval of their own | 8 | The further ways share one interval | `internal/regobuiltins.maxWays` |
| Ways a failing lookup of `AUTHZ_DEFAULT_TENANT` is warned of | 16 | A new way of failing logs at `debug` instead of a warning | `components/authz-agent.maxWarnedStates` |

A value with two or more limits lists them in the order of their constants, separated by `;`.

A size in MiB is 1048576 bytes. The length of a condition, of a jsonPath, and of a policy, and the number of tenants,
sets, policies, and PIPs, and the number of source calls one request makes are not limited, other than by the size of a
policy source response.

Two kinds of limit stay outside the tables. The request line and the headers of a request to either port fit in 10240
bytes, the default of the server library, which `HTTP_BUFFER_HEADER_MAX_SIZE` changes; a longer header is answered 431.
The calls to the trusted providers wait `AUTHZ_JWKS_HTTP_TIMEOUT` and make `AUTHZ_JWKS_HTTP_RETRIES` attempts
([Configuration](#configuration)); their other limits, and those of the call for the M2M token, are not listed here.

### The size of a policy source response

An answer of `/access/v3/config/policySets` or `/access/v3/config/pips` over 32 MiB (33554432 bytes) fails the pull. No
setting raises the limit, and the error says so, with `<document>` either `policySets` or `pips`:

```text
fetch <document>: <url>: the response body exceeds 32 MiB (33554432 bytes), the limit of one policy source response. The limit bounds the memory one pull holds for one document, and no setting raises it. Report to the maintainers of the agent that the <document> of all tenants together exceed it
```

### The depth of policy sets

A tenant whose policy sets nest more than 8 levels deep, a top-level set being at level 1, is rejected whole, for
check/resource and check/filter alike: it keeps its previous snapshot, or is not ready if it has none, and `/health`
names the first set at level 9 with the form `nested-sets` and the text `a set at depth 9, deeper than 8`. The
legacy service evaluates sets at any depth; flatten such a tenant's sets to 8 levels or fewer.

### The limit on looking up spellings of one number

The limit applies to a list on the left of `IS SUBSET` or `IS NOT SUBSET` when the value on the right can change while
the list stays the same. Three things change: the item of a bulk request, with its resource, its resource type, and the
answers of the PIPs whose calls send the resource; the operation; and the pass of the permission scope. The condition
decides this, so a request for one resource and one operation has the limit too.

A list is over the limit when so many of its elements can equal one value that looking the value up among them would
take more than 16 steps. Such elements are the numbers `"1"`, `"1.0"`, and `"01"` written as strings, a list and the
string that spells it, such as `["a"]` and `"[a]"`, lists whose strings differ only in case, such as `["a"]` and
`["A"]`, which the string `"[a]"` equals, or lists of one object whose members come in other orders. Sixteen such
elements equal to one number reach the limit, whether they are all strings or one of them is the number itself. A
repeated element counts once, and so do two strings that differ only in case, such as `"0e1"` and `"0E1"`.

The source of the list decides the answer:

| List on the left | Value on the right | Over the limit |
| --- | --- | --- |
| A token claim or a header, read through a TOKEN PIP, a HEADER PIP, or a built-in subject attribute | A value that changes with the item, the operation, or the pass | 400 |
| A value of the resource | The operation or a pass | 400 |
| A pass of the permission scope | A value that changes with the item, or the operation | The permission scope fails for the request |
| The answer of a PIP whose call sends the resource | The operation or a pass | The PIP fails for the resources that this answer belongs to |
| A permission of the MAPPING tables, an entitlement, or the answer of another GENERAL or FILTERED PIP | A value that changes with the item, the operation, or the pass | The source fails for the resources whose policies make this comparison |

A list has no such limit against a literal, against a value that changes only together with it, such as another value of
the same resource, on the right of `IS SUBSET`, and under any other operator.

The 400 answers `check/resource` in each version and bulk form, where it refuses the whole request, and `check/filter`,
where a condition can compare a token claim or a header with the resource, the operation, the resource type, or a pass.
The agent logs it at `debug`, as it does a malformed body. The `message` names the operand and up to four of the
spellings that compare equal, each once and cut to 40 bytes, then the count of the other spellings, as in
`the value of subject.t, whose elements "1", "1.0", "01", "1e0", and 12 more compare equal to one value:`, and goes on
with:

```text
a list holds too many elements that are equal and written differently, such as the numbers "1", "1.0", and "01" written as strings, or a list and the string that spells it, such as ["a"] and "[a]", so looking a value up among its elements would take more than 16 steps; the limit keeps the cost of a request linear in its size, and writing equal elements the same way, such as "1" everywhere, stays below it
```

A list whose equal elements are written the same way stays far below the limit.

A source that fails over the limit reads as a call that failed: a resource whose decision depends on it is denied with
a reason that starts with `PIP resolution failed`, and the other resources of a bulk request are decided as usual.

### The limits on the size of a value

A value that a condition reads holds at most 10000 elements: the elements of its lists and the members of its objects,
counted at every level of nesting, so `[{"k": [1, 2]}]` holds four. Each string, member key, and number in it is at
most 64 KiB long, and all of them together at most 1 MiB, counted in bytes. A list of 10000 UUIDs uses about 360 KB
of the 1 MiB. Comparing values can take much more memory than their text. With every index in use, a list of 10000
distinct numeric strings such as `"0.0"` through `"9999.0"` kept about 6 MiB in a measurement of one record, its Rego
value, and its indexes. Each value a condition reads can cost that much. The same limits apply to the roles of the token when a
simplified policy names a role and when a condition reads `subject.roles`.

A value the request carries over any of the limits, in the body, a token claim, or a header, fails the request with 400,
as a malformed body does, and one such item refuses a whole bulk request.
The `message` of the response names the operand, as in:

```text
the value of resource.b holds more than 10000 elements, counting the elements of nested lists and the members of objects; the limit bounds the memory that comparing a value takes
```

or, for a string, a member key, or a number of more than 64 KiB:

```text
the value of resource.b holds a string, a member key, or a number of more than 65536 bytes; the limit bounds the memory that comparing a value takes
```

or, for more than 1 MiB of strings, member keys, and numbers in all:

```text
the value of resource.b holds more than 1 MiB (1048576 bytes) of strings, member keys, and numbers in all, counting those of nested lists and objects; the limit bounds the memory that comparing a value takes
```

For an oversized value in a bulk item, the message starts with its zero-based position, such as `bulk item 1:`
followed by a space.
All operations of one item have the same position. A value shared by the whole request, such as the `type` of a v2
`bulk/operations` body, has no item number.

A value a source gives over a limit does not fail the request: the condition reads its source as failed, as it does a
value too big to look up
([The limit on looking up spellings of one number](#the-limit-on-looking-up-spellings-of-one-number)). The refusal
counts under `authz_agent_pip_answers_refused_total` with the reason `too_big_value`, and writes a warning that names
the limit.

The agent checks the `defaultValue` of a HEADER or TOKEN PIP at load. If it exceeds a size or lookup limit, the
internal `/health` lists the fault, also where only a mapping key that `${subject.permissions}` in `requestAttributes`
reads uses the PIP. A default over a size limit fails the source whenever the request uses that default, and a PIP
whose `requestAttributes` read it is not called. If the default exceeds just the lookup limit, only items that need the lookup see a failure. For example,
a bulk operation that checks only `IS NOT NULL` can still use the default when another operation compares it by
`IS SUBSET`. An explicit header or claim within the limits still works. The fault names the limit. To restore the
fallback, shorten the default in the declaration, or, over the lookup limit, write its equal elements the same way.

### The size of a filter

`check/filter` allows up to 1 MiB of UTF-8 text for each dialect of the combined filter, with the values of its
placeholders in place. Two dialects can each use the full 1 MiB. The same limit applies separately to the compact JSON
of `customFilterCondition`. If any one limit is exceeded, the result is `DENY` for the whole
filter. The agent never returns a truncated condition. The response is the one a policy's `DENY` gives. For the
operator, `authz_agent_filters_refused_total` counts such answers by `tenant`, the `debug` line of the request carries
the reason, and a warning names the tenant and the limit, at most once per interval ([Limits](#limits)):

```text
policies: tenant default: check/filter answers DENY in place of the rows the policies allow: the filter text exceeds 1 MiB (1048576 bytes); the limit bounds the memory of the answer, so shorten the predicates of the tenant's policies, or make the claims and PIPs they read hold fewer or shorter values; authz_agent_filters_refused_total counts such answers
```

A predicate that the answer leaves out, such as one beside a rule that allows every row, does not count.

### The memory of the answers of a request

The agent estimates the memory an answer will occupy before decoding it. The estimate includes the body text,
decoded strings and numbers, the objects and their members, and the lists and their elements. It reserves space for
unused list capacity too. A single response within the 2 MiB body limit can exceed the 128 MiB memory budget,
particularly a list of many small objects. The agent counts equal bodies once, even during decoding. A body that
the budget refuses costs nothing. A body that fails to decode counts only its text.

The call whose body takes the sum past 128 MiB fails its source for this decision request, with the outcome `too_big`,
and the answers kept before it stand. Of several calls made at once, the one that fails is the one that reserves its
estimate when too little of the limit is left, which depends on when each call ends reading its body, not on the order
in which the bodies arrive. While a body is decoded it counts its whole estimate, so a call of a different body read in
that time can fail where it would fit once the decoding fails.

The records the agent derives from the answers count too, once for each answer and way of reading it, however many items
of a bulk request read it; items that build one record at the same time decide once whether it fits. A record that would
take the sum past the limit fails its source for each item that reads it, counts under
`authz_agent_pip_answers_refused_total` with the reason `too_big_record` once for each call whose answer it is, and
writes a warning. The record of a call that failed holds no value and takes none of the limit.

The records of the passes of the permission scope count once for the request, however many items of a bulk request read
them.
Where they do not fit, the permission scope fails for the request, so an iterate over it fails, and the refusal counts
under `too_big_record` with the PIP `subject.permissionScope`.

### The limit on the items of a request

A check request asks for at most 1000 decisions: one for each element of a `check/resource/bulk` body, or one for each
operation of every item or entry of a `bulk/operations` body. The agent answers a request over the limit with 400 before
it decides any item, and its `message` reads:

```text
The request asks for more than 1000 decisions: one for each element of a check/resource/bulk body, or one for each operation of every item or entry of a bulk/operations body. The limit bounds the memory and the time one request takes; split the request into requests of at most 1000 decisions.
```

A `bulk/operations` answer repeats the `id` of an item for each of its operations that is allowed. The agent therefore
counts the UTF-8 bytes of each `id` once for each operation of its item or entry, and answers a request whose sum is over
1 MiB (1048576 bytes) with 400 before it decides any item. Its `message` reads:

```text
The ids of the request take more than 1048576 bytes when each id is counted once for each operation of its item or entry, and the answer repeats an id for each operation it allows. Shorten the ids, or split the request.
```

## Trusting a private CA

The agent trusts the PEM certificates in `.crt`, `.cer`, and `.pem` files under `/tmp/cert` in its container, in
addition to the public CAs of its image, for every HTTPS server it calls, such as the identity provider, the policy
source, and the PIPs. The
[entrypoint](https://github.com/Netcracker/qubership-core-base-images/blob/ba89b2d078bc9ba12b2953a9d7bd14aaa997ecad/images/entrypoint.sh#L62-L75)
of the base image, `qubership-core-base`, adds those certificates to the system trust store before it starts the agent
([ADR-0106](../../docs/decisions/20261123-authz-agent-adr-0106-trust-a-private-ca-through-the-system-roots.md)).

A key whose name has none of those three suffixes adds nothing. A file with one of those suffixes that holds no PEM
certificate, such as a certificate in DER, is skipped and adds nothing; the entrypoint logs
`Error process certificates file <path>: invalid certificates file data format.` and starts the agent without it.
Neither the image nor the chart sets `SSL_CERT_FILE` or `SSL_CERT_DIR` (ADR-0106 R5).

On Kubernetes, the chart mounts at `/tmp/cert` the Secret that the value
[`SSL_SECRET`](../../helm-templates/authz-agent/values.yaml) names (ADR-0106 R4). The platform's deployer adds the CAs
of the environment to the Secret `defaultsslcertificate` and sets that value to it, unless the environment names another
Secret. The deployer also passes the MD5 of the certificates in that Secret in `CERTIFICATE_BUNDLE_MD5SUM`, and an
upgrade of the agent that passes a new MD5 recreates its Pods so they trust the new certificates (ADR-0106 R7). A Helm
install without the deployer leaves `SSL_SECRET` empty. To give such an install a private CA:

1. Create a Secret in the agent's namespace that holds the CA certificate in PEM under a key ending in `.crt`, `.cer`,
   or `.pem`:

   ```bash
   kubectl create secret generic corporate-ca --from-file=corporate-ca.crt
   ```

2. Set `SSL_SECRET` to the name of that Secret, `corporate-ca` here.
3. After you add, replace, or remove a certificate in the Secret, recreate the Pod, for example with
   `kubectl rollout restart deployment/authz-agent`. A restart of the container in a running Pod can leave a removed
   certificate trusted: the base image's entrypoint never deletes the copies it writes into the `emptyDir` volume, and a
   restart keeps that volume.

A value of `SSL_SECRET` that names no Secret in the agent's namespace keeps the Pod in `ContainerCreating` with the
event `MountVolume.SetUp failed for volume "ssl-secret" : secret "<name>" not found`.

## Stopping the agent

A stop takes up to `SIGTERM_EXIT_DELAY` seconds, 10 by default, plus 10 seconds, so its grace period has to be longer
than that. The 30 seconds Kubernetes gives a Pod by default are enough. When the grace period runs out first, the
container gets `SIGKILL` and exits with code 137, while the entrypoint is still waiting or the agent is still finishing
requests.

On `SIGTERM`, the entrypoint of the base image waits `SIGTERM_EXIT_DELAY` seconds before it passes the signal on, which
gives a Kubernetes Service time to stop sending requests to the Pod. The agent then takes up to 10 seconds to finish the
requests in flight. Where nothing has to stop routing requests to the agent first, as on the SVT Compose stand, set
`SIGTERM_EXIT_DELAY` to `0` in the container's environment. The chart does not set `SIGTERM_EXIT_DELAY`, so a Pod waits
the default 10 seconds.

## Running it

On a kind cluster:

```bash
make e2e           # cluster, images, test stand, charts, runtime suite
make parity        # the parity replay in its own namespace
```

Both suites gate the service in CI: the runtime suite in `Kind end-to-end`, the
parity replay in `Parity on kind`.
