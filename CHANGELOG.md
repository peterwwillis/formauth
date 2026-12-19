# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the version tracks
the **wire contract**, not the implementation: a new option or header is a
minor release, and any change to a status code, path default, cookie format or
environment default is a major release.

## [0.4.0]

One response header is removed. No status code, path, cookie format or
environment default changes.

### Changed
- **No `Server` header.** Every response used to carry
  `Server: formauth/1.0 Python/3.12.x`: the handler's `server_version` plus
  Python's `sys_version`. That told a stranger the implementation language,
  the runtime version (enough to match known CVEs against it) and the gate's
  own contract version, and helped no legitimate visitor. Responses now omit
  the header completely; `Date` stays. A contract test fails if it returns.

## [0.3.0]

One setting is added. Nothing that exists changes meaning, no default moves,
and a deployment that does not mount a tokens file behaves exactly as 0.2.0 did.

### Added
- **Scoped bearer tokens for programs** (`FORMAUTH_TOKENS` /
  `tokens_path`, default `/run/formauth/tokens`). Every other way into the gate
today needs the human password: a browser can log in, and a program cannot, so
  `git`, a build runner or a script has no way to fetch a repository or call a
  gated API. A token file gives each program its own key, sent as
  `Authorization: Bearer <key>`.

  A token is not a cookie with a different name. Each entry carries the hosts it
  may be used on (hostname globs, case-insensitive, ports ignored) and the path
  regexes it may reach (matched with `re.search` against the canonical path,
  query removed), enforced together; both are optional individually, and an
  entry that restricts neither is refused at load unless it says
  `unrestricted = true`. A path containing a `.` or `..` segment is refused
  before any scope is consulted, because the service behind the gate may resolve
  it into a path the key was never granted.

  The file is re-read when its content changes, exactly like the htpasswd store,
  so adding or revoking a key needs no restart; any error in it fails closed with
  one log line and no tokens accepted. The cookie is still tried first, so a
  logged-in browser never depends on this file. Unknown, malformed and
  out-of-scope keys get the ordinary `401` login page, while the log records the
  supplied name when there is one and the reason; refusals count against the
  same per-address lockout as failed logins, and a locked-out address is refused
  even when it later presents the right key.

## [0.2.0]

Two settings are added and two behaviours the proxy can see are changed. This is
a pre-1.0 minor release, so the version does not move to 1.0; the changes below
are called out because the wire contract moved and because one existing setting
changed meaning. No proxy configuration change is needed for either.

### Added
- **`cookie_name`** (`FORMAUTH_COOKIE_NAME`, default `formauth`). The session
  cookie name is now configuration. With `cookie_domain` set, every host in the
  zone can overwrite the cookie, so a second application there that reuses the
  name forces every visitor to log in again; renaming avoids the collision. A
  value a browser would refuse is caught at startup.
- **Per-username rate limiting.** A new counter throttles one username after
  `max_failures` failures for `user_lockout` seconds (default `60`), from any
  address, while a separate address-wide counter locks a client address out for
  `lockout` seconds after `max_ip_failures` failures (default `50`) across all
  usernames. One person mistyping behind an office NAT no longer locks out the
  whole household; a spray from one address (or an IPv6 `/64`) still hits a
  threshold per address, and the address counter is high enough that it takes a
  spray rather than a typo. Both counters are bounded by `max_tracked_ips`, and
  a success clears both for that address/username pair.
- **HTTP/1.1.** `protocol_version` is set, so the proxy can keep a connection
  open between gated requests instead of a new TCP connection per request.
  Every response already carried `Content-Length`; a request whose body the gate
  does not read is now answered with `Connection: close` rather than being kept
  alive with unread bytes in the socket.

### Changed
- **Request paths are canonicalised before matching.** Duplicate slashes are
  collapsed and a trailing slash is dropped, so `/_auth/login/` and
  `/_auth//login` reach the login route instead of answering `404`. Matching
  stays **case-sensitive**, because the proxy's route matching is. Configured
  paths are stored in the same spelling (`login_path = "/_auth/login/"` is the
  same setting), and two paths that canonicalise to the same value are refused
  at startup. Wire-visible for exactly those requests: a `404` becomes the
  route's normal status.
- **`max_failures` now counts per username, not per client address.** The
  address-wide threshold is the new `max_ip_failures` (`50`). The `429` for
  five failures therefore carries a `Retry-After` around `user_lockout` (`60`s)
  instead of `lockout` (`900`s); the long lockout is earned by an address-wide
  spray.
- **The htpasswd file is validated at load.** A line in a format bcrypt cannot
  check (`$apr1$`, `{SHA}`, crypt) or with a cost factor outside `04`-`14` is
  refused with one log line naming the user and the line number, never the
  hash. It used to look exactly like a wrong password forever. The cost ceiling
  exists because the cost is read from the file: an absurd value blocked a
  request thread for minutes per attempt.
- **`main()` no longer assumes it owns the process.** Signal handlers are
  installed only on the main thread; embedding it in a test or supervisor gets
  one log line and serves instead of raising `ValueError`.

### Fixed
- The `503` busy response still announced itself as `HTTP/1.0` after the
  handler moved to HTTP/1.1.

### Notes
- bcrypt only looks at the first 72 bytes of a password. That was always true;
  it is now documented in `docs/DEPLOYMENT.md` instead of listed as a silent
  surprise.
- The rate limiter is per process. A restart clears lockouts and N replicas
  allow N times the attempts. `docs/DEPLOYMENT.md` now states that a single node
  is the supported shape and replication is not.

## [0.1.0]

First release: the extraction itself. Every path, bar the additions below,
behaves byte-for-byte as the implementation it replaces.

### Added
- **Config file support.** `--config PATH` or `FORMAUTH_CONFIG` names a TOML
  file whose keys are the `Config` field names. Precedence is defaults < file <
  environment. Unknown keys are refused rather than ignored, and every value is
  type-checked and range-checked before the server starts.
- **Chunked login bodies.** A form POST framed with `Transfer-Encoding: chunked`
  is now parsed (bounded by the same 8192-byte limit) instead of being refused
  for having no `Content-Length`, so a hop that re-chunks the body no longer
  makes login impossible. Framings that cannot be parsed are still refused.
- **`max_connections` (default `1024`).** Concurrent requests are capped: past
  the cap the gate answers `503` with `Retry-After` instead of starting another
  thread, so a burst of slow clients cannot exhaust the process.
- **`bind` (default `127.0.0.1`).** The listen address is configuration, not a
  hard-coded wildcard. The package defaults to loopback so a gate is never on a
  network by accident; the image states `0.0.0.0` explicitly because a container
  needs it, and the isolation comes from how the port is published. `::`
  listens dual-stack and IPv4-mapped peers (`::ffff:a.b.c.d`) are normalised
  before any trusted-proxy decision.
- **Configurable paths.** `check_path`, `login_path`, `logout_path`,
  `health_path`, plus `login_aliases` / `logout_aliases`. The login form's
  `action` is rendered from `login_path`, so the page cannot post somewhere the
  route table does not cover. `docs/CONFIGURATION.md` documents each path next
  to the proxy setting it must agree with, and the end-to-end harness runs the
  whole suite twice: once with the defaults, once with the gate mounted under
  `/gate`.
- `FORMAUTH_TRUSTED_PROXIES` / `trusted_proxies`: forwarded headers are believed
  only from a trusted peer. Accepts CIDRs and the keywords `loopback`,
  `private`, `none`; **the default is `loopback` only**, so a header is a
  privilege granted explicitly. An `X-Forwarded-For` value that is not a valid
  address falls back to the socket peer, so it can neither bypass the rate
  limiter nor inject a log line. The header is read right-to-left — hops written
  by trusted proxies are skipped and the first untrusted address is the client —
  so a client-supplied prefix cannot pick its own rate-limit bucket on a proxy
  that appends (nginx `$proxy_add_x_forwarded_for`, HAProxy `forwardfor`).
- `FORMAUTH_SOCKET_TIMEOUT` (default `10`): a connection that stays silent is
  closed, instead of holding a thread forever.
- `FORMAUTH_MAX_TRACKED_IPS` (default `10000`): the rate-limiter table is swept
  for expired entries and hard-capped with least-recently-seen eviction, so a
  spray from many addresses cannot grow memory without bound.
- Graceful shutdown on `SIGTERM` and `SIGINT`.
- The runtime image ships no package manager: `pip` is removed after the build
  stage, so the published artifact has no installer and no inherited
  pip CVE list. CI audits the runtime dependency closure, not the toolchain.
- An end-to-end harness with a real Caddy, a real container and a toy backend:
  the 401-inline-form behaviour, the parent-domain cookie passing two
  hostnames, tampered-cookie rejection, logout, and lockout.
- One executable test per row of the runtime contract, plus a check that the
  configuration table in the docs is generated from the code.
- A Makefile for the whole local loop: `build` (version-tagged), `run`,
  `health`, `check` (lint/format/types/docs/tests), `e2e`, `smoke-image` (runs
  the built image on a scratch config with non-default paths) and `release`,
  which refuses to build until `check` and `e2e` pass and then tags both the
  image (`formauth:<version>`) and the commit (`v<version>`).

### Changed
- Extracted from a deployment-owned single file into an installable package with
  an explicit `build_server(config)` factory. Nothing is constructed at import
  time, so a test can start a real server on an ephemeral port without touching
  the environment or import order.
- The login page is a template file rendered with `string.Template` and
  pre-escaped substitution, replacing `str.replace` on a string constant with a
  deliberately unescaped error slot.
- The credential reload key is a hash of the file contents instead of
  `(mtime_ns, size)`, so an edit that keeps the same size inside one timestamp
  tick is still picked up.
- The health probe no longer consults `http_proxy`/`HTTP_PROXY`: a container in
  an environment that injects proxy variables used to be permanently unhealthy.
- `cookie_domain` is validated at startup (no port, scheme, path, whitespace or
  empty labels) instead of producing a `Set-Cookie` the browser silently drops
  and a login loop with no diagnostic. One leading dot is stripped.
- The htpasswd file is stat-ed per request instead of read and hashed: the read
  now happens only when the file actually changed, which keeps revocation
  immediate without per-request I/O on the hot path.
- The dummy hash used for unknown usernames copies the cost factor from the
  stored digests. Previously it used bcrypt's default cost, so an unknown
  username was measurably faster (or slower) than a wrong password whenever the
  htpasswd file used a different cost.

### Defaults worth knowing

| Setting | Default | Why it matters |
|---|---|---|
| `trusted_proxies` | `loopback` | a proxy in a sibling container must be added explicitly (`private` or its bridge subnet) or client IPs and per-client lockout stop working |
| `check_path` / `login_path` | `/check` / `/_auth/login` | must equal the proxy's `forward_auth` `uri` and its ungated route |
| `cookie_domain` | *(empty)* | host-only cookie: set the parent zone for one login across subdomains |

## Not yet shipped (pre-1.0 blockers)

These are known, deliberate gaps. Each is visible on the wire or needs a
coordinated deployment change, so none of them belong in an extraction release:

- Cookies survive a password change for the affected user; binding the stored
  hash into the HMAC payload is a wire-format change.
- The container still runs as root, because the credential files it mounts are
  `0600 root:root`. Unprivileged execution needs `0640 root:formauth` on the
  host first.
- The `Server` header still advertises a version, and the health path answers
  with `text/html`.
- No CSP, no `X-Content-Type-Options`, no anti-CSRF token on the login POST
  (`SameSite=Lax` plus same-origin-only `next` is the current reasoning).
- Unsupported methods answer the stdlib `501` rather than `405` with `Allow`.
- No metrics endpoint.
- The rate limiter has no shared store, so replicated deployments do not share
  lockouts (documented as unsupported, not planned for 1.0).
