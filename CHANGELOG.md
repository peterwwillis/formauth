# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the version tracks
the **wire contract**, not the implementation: a new option or header is a
minor release, and any change to a status code, path default, cookie format or
environment default is a major release.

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
- Passwords longer than 72 bytes are silently truncated by bcrypt.
- No metrics endpoint.
