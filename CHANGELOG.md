# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the version tracks
the **wire contract**, not the implementation: a new option or header is a
minor release, and any change to a status code, path, cookie format or default
is a major release.

## [Unreleased]

### Changed
- Extracted from a deployment-owned single file into an installable package
  with an explicit `build_server(config)` factory. Nothing is constructed at
  import time, so a test can start a real server on an ephemeral port without
  touching the environment or import order.
- The login page is a template file rendered with `string.Template` and
  pre-escaped substitution, replacing `str.replace` on a string constant with
  a deliberately unescaped error slot.
- The credential reload key is a hash of the file contents instead of
  `(mtime_ns, size)`, so an edit that keeps the same size inside one timestamp
  tick is still picked up.
- The dummy hash used for unknown usernames now copies the cost factor from the
  stored digests. Previously it used bcrypt's default cost, so an unknown
  username was measurably faster (or slower) than a wrong password whenever the
  htpasswd file used a different cost.

### Added
- `FORMAUTH_TRUSTED_PROXIES` (default: loopback plus the private ranges). The
  forwarded headers are only believed from a trusted peer, and an
  `X-Forwarded-For` value that is not a valid address falls back to the socket
  peer — so it can neither bypass the rate limiter nor inject a log line. The
  default includes private ranges because a proxy in another container reaches
  this process from the Docker bridge gateway, not from loopback.
- `FORMAUTH_SOCKET_TIMEOUT` (default `10`): a connection that stays silent is
  closed, instead of holding a thread forever.
- `FORMAUTH_MAX_TRACKED_IPS` (default `10000`): the rate-limiter table is
  swept for expired entries and hard-capped, with least-recently-seen eviction,
  so a spray from many addresses cannot grow memory without bound.
- Graceful shutdown on `SIGTERM` and `SIGINT`.
- An end-to-end harness (`e2e/run.sh`) with a real Caddy, a real container and a
  toy backend: it asserts the 401-inline-form behaviour, the parent-domain
  cookie passing two hostnames, tampered-cookie rejection, logout, and lockout.
- One executable test per row of the runtime contract, plus a check that the
  configuration table in the docs is generated from the code.

### Notes
- The wire contract is unchanged: endpoints, status codes, cookie format and
  all pre-existing environment variables behave exactly as before.

## Not yet shipped (pre-1.0 blockers)

These are known, deliberate gaps. Each is visible on the wire or needs a
coordinated deployment change, so none of them belong in an extraction release:

- Cookies survive a password change for the affected user; binding the stored
  hash into the HMAC payload is a wire-format change.
- The container still runs as root, because the credential files it mounts are
  `0600 root:root`. Unprivileged execution needs `0640 root:formauth` on the
  host first.
- The `Server` header still advertises a version, and `/healthz` answers with
  `text/html`.
- No CSP, no `X-Content-Type-Options`, no anti-CSRF token on the login POST
  (`SameSite=Lax` plus same-origin-only `next` is the current reasoning).
- Unsupported methods answer the stdlib `501` rather than `405` with `Allow`.
- Passwords longer than 72 bytes are silently truncated by bcrypt.
- No metrics endpoint.

## [0.1.0]

First release: the extraction itself. Behaviour is byte-for-byte compatible
with the implementation it replaces, apart from the additions listed under
Unreleased above.
