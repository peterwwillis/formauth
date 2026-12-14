# Deployment

## Shape

```
client ──TLS──> reverse proxy ──forward_auth──> formauth (127.0.0.1:8080)
                     │
                     └─────────────> service (keeps its own login)
```

One container. No network egress, no persistence, no state beyond the in-memory
rate-limiter table. The credential file and the signing key are mounted
read-only.

### One process, one node

The rate limiter and its lockouts live **in process memory**. That is a
deliberate fit for a single-node deployment, and it has consequences you have to
accept if you run more than one container:

- **N replicas allow N times the attempts.** Each replica counts independently,
  so a load balancer multiplies the effective per-address and per-username
  thresholds.
- **A restart clears every lockout.** Lockouts are not persisted anywhere.
- **There is no shared or observable state.** No replica can see what another
  has locked out, and there is no endpoint to read or export the table.

Running several replicas is therefore not a supported shape unless every request
from one client is pinned to the same replica *and* you accept that a restart
resets the counters. A shared store is not implemented; treat replication as
unsupported rather than as a configuration detail.

## Configuration file

Mount a TOML file read-only and point `FORMAUTH_CONFIG` at it; environment
variables still override single values. Keys are the field names from
`docs/CONFIGURATION.md`, and an unknown key stops the process instead of being
ignored.

```yaml
volumes:
  - ./formauth.toml:/etc/formauth.toml:ro
environment:
  FORMAUTH_CONFIG: /etc/formauth.toml
```

```toml
# ./formauth.toml
cookie_domain = "example.com"
htpasswd_path = "/run/formauth/htpasswd"
secret_path = "/run/formauth/secret"
trusted_proxies = ["127.0.0.1/8", "::1/128", "172.18.0.0/16"]
```

## Credential files

Two files, both mounted read-only:

| Container path | Contents | Permissions |
|---|---|---|
| `/run/formauth/htpasswd` | `user:bcrypt-hash` per line; `#` comments and blank lines ignored | `0600 root:root` (the current image runs as root) |
| `/run/formauth/secret` | at least 32 bytes of key material | same |

Only bcrypt digests (`$2a$`, `$2b$`, `$2y$`) are accepted. A line in another
format (`$apr1$`, `{SHA}`, classic `crypt`) or with a cost factor outside
`04`–`14` is **refused at load** with one log line naming the user and the line
number — never the hash — because bcrypt cannot check it and it would otherwise
look like a wrong password forever. The cost ceiling exists because the cost is
read from the file: an absurd value would block a request thread for minutes per
attempt.

bcrypt itself only looks at the **first 72 bytes** of a password. A longer
password is hashed and compared as its 72-byte prefix, so two passwords sharing
a 72-byte prefix are equivalent — pick passwords shorter than that, or use a
passphrase whose first 72 bytes carry the entropy.

The htpasswd file is re-read whenever its content changes, so adding or removing
a user needs no restart. Removing a user also revokes that user's live cookies
immediately. Changing a user's *password* does not revoke their existing cookie
before 1.0 — see the note in `CHANGELOG.md`.

Any bcrypt source works; for example:

```sh
htpasswd -cB ./htpasswd alice          # apache2-utils
docker run --rm caddy caddy hash-password --plaintext 'hunter2'
```

## Tokens for programs

Programs that cannot log in — `git`, a build runner, a script calling an API —
use a token instead of a cookie. Put one `[[token]]` table per key in a TOML file
and mount it read-only at `tokens_path` (default `/run/formauth/tokens`):

```toml
[[token]]
name = "git-agent"
key = "…at least 16 characters…"
hosts = ["git.example.com"]
paths = ["^/[a-z0-9._-]+[.]git/"]
```

Each entry names the program, holds its key, and says which hosts and which path
regexes it may reach; an entry that restricts neither is refused unless it says
`unrestricted = true`. The full matching rules and the client-side lines for git
and curl are in [`CONFIGURATION.md`](CONFIGURATION.md#tokens-for-programs).

Operationally it behaves like the htpasswd file: re-read when its content
changes, so adding or revoking a token needs no restart; `0600 root:root`
because it holds secrets; and any error in it fails closed with one log line
rather than half-working. Refused tokens count against the same per-address
lockout as failed logins.

## Publishing

Two separate things, and both matter:

- **`bind`** is the address the process listens on. The package defaults to
  `127.0.0.1`; the image sets `FORMAUTH_BIND=0.0.0.0` because loopback inside a
  container is not reachable from outside its own network namespace.
- **`ports`** is the boundary. Publish on **loopback only**:

```yaml
ports:
  - "127.0.0.1:8080:8080"
```

The gate is not designed to face a client directly: it speaks plain HTTP, trusts
forwarded headers from a peer it recognises, and has no TLS of its own. `docker
run -p 8080:8080` or `network_mode: host` puts it on the network in cleartext —
and since the cookie is always `Secure`, browsers will not even send it over
plain HTTP, so the gate would be exposed *and* unusable.

On a host with IPv6, `bind = "::"` listens dual-stack; IPv4 peers then arrive as
`::ffff:a.b.c.d` and are normalised before any trust decision.

## Pinning

Pin by digest, not by tag. A tag can move; a digest cannot.

```yaml
image: ghcr.io/peterwwillis/formauth@sha256:0000000000000000000000000000000000000000000000000000000000000000
```

Record the release the digest came from in a comment next to it. Upgrade by
editing the digest, pulling, and recreating the container — and roll back the
same way, because the previous image is still in the local store.

## Health and logs

The health path answers `200 ok` without authentication. Keep it on loopback;
if the proxy's ungated route covers it too, it is served directly (the default
snippet does not — it gates everything outside `/_auth/*`, so `/healthz` gets
the 401 form through the proxy). The end-to-end harness asserts in both
scenarios that the health path never returns the application's page.

The image's `HEALTHCHECK` runs `formauth --healthcheck`, which probes the
configured port and `health_path` — not a hard-coded `/healthz`. That means a
deployment that moves the health path keeps a truthful health status. Set
`FORMAUTH_CONFIG` rather than passing `--config`, because the health check is a
separate process and only inherits the environment:

```sh
docker exec formauth formauth --healthcheck
```

Log output is one line per login, logout and lockout event, ISO-8601 UTC:

```
2026-11-23T03:57:10Z formauth login ok user=admin ip=203.0.113.7
2026-11-23T03:57:20Z formauth login failed user=- ip=203.0.113.7
2026-11-23T03:57:20Z formauth rate limit tripped ip=203.0.113.7 user=admin lockout=60s
2026-11-23T03:57:31Z formauth login blocked (rate limit) ip=203.0.113.7 bucket=address retry_after=889s
```

`bucket=address` is the per-address lockout and `bucket=username` is the
per-username throttle; both are documented under [rate
limiting](CONFIGURATION.md#rate-limiting).

Request access logging is deliberately absent — the proxy already has it — so
the log is small enough to bound with the container runtime's rotation.

## Proxy snippets

### Caddy

```caddyfile
example.com {
	@gate not path /_auth/*
	forward_auth @gate 127.0.0.1:8080 {
		uri /check
	}
	handle /_auth/* {
		reverse_proxy 127.0.0.1:8080
	}
	handle {
		reverse_proxy 127.0.0.1:3000
	}
}
```

`forward_auth` is ordered before every `handle` in Caddy, so a second handler
cannot accidentally bypass the gate. The `/_auth/*` exclusion is required: that
path *is* the gate, and gating it would recurse.

### nginx

`auth_request` discards the auth server's body, so the 401 form has to be
delivered by a separate `error_page` location pointing at `check_path` with the
original URI preserved. See the snippet in `README.md`.

### Traefik

`forwardAuth` with `trustForwardHeader: true` and `authResponseHeaders:
"Set-Cookie"`, and a router for `PathPrefix(/_auth/)` that does **not** carry
the middleware.

## Behind a containerised proxy

`trusted_proxies` defaults to **loopback only**: a forwarded header is a
privilege, and it is granted explicitly. The header is read right-to-left, so it
does not matter whether the proxy replaces `X-Forwarded-For` (Caddy) or appends
to it (nginx `$proxy_add_x_forwarded_for`, HAProxy `option forwardfor`).

A proxy in a sibling container does not arrive from loopback — it reaches the
container through the Docker bridge gateway (`172.17.0.1` and friends). With the
default, that peer is untrusted, so `X-Forwarded-For` is ignored, every visitor
collapses into one rate-limit bucket, and the log shows the gateway instead of
the visitor. Say so explicitly:

```toml
trusted_proxies = ["127.0.0.1/8", "::1/128", "172.18.0.0/16"]   # narrow: one subnet
```

or, if you would rather not pin a subnet:

```toml
trusted_proxies = ["loopback", "private"]
```

Everything else keeps the strict default. `trusted_proxies = ["none"]` believes
nobody but the socket peer, which is right when formauth is reached directly
rather than through a proxy. A public peer can never match either, so publishing
the port by accident does not turn a spoofed header into a limiter bypass.

## Checking the pairing

The paths and the proxy routes have to agree. The failure modes are quiet:

| Symptom | Cause |
|---|---|
| every request answers `404` | the proxy's `uri` is not `check_path` |
| the login form appears, but submitting it `404`s | the ungated route does not cover `login_path` |
| the form posts to the wrong place | `login_path` changed in the proxy but not in the service |
| infinite redirect or recursion | the ungated route covers `check_path` too |

After any change to either side, re-run an unauthenticated request against a
real hostname and confirm the body is the form (`action` set to `login_path`),
not the application's page.

## Upgrading the image

1. Read the release notes; a major version means a contract change.
2. `docker pull ghcr.io/peterwwillis/formauth@sha256:<new>`
3. Run it against the existing credential files and check `GET /healthz`, then
   log in once.
4. Swap the digest, recreate the container.
5. Re-run your own verification (the gate page, not the application page, must
   answer an unauthenticated request on every hostname).

## Rollback

Set the digest back to the previous value and recreate. No DNS, certificate or
credential change is involved, because none of them belong to this image.
