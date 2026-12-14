# formauth

A single shared login in front of many services, implemented as a reverse-proxy
authentication gate.

The proxy clones every request to `GET /check`. A valid signed cookie answers
`200` and the request continues to the service. Anything else answers `401`
whose **body is the login form, rendered at the URL the visitor actually
typed** — no redirect, no separate auth hostname, no extra DNS record. One login
sets a parent-domain cookie, so every subdomain behind the gate is covered until
it expires or the user logs out.

The services behind the gate keep their own application login. This is an outer
layer, never a replacement.

- stdlib Python plus `bcrypt`; no database, no session store, no network egress
- one static container, ~12 MiB resident, listens on a single loopback port
- per-username throttle plus per-address lockout; credentials reload from the
  htpasswd file without a restart
- no JavaScript on the login page


## 60-second quickstart

```sh
# 1. Create a credential file (any bcrypt htpasswd source works; Caddy can produce one)
htpasswd -cB ./htpasswd alice
#    or: docker run --rm caddy caddy hash-password --plaintext 'hunter2'

# 2. Create a signing key
head -c 48 /dev/urandom | base64 > ./secret

# 3. Run formauth app in a container on loopback
docker run -d --name formauth -p 127.0.0.1:8080:8080 \
  -e FORMAUTH_COOKIE_DOMAIN=example.com \
  -v "$PWD/htpasswd:/run/formauth/htpasswd:ro" \
  -v "$PWD/secret:/run/formauth/secret:ro" \
  ghcr.io/peterwwillis/formauth:latest

curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/healthz   # 200
```


## Caddy

Example Caddy configuration:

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

How it works:
- `forward_auth` sorts before every `handle`, so a vhost cannot escape the gate.
- `/_auth/*` is excluded because it *is* the gate. The login form posts to
- `/_auth/login` on the same origin the visitor is already on.
- The three values in that snippet are a pair with the service's own settings: `uri /check` ↔ `check_path`, and the ungated `/_auth/*` route ↔ `login_path` and `logout_path`.
  - If you mount the gate under another prefix, change **both sides**.
  - [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md#configuring-the-paths-and-the-proxy-together) has the worked example, and the end-to-end harness runs the suite against both pairings so a mismatch cannot ship quietly.


## nginx

Example nginx configuration:

```nginx
location = /_auth/check {
	internal;
	proxy_pass http://127.0.0.1:8080/check;
	proxy_set_header X-Forwarded-Uri $request_uri;
	proxy_set_header X-Forwarded-Host $host;
	# Overwrite rather than append: the client's own X-Forwarded-For is not
	# evidence. (formauth walks the header right-to-left anyway, so appending
	# is safe — overwriting is simply one less thing to reason about.)
	proxy_set_header X-Forwarded-For $remote_addr;
	proxy_pass_request_body off;
}

location /_auth/ {
	proxy_pass http://127.0.0.1:8080/;
	proxy_set_header Host $host;
	# Same rule as the auth subrequest: overwrite, do not append.
	proxy_set_header X-Forwarded-For $remote_addr;
}

location / {
	auth_request /_auth/check;
	error_page 401 = @formauth;
	# ... your application
}

location @formauth {
	internal;
	proxy_pass http://127.0.0.1:8080/check;
	proxy_set_header X-Forwarded-Uri $request_uri;
	proxy_set_header X-Forwarded-Host $host;
}
```


## Traefik

Example Traefik configuration:

```yaml
http:
  middlewares:
    gate:
      forwardAuth:
        address: "http://formauth:8080/check"
        trustForwardHeader: true
        authResponseHeaders: "Set-Cookie"
  routers:
    auth:
      rule: "PathPrefix(`/_auth/`)"
      middlewares: []
      service: formauth
    app:
      rule: "Host(`app.example.com`)"
      middlewares: [gate]
      service: app
```


## Formauth Configuration

You can use either environment variables, a TOML file, or both, with the environment winning.

[`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) is generated from the code so it cannot drift, and it documents each setting next to the proxy side it has to agree with.

Example formauth configuration file:

```toml
# /etc/formauth.toml — mount it read-only and point FORMAUTH_CONFIG at it
cookie_domain = "example.com"
lifetime = 604800
trusted_proxies = ["loopback", "private"]
login_path = "/_auth/login"
```

Formauth environment variables:

| Variable | File key | Default | Meaning |
|---|---|---|---|
| `FORMAUTH_BIND` | `bind` | `127.0.0.1` | listen address; the image sets `0.0.0.0` explicitly |
| `FORMAUTH_COOKIE_DOMAIN` | `cookie_domain` | *(empty)* | parent zone for the shared cookie; empty = host-only |
| `FORMAUTH_COOKIE_NAME` | `cookie_name` | `formauth` | session cookie name; rename it if that name is taken in the zone |
| `FORMAUTH_LIFETIME` | `lifetime` | `604800` | cookie lifetime, seconds |
| `FORMAUTH_HTPASSWD` | `htpasswd_path` | `/run/formauth/htpasswd` | bcrypt htpasswd file, mount it read-only |
| `FORMAUTH_SECRET` | `secret_path` | `/run/formauth/secret` | HMAC key file, at least 32 bytes |
| `FORMAUTH_TOKENS` | `tokens_path` | `/run/formauth/tokens` | scoped bearer tokens for programs (git, runners, scripts); no file means none |
| `FORMAUTH_TRUSTED_PROXIES` | `trusted_proxies` | `loopback` | peers whose `X-Forwarded-*` headers are believed |
| `FORMAUTH_MAX_FAILURES` | `max_failures` | `5` | failures for one username before that username is throttled |
| `FORMAUTH_USER_LOCKOUT` | `user_lockout` | `60` | per-username throttle, seconds |
| `FORMAUTH_MAX_IP_FAILURES` | `max_ip_failures` | `50` | failures from one address, all usernames, before it is locked out |
| `FORMAUTH_LOCKOUT` | `lockout` | `900` | per-address lockout, seconds |
| `FORMAUTH_MAX_CONNECTIONS` | `max_connections` | `1024` | in-flight requests before the gate answers `503` |
| `FORMAUTH_CHECK_PATH` | `check_path` | `/check` | path the proxy clones requests to |
| `FORMAUTH_LOGIN_PATH` | `login_path` | `/_auth/login` | path the form posts to |
| `FORMAUTH_LOGOUT_PATH` | `logout_path` | `/_auth/logout` | path that clears the cookie |

There are three things to make sure of:

- **`bind` defaults to loopback.** A container sets `0.0.0.0` (the image does)
  and is kept private by publishing its port on `127.0.0.1`, because loopback
  inside a container is not reachable from outside it.
- **`trusted_proxies` defaults to loopback only.** A forwarded header is
  believed only when you say so. A proxy in a *sibling container* reaches you
  from the Docker bridge gateway (`172.17.0.1`), not from `127.0.0.1`, so that
  deployment must set `trusted_proxies = ["loopback", "private"]` — or, better,
  the one bridge subnet in use. Otherwise every visitor shares a single
  rate-limit bucket and the log shows the gateway rather than the visitor.
- **The paths are a pair with the proxy snippet.** `check_path` is the `uri` of
  the `forward_auth` block, and the ungated route must cover `login_path` and
  `logout_path`. Change both sides in one commit.


## Deployment

[`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) covers the full runbook: credential permissions, loopback publishing, digest pinning, health checks, log lines rotation and rollback.


## Security model

- **Credential storage:** bcrypt hashes from an htpasswd file the process only
  reads. Nothing is written back.
- **Session:** `user.expiry.HMAC-SHA256` under a key from a file, so a stolen
  container filesystem without the key is not a stolen session. Removing a user
  from the htpasswd file revokes their cookie immediately.
- **Brute force:** two bounded counters — per username (short throttle, so one
  colleague behind a shared NAT cannot lock out the household) and per client
  address across all usernames (the long lockout a spray earns). Both answer
  `429` with `Retry-After`; a success clears both. In-process only, so a
  restart clears lockouts and replicas do not share state — see
  [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md#one-process-one-node).
- **Cookie scope:** with `cookie_domain` set, every host in the zone can read
  and overwrite the session cookie. Rename it with `cookie_name` to avoid
  collisions, and treat the whole parent domain as trusted tenants: another
  application there can force a re-login (denial of service), but cannot forge
  a session, because the HMAC still has to verify.
- **Timing:** an unknown username costs the same bcrypt work as a wrong
  password, at the cost factor the file itself uses.
- **Header trust:** `X-Forwarded-For` is only believed from a trusted proxy
  peer (loopback by default; private ranges or a specific CIDR on request), and
  it is read right-to-left, so a client-supplied prefix cannot choose its own
  rate-limit bucket or forge the logged address on a proxy that appends.
  Anything that is not a valid address falls back to the socket peer.
- **Resource bounds:** request bodies over 8 KiB are refused unread, a silent
  connection is closed after `FORMAUTH_SOCKET_TIMEOUT`, and the rate-limiter
  table has a hard entry cap.
- **Tokens:** a token is a bearer secret in the `Authorization` header, scoped to
  the hosts and path regexes its file entry names. The gate compares every entry
  in constant time, refuses a path with a `.` or `..` segment before any scope is
  consulted, and logs the token's name rather than its key. A key is only as safe
  as where it is stored: over TLS only, never in a repository or a build log.
- **Open redirects:** `next` must be a same-origin relative path; anything else
  becomes `/`.

Known limitations are tracked in [CHANGELOG.md](CHANGELOG.md) and pinned in the
issue tracker rather than hidden here.


## Build and run it locally

```sh
make help                    # everything below, one word each
make creds PASSWORD='...'    # dev/htpasswd + dev/secret (bcrypt via the caddy image)
make build                   # tags formauth:local and formauth:<version>
make run                     # 127.0.0.1:8080, loopback only
make health                  # runs the image's own health check
make stop
```

`make build` tags the image with the version from `pyproject.toml` (`formauth:0.2.0`)

`make version` cross-checks that `pyproject.toml`, `formauth.__version__` and the Makefile agree before you tag anything.


## Development

```sh
make venv                    # .venv + the package with dev extras
make check                   # lint, format, types, generated docs, tests
make e2e                     # real Caddy + real container + toy backend
make smoke-image             # run the built image on a scratch config
make release                 # check + e2e + smoke-image, then tag image and repo
```

Run without the Makefile if you prefer: `pytest`, `ruff check .`, `ruff format --check .`, `mypy src`, `./e2e/run.sh`.

The end-to-end harness asserts the observable contract: `401` with the form at
the requested path, no redirect, one parent-domain cookie passing the gate on
two hostnames, tampered-cookie rejection, logout, and the lockout response. It
runs twice — default paths, then the gate mounted under `/gate` — so a
proxy/service path mismatch cannot ship.

`make release` will not build anything until the tests pass. `make check` and `make e2e` are prerequisites.

The image is tagged `formauth:<version>` and the commit is tagged `v<version>`.


## Versioning

The version follows the **contract**, not the code. Adding a configuration
option or a header is a minor release. Changing a status code, a path, a cookie
format or a default is a major release. See [CHANGELOG.md](CHANGELOG.md).


## License

MIT — see [LICENSE](LICENSE).
