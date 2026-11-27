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
- per-client failed-login lockout; credentials reload from the htpasswd file
  without a restart
- no JavaScript on the login page

## 60-second quickstart

```sh
# 1. a credential file (any bcrypt htpasswd source works; Caddy can produce one)
htpasswd -cB ./htpasswd alice
#    or: docker run --rm caddy caddy hash-password --plaintext 'hunter2'

# 2. a signing key
head -c 48 /dev/urandom | base64 > ./secret

# 3. run it on loopback
docker run -d --name formauth -p 127.0.0.1:8080:8080 \
  -e FORMAUTH_COOKIE_DOMAIN=example.com \
  -v "$PWD/htpasswd:/run/formauth/htpasswd:ro" \
  -v "$PWD/secret:/run/formauth/secret:ro" \
  ghcr.io/peterwwillis/formauth:latest

curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/healthz   # 200
```

## Caddy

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

`forward_auth` sorts before every `handle`, so a vhost cannot escape the gate.
`/_auth/*` is excluded because it *is* the gate. The login form posts to
`/_auth/login` on the same origin the visitor is already on.

## nginx

```nginx
location = /_auth/check {
	internal;
	proxy_pass http://127.0.0.1:8080/check;
	proxy_set_header X-Forwarded-Uri $request_uri;
	proxy_set_header X-Forwarded-Host $host;
	proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
	proxy_pass_request_body off;
}

location /_auth/ {
	proxy_pass http://127.0.0.1:8080/;
	proxy_set_header Host $host;
	proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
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

## Configuration

Every knob is an environment variable, and
[`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) is generated from the code so
it cannot drift. The ones that matter most:

| Variable | Default | Meaning |
|---|---|---|
| `FORMAUTH_COOKIE_DOMAIN` | *(empty)* | parent zone for the shared cookie; empty = host-only |
| `FORMAUTH_LIFETIME` | `604800` | cookie lifetime, seconds |
| `FORMAUTH_HTPASSWD` | `/run/formauth/htpasswd` | bcrypt htpasswd file, mount it read-only |
| `FORMAUTH_SECRET` | `/run/formauth/secret` | HMAC key file, at least 32 bytes |
| `FORMAUTH_TRUSTED_PROXIES` | loopback + private ranges | CIDRs whose `X-Forwarded-*` headers are believed |

`FORMAUTH_TRUSTED_PROXIES` is the one variable a container deployment usually
has to think about. A proxy in another container reaches you from the Docker
bridge gateway (`172.17.0.1`), not from `127.0.0.1`, which is why the default
covers the private ranges as well as loopback. Set it to `none` to believe
nobody but the socket peer; a public peer is never trusted, whatever the
default.

## Deployment

[`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) covers the full runbook: credential
permissions, loopback publishing, digest pinning, health checks, log lines,
rotation and rollback.

## Security model

- **Credential storage:** bcrypt hashes from an htpasswd file the process only
  reads. Nothing is written back.
- **Session:** `user.expiry.HMAC-SHA256` under a key from a file, so a stolen
  container filesystem without the key is not a stolen session. Removing a user
  from the htpasswd file revokes their cookie immediately.
- **Brute force:** per-client failure counting with a bounded in-memory table;
  lockout answers `429` with `Retry-After`.
- **Timing:** an unknown username costs the same bcrypt work as a wrong
  password, at the cost factor the file itself uses.
- **Header trust:** `X-Forwarded-For` is only believed from a trusted proxy
  peer, and anything that is not a valid address falls back to the socket peer,
  so it can neither bypass the limiter nor inject a log line.
- **Resource bounds:** request bodies over 8 KiB are refused unread, a silent
  connection is closed after `FORMAUTH_SOCKET_TIMEOUT`, and the rate-limiter
  table has a hard entry cap.
- **Open redirects:** `next` must be a same-origin relative path; anything else
  becomes `/`.

Known limitations are tracked in [CHANGELOG.md](CHANGELOG.md) and pinned in the
issue tracker rather than hidden here.

## Development

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'

pytest                       # unit + contract tests, real sockets
ruff check . && ruff format --check .
mypy src
./e2e/run.sh                 # real Caddy + real container + toy backend
```

The end-to-end harness asserts the observable contract: `401` with the form at
the requested path, no redirect, one parent-domain cookie passing the gate on
two hostnames, tampered-cookie rejection, logout, and the lockout response.

## Versioning

The version follows the **contract**, not the code. Adding a configuration
option or a header is a minor release. Changing a status code, a path, a cookie
format or a default is a major release. See [CHANGELOG.md](CHANGELOG.md).

## License

MIT — see [LICENSE](LICENSE).
