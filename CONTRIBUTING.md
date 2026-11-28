# Contributing

## The one rule

The endpoints, status codes, headers, cookie format and environment defaults in
`README.md` and `docs/CONFIGURATION.md` are a **contract**. Deployments pin an
image digest in front of every hostname they serve. Any change to something a
client or proxy can observe is a major version bump, needs a CHANGELOG entry
under "Changed", and needs the end-to-end harness updated in the same commit.

Invisible improvements — memory bounds, timeouts, internal structure, test
coverage — are ordinary changes.

## Getting set up

```sh
make venv          # .venv + the package with dev extras
```

Python 3.11 or newer. `bcrypt` is the only runtime dependency.

## Before you open a pull request

```sh
make check         # ruff, format, mypy, generated docs, pytest
make e2e           # real Caddy + real container + toy backend
```

`make e2e` needs Docker with Compose v2. It builds the image, brings up Caddy
with the documented `forward_auth` snippet plus a toy backend, and checks the
real behaviour over TLS on `127.0.0.1` (no DNS, no public traffic). It runs the
whole suite twice, once with the default paths and once with the gate mounted
under `/gate`, because those paths are a pair with the proxy's routes.

`make release` runs both of those first and only then tags the image and the
commit, so a version tag cannot be created on a tree that has not passed.

If you touched a field of `Config`, regenerate the docs:

```sh
python scripts/gen-config-table.py
```

CI fails if `docs/CONFIGURATION.md` is stale, and the docs are generated rather
than written by hand for exactly that reason.

## Tests

- `tests/test_contract.py` — one test per row of the contract. If you need to
  change one of these, re-read the rule above first.
- `tests/test_security.py` — header trust, resource bounds, credential reload,
  log hygiene, and a scan for identifiers that must not be published.
- `e2e/` — what a reverse proxy actually sees.

Prefer a test that drives a real socket over one that mocks the handler. The
server binds an ephemeral port; there is no reason to patch it out.

## Style

- `ruff` (line length 100) and `mypy --strict` are enforced.
- Comments explain *why*; the code says what.
- No new runtime dependencies without a very good reason. The whole point of
  this project is a tiny, auditable gate.
- Never commit a credential, a real hostname, or a hash from a real user.
