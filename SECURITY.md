# Security policy

## Supported versions

Only the latest release receives fixes. The image is published by digest, so
pin a digest and upgrade deliberately — see the configuration docs.

## Reporting a vulnerability

Please **do not open a public issue** for anything that is a security problem.

Use GitHub's private vulnerability reporting on this repository:

> Security → Advisories → "Report a vulnerability"

That keeps the report private, gives us a place to discuss a fix and a
coordinated disclosure date, and produces the advisory the release notes can
link to.

Useful in a report:

- the version or image digest (`docker inspect --format '{{.RepoDigests}}'`),
- the proxy in front of it (Caddy / nginx / Traefik) and the exact snippet,
- the request(s) that reproduce it, or a minimal harness,
- the impact you believe it has on a deployment.

Expect an acknowledgement within a few days. If the issue is real we will fix
it, credit you unless you prefer otherwise, and describe the affected versions
in the advisory.

## Scope

In scope:

- authentication or authorization bypass of the gate,
- cookie forgery, replay past expiry, or cross-domain leakage,
- rate-limiter bypass that makes credential stuffing practical,
- remote denial of service through resource exhaustion,
- injection (HTML, headers, log lines) from any request-controlled value,
- credential or secret disclosure.

Out of scope:

- the security of the services *behind* the gate: this is an outer layer and
  they keep their own authentication,
- running the container on a public address with default settings — it is
  designed to be published on loopback, behind a proxy,
- physical or host-level access to the credential files.
