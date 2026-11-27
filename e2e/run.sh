#!/usr/bin/env bash
# End-to-end test: real Caddy, real formauth container, toy backend.
#
# Asserts the observable contract a deployment depends on:
#   1. unauthenticated request -> 401 whose BODY IS THE FORM at the typed path,
#      no Location header (never the application's own page)
#   2. tampered cookie -> the form again
#   3. login -> 302 + parent-domain cookie
#   4. that cookie passes the gate on TWO different hostnames
#   5. logout clears it, and the gate answers the form again
#   6. the per-client failure limit answers 429 with Retry-After
#   7. /healthz is not reachable through the proxy (loopback only)
#
# Everything happens on 127.0.0.1 with --resolve, so no DNS and no public
# traffic are involved.

set -euo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
COMPOSE=(docker compose -f "${HERE}/docker-compose.yml")
CADDY_IMAGE=caddy:2.11.2-alpine
FIXTURES="${HERE}/fixtures"
COOKIE_JAR="${FIXTURES}/cookies.txt"
HEADERS="${FIXTURES}/headers.txt"
BODY="${FIXTURES}/body.txt"
TAB=$(printf '\t')
USERNAME=admin
PASSWORD=e2e-correct-horse
MAX_FAILURES=3

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}
pass() {
	printf 'PASS: %s\n' "$*"
}

cleanup() {
	"${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

# -- fixtures --------------------------------------------------------------
rm -rf "$FIXTURES"
mkdir -p "$FIXTURES"

# The hash comes from the same tool a deployment uses, so the bcrypt cost is
# whatever Caddy produces rather than something the test picked.
hash=$(docker run --rm "$CADDY_IMAGE" caddy hash-password --plaintext "$PASSWORD")
printf '%s:%s\n' "$USERNAME" "$hash" >"${FIXTURES}/htpasswd"

# 48 random bytes, base64-encoded: comfortably over the 32-byte minimum.
head -c 48 /dev/urandom | base64 >"${FIXTURES}/secret"
chmod 600 "${FIXTURES}/htpasswd" "${FIXTURES}/secret"

# -- stack -----------------------------------------------------------------
"${COMPOSE[@]}" up -d --build --quiet-pull

CURL=(curl -skS
	--resolve "a.example.test:8443:127.0.0.1"
	--resolve "b.example.test:8443:127.0.0.1")

status() { # status <url> [curl args...]
	local url=$1
	shift
	"${CURL[@]}" -o /dev/null -w '%{http_code}' "$@" "$url"
}

# Caddy issues its internal certificate on first request, so retry the
# readiness probe rather than guessing a sleep.
ready=no
for _ in $(seq 1 60); do
	if [[ "$(status https://a.example.test:8443/healthz 2>/dev/null || true)" == "401" ]]; then
		ready=yes
		break
	fi
	sleep 1
done
[[ "$ready" == yes ]] || {
	"${COMPOSE[@]}" logs --no-color >&2 || true
	fail "stack did not become ready"
}

# -- 1. unauthenticated request -------------------------------------------
code=$("${CURL[@]}" -D "$HEADERS" -o "$BODY" -w '%{http_code}' \
	"https://a.example.test:8443/some/page?q=1")
[[ "$code" == "401" ]] || fail "unauthenticated /some/page -> $code, want 401"
grep -qi '^location:' "$HEADERS" && fail "401 must not carry a Location header"
grep -q 'action="/_auth/login"' "$BODY" || fail "401 body is not the login form"
grep -q 'name="next" value="/some/page?q=1"' "$BODY" || fail "form lost the requested path"
grep -q 'BACKEND-OK' "$BODY" && fail "401 body leaked the application page"
pass "unauthenticated request gets the inline form at the typed path"

# -- 2. tampered cookie ---------------------------------------------------
code=$(status "https://a.example.test:8443/some/page" \
	-H 'Cookie: formauth=admin.9999999999.deadbeef')
[[ "$code" == "401" ]] || fail "tampered cookie -> $code, want 401"
pass "tampered cookie is rejected"

# -- 3. login -------------------------------------------------------------
code=$("${CURL[@]}" -c "$COOKIE_JAR" -o /dev/null -w '%{http_code}' \
	-d "user=${USERNAME}&password=${PASSWORD}&next=/some/page?q=1" \
	"https://a.example.test:8443/_auth/login")
[[ "$code" == "302" ]] || fail "login -> $code, want 302"
# HttpOnly cookies are written with a '#HttpOnly_' prefix on the domain column.
cookie_domain=$(awk -F "$TAB" '$6 == "formauth" {print $1; exit}' "$COOKIE_JAR")
[[ -n "$cookie_domain" ]] || fail "cookie jar did not record the cookie"
cookie_domain=${cookie_domain#\#HttpOnly_}
[[ "$cookie_domain" == ".example.test" ]] ||
	fail "cookie domain is '${cookie_domain}', want '.example.test'"
pass "login sets a parent-domain cookie"

# -- 4. pass-through on two hostnames ------------------------------------
code=$("${CURL[@]}" -b "$COOKIE_JAR" -o "$BODY" -w '%{http_code}' \
	"https://a.example.test:8443/some/page?q=1")
[[ "$code" == "200" ]] || fail "authenticated a.example.test -> $code, want 200"
grep -q 'BACKEND-OK host=a.example.test' "$BODY" ||
	fail "a.example.test did not reach the backend: $(cat "$BODY")"

code=$("${CURL[@]}" -b "$COOKIE_JAR" -o /dev/null -w '%{http_code}' \
	"https://b.example.test:8443/other/page")
[[ "$code" == "200" ]] || fail "authenticated b.example.test -> $code, want 200"
pass "one login passes the gate on two hostnames"

# -- 5. logout -------------------------------------------------------------
code=$("${CURL[@]}" -b "$COOKIE_JAR" -c "$COOKIE_JAR" -o /dev/null -w '%{http_code}' \
	"https://a.example.test:8443/_auth/logout")
[[ "$code" == "303" ]] || fail "logout -> $code, want 303"

code=$(status "https://a.example.test:8443/some/page" -b "$COOKIE_JAR")
[[ "$code" == "401" ]] || fail "after logout -> $code, want 401"
pass "logout clears the cookie"

# -- 6. per-client failure limit -----------------------------------------
for _ in $(seq 1 $((MAX_FAILURES - 1))); do
	code=$(status "https://a.example.test:8443/_auth/login" \
		-d "user=${USERNAME}&password=wrong&next=/")
	[[ "$code" == "401" ]] || fail "failure ${_} -> $code, want 401"
done
code=$("${CURL[@]}" -D "$HEADERS" -o /dev/null -w '%{http_code}' \
	-d "user=${USERNAME}&password=wrong&next=/" \
	"https://a.example.test:8443/_auth/login")
[[ "$code" == "429" ]] || fail "failure ${MAX_FAILURES} -> $code, want 429"
grep -qi '^retry-after: [0-9]' "$HEADERS" || fail "429 carries no Retry-After"
pass "per-client failure limit answers 429 with Retry-After"

# -- 7. health is loopback-only -------------------------------------------
code=$(status "https://a.example.test:8443/healthz")
[[ "$code" == "401" ]] || fail "/healthz through the proxy -> $code, want the gate's 401"
pass "/healthz is not reachable through the proxy"

printf '\nAll end-to-end checks passed.\n'
