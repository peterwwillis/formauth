#!/usr/bin/env bash
# End-to-end test: real Caddy, real formauth container, toy backend.
#
# The whole suite runs twice:
#   1. the documented default paths
#   2. the gate mounted under /gate, service and proxy configured to match
#
# That second pass is the point: the paths are configurable, and the two sides
# of the pairing (formauth's settings, the proxy's routes) have to agree. If
# they drift, this fails.
#
# Per pass it asserts:
#   1. unauthenticated request -> 401 whose BODY IS THE FORM at the typed path,
#      no Location header, and the form posts to the configured login path
#   2. tampered cookie -> the form again
#   3. login -> 302 + parent-domain cookie
#   4. that cookie passes the gate on TWO different hostnames
#   5. logout clears it, and the gate answers the form again
#   6. a scoped bearer token passes on its own host and path, and nowhere else
#   7. the per-username failure limit answers 429 with Retry-After
#   8. the health path never leaks the application's page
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

CURL=(curl -skS
	--resolve "a.example.test:8443:127.0.0.1"
	--resolve "b.example.test:8443:127.0.0.1")

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}
pass() {
	printf 'PASS: %s\n' "$*"
}
status() { # status <url> [curl args...]
	local url=$1
	shift
	"${CURL[@]}" -o /dev/null -w '%{http_code}' "$@" "$url"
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

# One token, scoped to the second hostname and one path prefix. The e2e pass
# proves the scope is enforced by the real proxy path, not just in a unit test.
TOKEN=e2e-token-value-0123456789abcdef
cat >"${FIXTURES}/tokens" <<EOF
[[token]]
name = "e2e-agent"
key = "${TOKEN}"
hosts = ["b.example.test"]
paths = ["^/other/"]
EOF
chmod 600 "${FIXTURES}/tokens"

# -- one full pass ---------------------------------------------------------
run_suite() {
	local name=$1 health=$2 login=$3 logout=$4 caddyfile=$5 toml=$6
	printf '\n=== %s ===\n' "$name"

	export CADDYFILE=$caddyfile
	export FORMAUTH_TOML=$toml
	rm -f "$COOKIE_JAR"

	"${COMPOSE[@]}" up -d --build --quiet-pull

	# Caddy issues its internal certificate on first request, so retry until the
	# stack answers rather than guessing a sleep. The health path may be gated
	# (401) or routed straight to the service (200), depending on the prefix.
	local ready=no code
	for _ in $(seq 1 60); do
		code=$(status "https://a.example.test:8443${health}" 2>/dev/null || true)
		if [[ "$code" == "200" || "$code" == "401" ]]; then
			ready=yes
			break
		fi
		sleep 1
	done
	[[ "$ready" == yes ]] || {
		"${COMPOSE[@]}" logs --no-color >&2 || true
		fail "stack did not become ready"
	}

	# -- 1. unauthenticated request ---------------------------------------
	code=$("${CURL[@]}" -D "$HEADERS" -o "$BODY" -w '%{http_code}' \
		"https://a.example.test:8443/some/page?q=1")
	[[ "$code" == "401" ]] || fail "unauthenticated /some/page -> $code, want 401"
	grep -qi '^location:' "$HEADERS" && fail "401 must not carry a Location header"
	grep -q "action=\"${login}\"" "$BODY" ||
		fail "the form does not post to the configured login path ${login}"
	grep -q 'name="next" value="/some/page?q=1"' "$BODY" || fail "form lost the requested path"
	grep -q 'BACKEND-OK' "$BODY" && fail "401 body leaked the application page"
	pass "401 renders the form at the typed path, posting to ${login}"

	# -- 2. tampered cookie -----------------------------------------------
	code=$(status "https://a.example.test:8443/some/page" \
		-H 'Cookie: formauth=admin.9999999999.deadbeef')
	[[ "$code" == "401" ]] || fail "tampered cookie -> $code, want 401"
	pass "tampered cookie is rejected"

	# -- 3. login ---------------------------------------------------------
	code=$("${CURL[@]}" -c "$COOKIE_JAR" -o /dev/null -w '%{http_code}' \
		-d "user=${USERNAME}&password=${PASSWORD}&next=/some/page?q=1" \
		"https://a.example.test:8443${login}")
	[[ "$code" == "302" ]] || fail "login -> $code, want 302"
	# HttpOnly cookies are written with a '#HttpOnly_' prefix on the domain column.
	local cookie_domain
	cookie_domain=$(awk -F "$TAB" '$6 == "formauth" {print $1; exit}' "$COOKIE_JAR")
	[[ -n "$cookie_domain" ]] || fail "cookie jar did not record the cookie"
	cookie_domain=${cookie_domain#\#HttpOnly_}
	[[ "$cookie_domain" == ".example.test" ]] ||
		fail "cookie domain is '${cookie_domain}', want '.example.test'"
	pass "login sets a parent-domain cookie"

	# -- 4. pass-through on two hostnames --------------------------------
	code=$("${CURL[@]}" -b "$COOKIE_JAR" -o "$BODY" -w '%{http_code}' \
		"https://a.example.test:8443/some/page?q=1")
	[[ "$code" == "200" ]] || fail "authenticated a.example.test -> $code, want 200"
	grep -q 'BACKEND-OK host=a.example.test' "$BODY" ||
		fail "a.example.test did not reach the backend: $(cat "$BODY")"

	code=$(status "https://b.example.test:8443/other/page" -b "$COOKIE_JAR")
	[[ "$code" == "200" ]] || fail "authenticated b.example.test -> $code, want 200"
	pass "one login passes the gate on two hostnames"

	# -- 5. logout --------------------------------------------------------
	code=$("${CURL[@]}" -b "$COOKIE_JAR" -c "$COOKIE_JAR" -o /dev/null -w '%{http_code}' \
		"https://a.example.test:8443${logout}")
	[[ "$code" == "303" ]] || fail "logout -> $code, want 303"

	code=$(status "https://a.example.test:8443/some/page" -b "$COOKIE_JAR")
	[[ "$code" == "401" ]] || fail "after logout -> $code, want 401"
	pass "logout clears the cookie"

	# -- 6. a scoped bearer token ------------------------------------------
	code=$(status "https://b.example.test:8443/other/page" \
		-H "Authorization: Bearer ${TOKEN}")
	[[ "$code" == "200" ]] || fail "token in scope -> $code, want 200"

	code=$(status "https://a.example.test:8443/other/page" \
		-H "Authorization: Bearer ${TOKEN}")
	[[ "$code" == "401" ]] || fail "token on another host -> $code, want 401"

	code=$(status "https://b.example.test:8443/elsewhere" \
		-H "Authorization: Bearer ${TOKEN}")
	[[ "$code" == "401" ]] || fail "token on another path -> $code, want 401"

	code=$(status "https://b.example.test:8443/other/page" \
		-H 'Authorization: Bearer not-the-right-key')
	[[ "$code" == "401" ]] || fail "unknown token -> $code, want 401"
	pass "a scoped token passes on its own host and path, and nowhere else"

	# -- 7. per-username failure limit -------------------------------------
	local attempt
	for attempt in $(seq 1 $((MAX_FAILURES - 1))); do
		code=$(status "https://a.example.test:8443${login}" \
			-d "user=${USERNAME}&password=wrong&next=/")
		[[ "$code" == "401" ]] || fail "failure ${attempt} -> $code, want 401"
	done
	code=$("${CURL[@]}" -D "$HEADERS" -o /dev/null -w '%{http_code}' \
		-d "user=${USERNAME}&password=wrong&next=/" \
		"https://a.example.test:8443${login}")
	[[ "$code" == "429" ]] || fail "failure ${MAX_FAILURES} -> $code, want 429"
	grep -qi '^retry-after: [0-9]' "$HEADERS" || fail "429 carries no Retry-After"
	pass "per-username failure limit answers 429 with Retry-After"

	# -- 8. the health path never leaks the application page -------------
	code=$("${CURL[@]}" -o "$BODY" -w '%{http_code}' "https://a.example.test:8443${health}")
	[[ "$code" == "200" || "$code" == "401" ]] ||
		fail "health path through the proxy -> $code, want 200 or the gate's 401"
	grep -q 'BACKEND-OK' "$BODY" && fail "health path leaked the application page"
	if [[ "$code" == "401" ]]; then
		grep -q "action=\"${login}\"" "$BODY" || fail "health 401 body is not the form"
	fi
	pass "health path never returns the application's page"

	"${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null
	printf '=== %s: ok ===\n' "$name"
}

run_suite "default paths" \
	/healthz /_auth/login /_auth/logout \
	Caddyfile formauth.toml

run_suite "mounted under /gate" \
	/gate/health /gate/login /gate/logout \
	Caddyfile.custom-paths formauth-custom-paths.toml

printf '\nAll end-to-end checks passed (both path pairings).\n'
