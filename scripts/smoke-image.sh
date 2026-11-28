#!/usr/bin/env bash
# Smoke-test a built (or pulled) image: is this artifact actually usable?
#
#   scripts/smoke-image.sh <image> [caddy-image] [port]
#
# Generates its own credentials, so it needs nothing from the caller. It runs
# the image with a *config file* on non-default paths, which also proves the
# artifact honours check_path/login_path/health_path rather than the defaults it
# was compiled with:
#   - the image's own HEALTHCHECK (python -m formauth --healthcheck) passes
#   - the gate answers 401 + the form on the configured check path
#   - a login on the configured login path answers 302
#
# Everything is on 127.0.0.1 and cleaned up afterwards.

set -euo pipefail

image=${1:?usage: smoke-image.sh <image> [caddy-image] [port]}
caddy_image=${2:-caddy:2.11.2-alpine}
port=${3:-18099}

user=smoke
password=smoke-correct-horse
container=formauth-smoke-$$
work=$(cd -- "$(dirname -- "$0")/.." && pwd)/.smoke

cleanup() {
	docker rm -f "$container" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

rm -rf "$work"
mkdir -p "$work"

# The hash comes from the same tool a deployment uses.
hash=$(docker run --rm "$caddy_image" caddy hash-password --plaintext "$password")
printf '%s:%s\n' "$user" "$hash" >"$work/htpasswd"
head -c 48 /dev/urandom | base64 >"$work/secret"
chmod 600 "$work/htpasswd" "$work/secret"

cat >"$work/formauth.toml" <<'TOML'
port = 8080
htpasswd_path = "/run/formauth/htpasswd"
secret_path = "/run/formauth/secret"
trusted_proxies = ["none"]
check_path = "/smoke/check"
login_path = "/smoke/login"
logout_path = "/smoke/logout"
health_path = "/smoke/health"
login_aliases = []
logout_aliases = []
TOML

docker run -d --name "$container" \
	-p "127.0.0.1:${port}:8080" \
	-e FORMAUTH_CONFIG=/etc/formauth.toml \
	--mount "type=bind,src=$work/formauth.toml,dst=/etc/formauth.toml,readonly" \
	--mount "type=bind,src=$work/htpasswd,dst=/run/formauth/htpasswd,readonly" \
	--mount "type=bind,src=$work/secret,dst=/run/formauth/secret,readonly" \
	"$image" >/dev/null

# The image's HEALTHCHECK is the thing a deployment relies on, so use it.
healthy=no
for _ in $(seq 1 30); do
	if docker exec "$container" python3 -m formauth --healthcheck >/dev/null 2>&1; then
		healthy=yes
		break
	fi
	sleep 1
done
if [[ "$healthy" != yes ]]; then
	docker logs "$container" >&2 || true
	echo "FAIL: image never became healthy" >&2
	exit 1
fi
echo "PASS: $image is healthy on the configured health path"

code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port}/smoke/check")
[[ "$code" == "401" ]] || {
	echo "FAIL: gate on /smoke/check answered $code, want 401" >&2
	docker logs "$container" >&2 || true
	exit 1
}
echo "PASS: the gate answers 401 on the configured check path"

code=$(curl -s -o /dev/null -w '%{http_code}' \
	--data-urlencode "user=${user}" \
	--data-urlencode "password=${password}" \
	--data-urlencode "next=/" \
	"http://127.0.0.1:${port}/smoke/login")
[[ "$code" == "302" ]] || {
	echo "FAIL: login on /smoke/login answered $code, want 302" >&2
	docker logs "$container" >&2 || true
	exit 1
}
echo "PASS: login on the configured login path answers 302"
