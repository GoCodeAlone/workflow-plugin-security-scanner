#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 ]]
[[ "$RUNNER_TEMP" == /* && -d "$RUNNER_TEMP" && ! -L "$RUNNER_TEMP" ]]
source_commit=$(git rev-parse HEAD)
[[ "$source_commit" =~ ^[a-f0-9]{40}$ && "$source_commit" == "$GITHUB_SHA" ]]
[[ -z "$(git status --porcelain)" ]]
current_go=$(command -v go)
[[ "$current_go" == /* && -x "$current_go" ]]
work=$(mktemp -d "$RUNNER_TEMP/scanner-grype-dogfood.XXXXXXXX")
# Disposable hosted runner, public source only; never use a shared cache.
# The local DB partially unpacked beyond 3 GiB. Require headroom, cap any
# single output file at 6 GiB and the whole owned tree at 8 GiB (soft 7 GiB).
# Retire compilation caches before the DB is acquired.
active_pid=
# Go module extraction uses read-only directories. Remove only the exact
# invocation-owned caches with Go's own cleanup, never a default HOME cache.
clean_owned_modcache() {
  local cache=$1
  [[ "$cache" == "$work/mod" || "$cache" == "$work/scanmod" ]] || return 1
  [[ ! -L "$cache" ]] || return 1
  [[ -e "$cache" ]] || return 0
  [[ -d "$cache" && "$(realpath -e "$cache")" == "$cache" ]] || return 1
  env -i PATH=/usr/bin:/bin HOME="$work/home" TMPDIR="$work/tmp" \
    GOMODCACHE="$cache" GOPATH="$work/scan-gopath" GOCACHE="$work/scan-cache" \
    GOTOOLCHAIN=local GOWORK=off GOENV=off GOAUTH=off GOPROXY=off GOVCS='*:off' \
    "$current_go" clean -modcache || return 1
  [[ ! -e "$cache" && ! -L "$cache" ]]
}
cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n "$active_pid" ]]; then
    kill -TERM -- "-$active_pid" 2>/dev/null || kill -TERM "$active_pid" 2>/dev/null || :
    sleep 1
    kill -KILL -- "-$active_pid" 2>/dev/null || :
    wait "$active_pid" 2>/dev/null || :
  fi
  cd "$RUNNER_TEMP"
  [[ "$work" == "$RUNNER_TEMP"/scanner-grype-dogfood.* && -d "$work" && ! -L "$work" ]] || exit 1
  local clean_status=0
  clean_owned_modcache "$work/mod" || clean_status=1
  clean_owned_modcache "$work/scanmod" || clean_status=1
  rm -rf -- "$work" || clean_status=1
  (( clean_status == 0 )) || exit 1
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
free_kib() {
  df -Pk "$work" | awk 'NR == 2 { print $4 }'
}
owned_bytes() {
  local value attempt
  for attempt in 1 2 3; do
    if value=$(du -sb -- "$work" 2>/dev/null | cut -f1) && [[ "$value" =~ ^[0-9]+$ ]]; then
      printf '%s\n' "$value"
      return 0
    fi
    sleep 0.1
  done
  return 1
}
run_bounded() {
  local duration=$1; shift
  local used free
  (ulimit -f 6291456; exec setsid timeout --kill-after=5s "$duration" "$@") &
  active_pid=$!
  while kill -0 "$active_pid" 2>/dev/null; do
    if ! used=$(owned_bytes) || ! free=$(free_kib) ||
      [[ ! "$free" =~ ^[0-9]+$ ]] ||
      (( used > 7 * 1024 * 1024 * 1024 || free < 4 * 1024 * 1024 )); then
      printf '%s\n' 'Independent dogfood storage guard refused' >&2
      return 1
    fi
    sleep 0.2
  done
  local status=0
  wait "$active_pid" || status=$?
  active_pid=
  used=$(owned_bytes) || return 1
  free=$(free_kib) || return 1
  [[ "$free" =~ ^[0-9]+$ ]] &&
    (( used <= 8 * 1024 * 1024 * 1024 && free >= 4 * 1024 * 1024 )) ||
    return 1
  return "$status"
}
free=$(free_kib)
[[ "$free" =~ ^[0-9]+$ ]] && (( free >= 12 * 1024 * 1024 )) ||
  { echo 'Insufficient hosted disk for isolated Grype qualification' >&2; exit 1; }
mkdir -p "$work"/{source,public,bin,artifacts,fixtures,db,home,tmp,go-home,go-tmp,cache,mod,gopath,scanmod,scan-gopath,scan-cache}
# Both source copies are the exact ordinary PR checkout tree. Build the
# explicit integration fixture only in the isolated source copy, not the
# normal Go test package inventory or repository worktree.
git archive --format=tar "$source_commit" | tar -xf - -C "$work/source"
git archive --format=tar "$source_commit" | tar -xf - -C "$work/public"
fixture="$work/source/testdata/grype-dogfood/real_grype_dogfood_test.go"
[[ -f "$fixture" && ! -L "$fixture" && ! -e "$work/source/internal/real_grype_dogfood_test.go" ]]
cp -- "$fixture" "$work/source/internal/real_grype_dogfood_test.go"
fixture_sha=$(sha256sum "$fixture" | cut -d' ' -f1)
printf 'source=%s tree=%s dogfood_fixture_sha256=%s\n' "$source_commit" "$(git rev-parse HEAD^{tree})" "$fixture_sha"
go_vars=(env -i PATH=/usr/bin:/bin HOME="$work/go-home" TMPDIR="$work/go-tmp"
  GOCACHE="$work/cache" GOMODCACHE="$work/mod" GOPATH="$work/gopath"
  GOTOOLCHAIN=local GOWORK=off GOENV=off GOAUTH=off
  GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOVCS='*:off'
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
  CGO_ENABLED=0 GOMAXPROCS=2)
[[ "$("${go_vars[@]}" "$current_go" version)" == 'go version go1.27.5 linux/amd64' ]]
cd "$work/source"
run_bounded 8m "${go_vars[@]}" "$current_go" test -mod=readonly -p=2 -c \
  -o "$work/artifacts/dogfood.test" ./internal
cmp "$work/source/go.mod" "$work/public/go.mod"
cmp "$work/source/go.sum" "$work/public/go.sum"
[[ -x "$work/artifacts/dogfood.test" && ! -L "$work/artifacts/dogfood.test" ]]
binary_sha=$(sha256sum "$work/artifacts/dogfood.test" | cut -d' ' -f1)
printf 'dogfood_binary_sha256=%s\n' "$binary_sha"
cd "$work"
clean_owned_modcache "$work/mod"
rm -rf -- "$work/source" "$work/cache" "$work/mod" "$work/gopath" "$work/go-home" "$work/go-tmp"
free=$(free_kib)
[[ "$free" =~ ^[0-9]+$ ]] && (( free >= 12 * 1024 * 1024 )) ||
  { echo 'Insufficient hosted disk after independent build' >&2; exit 1; }
# Immutable official Grype release 486448941, Linux asset 896061407,
# official checksums asset 896062059. The independent digests are from the
# immutable GitHub release API, not the downloaded checksum file alone.
release_url=https://github.com/anchore/grype/releases/download/v0.124.0/
archive_name=grype_0.124.0_linux_amd64.tar.gz
checksums_name=grype_0.124.0_checksums.txt
archive_sha=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe
checksums_sha=42cbbc26798703a3281e72cf008336b01cbcd6c1f1f3884595e1ebe8f6ab6c38
fetch_public() {
  local name=$1 bytes=$2 digest=$3
  run_bounded 3m env -i PATH=/usr/bin:/bin HOME="$work/home" TMPDIR="$work/tmp" \
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --max-time 150 --max-filesize "$bytes" --output "$work/$name" "$release_url$name"
  [[ -f "$work/$name" && ! -L "$work/$name" && "$(stat -c %s "$work/$name")" == "$bytes" ]]
  printf '%s  %s\n' "$digest" "$work/$name" | sha256sum -c -
}
fetch_public "$checksums_name" 1468 "$checksums_sha"
[[ "$(awk -v name="$archive_name" '$2 == name {print $1}' "$work/$checksums_name")" == "$archive_sha" ]]
fetch_public "$archive_name" 33110825 "$archive_sha"
# Verify archive bytes before inspecting a single root-level regular member;
# stream that member into an exclusive owned path, never extract arbitrary names.
tar -tzf "$work/$archive_name" > "$work/members"
[[ "$(grep -xc 'grype' "$work/members")" == 1 ]]
member=$(tar -tvzf "$work/$archive_name" grype)
[[ "$member" == -* && "$member" != *$'\n'* ]]
(umask 077; set -o noclobber; ulimit -f 262144; tar -xOzf "$work/$archive_name" grype > "$work/bin/grype")
[[ -s "$work/bin/grype" && -f "$work/bin/grype" && ! -L "$work/bin/grype" ]]
chmod 0500 "$work/bin/grype"
tool_sha=$(sha256sum "$work/bin/grype" | cut -d' ' -f1)
printf 'grype_executable_sha256=%s\n' "$tool_sha"
rm -- "$work/$archive_name" "$work/$checksums_name" "$work/members"
# Local scanner configuration only, no ambient Git/cloud credentials, no
# third-party source upload, no application-update check. Explicitly update
# a fresh official vulnerability DB, then freeze it for the paired scans.
# Explicit env arrays are also passed through the bounded runner, avoiding
# inherited shell functions or credentials in a child.
grype_vars=(env -i PATH="$work/bin:$(dirname "$current_go"):/usr/bin:/bin" HOME="$work/home" TMPDIR="$work/tmp"
  XDG_CONFIG_HOME="$work/home" XDG_CACHE_HOME="$work/home"
  GOPATH="$work/scan-gopath" GOMODCACHE="$work/scanmod" GOCACHE="$work/scan-cache"
  GOTOOLCHAIN=local GOWORK=off GOENV=off GOAUTH=off
  GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOVCS='*:off'
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
  GRYPE_DB_CACHE_DIR="$work/db" GRYPE_CHECK_FOR_APP_UPDATE=false
  GRYPE_DB_VALIDATE_AGE=true GRYPE_DB_VALIDATE_BY_HASH_ON_START=true
  GRYPE_DB_MAX_ALLOWED_BUILT_AGE=120h GOMAXPROCS=2
  SCANNER_DOGFOOD_GRYPE="$work/bin/grype" SCANNER_DOGFOOD_GRYPE_SHA256="$tool_sha"
  SCANNER_DOGFOOD_ROOT="$work/fixtures" SCANNER_DOGFOOD_PUBLIC_REPO="$work/public")
run_bounded 30s "${grype_vars[@]}" GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_REQUIRE_UPDATE_CHECK=false "$work/bin/grype" version > "$work/version"
grep -Eq '^Version:[[:space:]]+0\.124\.0$' "$work/version"
grep -Eq '^Platform:[[:space:]]+linux/amd64$' "$work/version"
[[ -z "$(find "$work/db" -mindepth 1 -print -quit)" ]]
run_bounded 2m "${grype_vars[@]}" GRYPE_DB_AUTO_UPDATE=true GRYPE_DB_REQUIRE_UPDATE_CHECK=true "$work/bin/grype" db list -o json > "$work/list.json"
jq -e 'type=="array" and length==1 and .[0].status=="active" and (.[0].schemaVersion|startswith("v6.")) and (.[0].built|type=="string") and (.[0].checksum|test("^sha256:[a-f0-9]{64}$"))' "$work/list.json" >/dev/null
run_bounded 8m "${grype_vars[@]}" GRYPE_DB_AUTO_UPDATE=true GRYPE_DB_REQUIRE_UPDATE_CHECK=true "$work/bin/grype" db update
run_bounded 1m "${grype_vars[@]}" GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_REQUIRE_UPDATE_CHECK=false "$work/bin/grype" db status -o json > "$work/before.json"
jq -e '.valid==true and (.schemaVersion|startswith("v6.")) and (.built|type=="string") and (.path|type=="string")' "$work/before.json" >/dev/null
[[ "$(jq -r '.schemaVersion' "$work/before.json")" == "$(jq -r '.[0].schemaVersion' "$work/list.json")" ]]
[[ "$(jq -r '.built' "$work/before.json")" == "$(jq -r '.[0].built' "$work/list.json")" ]]
db_file=$(jq -r '.path' "$work/before.json")
[[ "$db_file" == "$work/db/"*/vulnerability.db && -f "$db_file" && ! -L "$db_file" ]]
[[ "$(realpath -e "$db_file")" == "$db_file" ]]
db_sha=$(sha256sum "$db_file" | cut -d' ' -f1)
jq -c '{schemaVersion,built,valid}' "$work/before.json"
printf 'database_sha256=%s official_listing_checksum=%s\n' "$db_sha" "$(jq -r '.[0].checksum' "$work/list.json")"
[[ "$(sha256sum "$work/artifacts/dogfood.test" | cut -d' ' -f1)" == "$binary_sha" ]]
[[ "$(sha256sum "$work/bin/grype" | cut -d' ' -f1)" == "$tool_sha" ]]
test_status=0
run_bounded 7m "${grype_vars[@]}" GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_REQUIRE_UPDATE_CHECK=false \
  "$work/artifacts/dogfood.test" -test.v -test.count=1 -test.timeout=6m -test.run '^TestGrypeRealTypedDogfood$' > "$work/dogfood.log" 2>&1 || test_status=$?
cat "$work/dogfood.log"
[[ "$test_status" == 0 && -z "$active_pid" ]]
for name in TestGrypeRealTypedDogfood TestGrypeRealTypedDogfood/known-vulnerable TestGrypeRealTypedDogfood/empty-control TestGrypeRealTypedDogfood/public-owned-repository; do
  [[ "$(grep -Ec "^[[:space:]]*--- PASS: ${name} \\(" "$work/dogfood.log")" == 1 ]]
done
[[ "$(grep -Ec '^[[:space:]]*--- PASS:' "$work/dogfood.log")" == 4 ]]
if grep -Eq '^[[:space:]]*--- (FAIL|SKIP):|no tests to run' "$work/dogfood.log"; then
  exit 1
else
  [[ "$?" == 1 ]]
fi
run_bounded 1m "${grype_vars[@]}" GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_REQUIRE_UPDATE_CHECK=false "$work/bin/grype" db status -o json > "$work/after.json"
jq -e '.valid==true' "$work/after.json" >/dev/null
[[ "$(jq -r '.schemaVersion,.built,.path' "$work/before.json")" == "$(jq -r '.schemaVersion,.built,.path' "$work/after.json")" ]]
[[ "$(sha256sum "$db_file" | cut -d' ' -f1)" == "$db_sha" ]]
[[ ! -e "$work/home/go/pkg/mod" && ! -L "$work/home/go/pkg/mod" ]]
clean_owned_modcache "$work/scanmod"
printf 'Real Grype and typed adapter used the same verified database, exact public snapshot, and inert controls.\n'
