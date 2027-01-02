#!/usr/bin/env bash
# Historical host test-only adapter to the actual official pinned scanner.
# It accepts only our local rule and the two owned synthetic source folders.
set -euo pipefail
root=${SCANNER_COMPAT_FIXTURE_ROOT:?missing fixture root}
[[ "$root" =~ ^/[A-Za-z0-9._/-]+$ && -d "$root" && ! -L "$root" && -O "$root" ]]
test "$(realpath -- "$root")" = "$root"
owner=$(basename "$(dirname "$(dirname "$root")")")
[[ "$owner" =~ ^scanner-compat\.[A-Za-z0-9]+$ ]]
if [[ "$#" -eq 1 && "$1" == --version ]]; then
  :
elif [[ "$#" -eq 7 && "$1" == scan && "$2" == --json && "$3" == --strict &&
        "$4" == --config && "$5" == "$root/rule.yml" && "$6" == -- &&
        ( "$7" == "$root/positive" || "$7" == "$root/clean" ) ]]; then
  :
else
  echo 'unexpected historical scanner fixture invocation' >&2
  exit 1
fi
# Do not mount the checkout, credentials, Docker socket or other host paths.
# The qualified tool sees identical absolute fixture paths; argv is unchanged.
exec docker run --rm --pull never --platform linux/amd64 --network none \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --label "org.gocodealone.scanner-compat=$owner" \
  --memory 2g --cpus 2 --pids-limit 256 \
  --tmpfs /tmp:rw,nosuid,nodev,size=256m \
  --user "$(id -u):$(id -g)" --env HOME=/tmp \
  --env SEMGREP_SEND_METRICS=off --env SEMGREP_ENABLE_VERSION_CHECK=0 \
  --mount "type=bind,source=$root,target=$root,readonly" --workdir "$root" \
  --entrypoint semgrep semgrep/semgrep@sha256:0c0fe9fef107f51e1f5b14be4214f6763da376af817efef17e30a859671dbdf9 "$@"
