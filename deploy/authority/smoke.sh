#!/usr/bin/env bash
set -euo pipefail

image=${1:?pass the built image ID}
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
chmod 755 "$fixture"
mkdir "$fixture/tools"
cp tests/test_analysis_batch_mandate.py tests/test_analysis_batch_listener.py "$fixture/"
cp tools/operational_incidents.py "$fixture/tools/"
# Used by the TLS fixtures, outside the runtime image.
python -m pip install --only-binary=:all: --target "$fixture/deps" 'cryptography==50.0.2'

isolation=(--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges
           --tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777)
rc=0
timeout 20 docker run "${isolation[@]}" "$image" analysis-batch extra > "$fixture/cli.log" 2>&1 || rc=$?
test "$rc" = 2
grep -Fxq 'expected one command: analysis-batch' "$fixture/cli.log"

rc=0
timeout 20 docker run "${isolation[@]}" -e OUF_ANALYSIS_BATCH_PROFILE=relative.json "$image" analysis-batch \
  > "$fixture/cli.log" 2>&1 || rc=$?
test "$rc" = 2
grep -Fxq 'OUF_ANALYSIS_BATCH_PROFILE must be an absolute path' "$fixture/cli.log"

timeout 180 docker run "${isolation[@]}" \
  --mount "type=bind,src=$fixture,dst=/qualification,readonly" \
  -e PYTHONPATH=/app:/qualification:/qualification/deps \
  -e OUF_TEST_AUTHORITY_ENTRYPOINT=/app/entrypoint.py --entrypoint python "$image" \
  -m unittest -v test_analysis_batch_listener test_analysis_batch_mandate
