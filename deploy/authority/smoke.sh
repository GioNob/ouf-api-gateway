#!/usr/bin/env bash
# GW-58D-06. Run from the tested checkout on the Linux CI runner.
set -euo pipefail
umask 077
image=${1:?expected local image tag}
root=$(mktemp -d)
authority=
adapter=
source_api=
analysis_batch=
cleanup() {
  for id in "$authority" "$adapter" "$source_api" "$analysis_batch"; do
    if [[ -n "$id" ]]; then docker rm -f "$id" >/dev/null; fi
  done
  if [[ -d "$root/source-api" ]]; then
    sudo chown -R "$(id -u):$(id -g)" "$root/source-api"
  fi
  rm -rf -- "$root"
}
trap cleanup EXIT
# Name the failing check and show the captured container output (no secrets are logged).
trap 'echo "::error::smoke failed at line $LINENO"; for f in "$root"/*.log; do [[ -f $f ]] && { echo "== $f"; cat "$f"; }; done' ERR
mkdir -p "$root"/{pki,config,authority-store,iam-store,batch-pki,batch-secret}
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=fixture-ca \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$root/ca.key" -out "$root/pki/ca.pem" 2>/dev/null
issue() {
  local name=$1 purpose=$2 san=$3
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$name" \
    -keyout "$root/pki/$name.key" -out "$root/$name.csr" 2>/dev/null
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' \
    "extendedKeyUsage=$purpose" "subjectAltName=$san" 'authorityKeyIdentifier=keyid' 'subjectKeyIdentifier=hash' \
    > "$root/$name.ext"
  openssl x509 -req -days 1 -in "$root/$name.csr" -CA "$root/pki/ca.pem" \
    -CAkey "$root/ca.key" -CAserial "$root/ca.srl" -CAcreateserial -out "$root/pki/$name.pem" \
    -extfile "$root/$name.ext" 2>/dev/null
}
issue server serverAuth DNS:localhost
issue gateway clientAuth URI:urn:fixture:gateway
issue observer clientAuth URI:urn:fixture:observer
issue batch-mcp clientAuth URI:urn:fixture:batch-mcp
issue batch-relay clientAuth URI:urn:fixture:batch-relay
openssl verify -x509_strict -purpose sslserver -CAfile "$root/pki/ca.pem" "$root/pki/server.pem"
openssl verify -x509_strict -purpose sslclient -CAfile "$root/pki/ca.pem" \
  "$root"/pki/{gateway,observer,batch-mcp,batch-relay}.pem
python -m deploy.authority.smoke_config "$root"

# Give the service group read access only to the material it needs.
mkdir "$root/server" "$root/authority-pki" "$root/authority-secret" "$root/iam-secret"
openssl rand -hex 32 > "$root/authority-secret/delegation"
openssl rand -hex 32 > "$root/iam-secret/resource-server"
cp "$root"/pki/{server.pem,server.key,ca.pem} "$root/server/"
cp "$root"/server/* "$root/authority-pki/"
cp "$root"/pki/{gateway.pem,gateway.key} "$root/authority-pki/"
cp "$root"/pki/{server.pem,server.key,ca.pem,gateway.pem,gateway.key} "$root/batch-pki/"
for dir in "$root"/{server,authority-pki,config,authority-store,iam-store,authority-secret,iam-secret,batch-pki,batch-secret}; do
  sudo chgrp -R 65532 "$dir"
  chmod -R g+rX "$dir"
done
chmod 2770 "$root"/{authority-store,iam-store}
chmod g+w "$root"/{authority-store/gateway.db,iam-store/iam.db}
hardened=(--read-only --tmpfs /tmp:rw,nosuid,nodev,noexec --cap-drop ALL --security-opt no-new-privileges)
common=("${hardened[@]}"
        -v "$root/config:/config:ro" -e OUF_HOST_ADDRESS=0.0.0.0 -e OUF_HOST_PORT=8443
        -e OUF_HOST_CERT_FILE=/pki/server.pem -e OUF_HOST_KEY_FILE=/pki/server.key
        -e OUF_HOST_PROCESSES=1 -e OUF_HOST_THREADS=8 -e OUF_HOST_CONNECTIONS=8)
auth=(-v "$root/authority-pki:/pki:ro" -v "$root/authority-store:/state" -v "$root/authority-secret:/credential:ro")
iam=(-v "$root/server:/pki:ro" -v "$root/iam-store:/state" -v "$root/iam-secret:/credential:ro"
     -e OUF_KEYCLOAK_DECISIONS_CONFIG=/config/iam.json -e OUF_HOST_CLIENT_CA_FILE=/pki/ca.pem
     -e OUF_HOST_IDENTITY_FIELD=san-uri -e OUF_HOST_PROBE_PRINCIPAL=urn:fixture:observer)
rc=0
timeout 20 docker run --rm "${common[@]}" "${auth[@]}" -e OUF_ANALYSIS_CONFIG=/config/mismatch.json \
  "$image" authority >"$root/mismatch.log" 2>&1 || rc=$?
[[ $rc == 2 ]]
grep -Fxq AUTHORITY_HOSTING_MISMATCH "$root/mismatch.log"

authority=$(docker run -d -p 127.0.0.1::8443 "${common[@]}" "${auth[@]}" \
  -e OUF_ANALYSIS_CONFIG=/config/authority.json "$image" authority)
adapter=$(docker run -d -p 127.0.0.1::8443 "${common[@]}" "${iam[@]}" "$image" iam-adapter)
url() {
  local binding
  binding=$(docker port "$1" 8443/tcp)
  printf 'https://localhost:%s' "${binding##*:}"
}
metrics="$(url "$authority")/metrics"
decisions="$(url "$adapter")/decisions"
curl_opts=(--silent --ipv4 --noproxy '*' --max-time 3 --cacert "$root/pki/ca.pem")
client=(--cert "$root/pki/gateway.pem" --key "$root/pki/gateway.key")
post=(-H 'Content-Type: application/json' --data '{}')
# This handler checks gatewayTlsPrincipal before validating the payload.
probe() {
  curl "${curl_opts[@]}" --tlsv1.3 -o "$root/body" -w '%{http_code}' "${post[@]}" "$@" "$decisions"
}
for attempt in {1..30}; do
  if curl "${curl_opts[@]}" --tlsv1.3 --fail "$metrics" >"$root/metrics" &&
     [[ $(probe "${client[@]}") == 400 ]]; then break; fi
  for id in "$authority" "$adapter"; do
    if [[ $(docker inspect -f '{{.State.Running}}' "$id") != true ]]; then docker logs "$id"; exit 1; fi
  done
  sleep 1
done
grep -Fq 'gateway_analysis_slot_limit{service="analysis_mandate",traffic_class="control"} 2' "$root/metrics"
if curl "${curl_opts[@]}" --tls-max 1.2 "$metrics" >/dev/null; then exit 1; fi
spoof=(-H 'Remote-User: forged' -H 'SSL-Client-Verify: FAILURE')
[[ $(probe "${client[@]}" "${spoof[@]}") == 400 ]]
grep -Fq ANALYSIS_INPUT_INVALID "$root/body"
[[ $(probe --cert "$root/pki/observer.pem" --key "$root/pki/observer.key" \
  -H 'Remote-User: urn:fixture:gateway' -H 'SSL-Client-Verify: SUCCESS') == 403 ]]
grep -Fq ANALYSIS_AUTHORITY_DENIED "$root/body"
rc=0
code=$(probe -H 'Remote-User: urn:fixture:gateway' -H 'SSL-Client-Verify: SUCCESS') || rc=$?
[[ $rc != 0 && $code == 000 ]]
[[ $(probe "${client[@]}") == 400 ]]

# GW-58I-05. Both stores and file-backed credentials are local; peers are offline.
ready() {
  local container=$1
  shift
  curl "${curl_opts[@]}" --tlsv1.3 -o "$root/body" -w '%{http_code}' "$@" "$(url "$container")/health/ready"
}
[[ $(ready "$authority") == 204 && ! -s "$root/body" ]]
[[ $(ready "$adapter" --cert "$root/pki/observer.pem" --key "$root/pki/observer.key") == 204 && ! -s "$root/body" ]]
[[ $(ready "$adapter" "${client[@]}" -H 'Remote-User: urn:fixture:observer') == 403 ]]
rc=0
code=$(ready "$adapter" -H 'Remote-User: urn:fixture:observer' -H 'SSL-Client-Verify: SUCCESS') || rc=$?
[[ $rc != 0 && $code == 000 ]]
# Readiness is polled: wait up to 5 s for each transition and report what was observed.
expect_ready() {
  local want=$1 container=$2 seen=() code
  shift 2
  for _ in 1 2 3 4 5; do
    code=$(ready "$container" "$@") || true
    seen+=("$code")
    if [[ $code == "$want" && ! -s "$root/body" ]]; then
      echo "readiness expected $want, observed ${seen[*]}"
      return 0
    fi
    sleep 1
  done
  echo "readiness expected $want, observed ${seen[*]}"
  ls -ldn "$root"/{authority-store,iam-store}
  ls -ln "$root"/{authority-store,iam-store}
  return 1
}
chmod a-w "$root/authority-store/gateway.db"
expect_ready 503 "$authority"
# SQLite recreates -shm with the database file's mode while it is read-only, owned by
# the service user: restoring write access covers every file of the store.
sudo chmod ug+w "$root"/authority-store/gateway.db*
expect_ready 204 "$authority"
# GW-58IB-01. The adapter's database file remains writable throughout.
# Its rollback journal must be created in the store directory.
observer=(--cert "$root/pki/observer.pem" --key "$root/pki/observer.key")
chmod g-w "$root/iam-store"
expect_ready 503 "$adapter" "${observer[@]}"
chmod g+w "$root/iam-store"
expect_ready 204 "$adapter" "${observer[@]}"
for id in "$authority" "$adapter"; do
  docker inspect "$id" | python -c '
import json, sys
from pathlib import Path
c, = json.load(sys.stdin)
assert c["HostConfig"]["ReadonlyRootfs"] and "/tmp" in c["HostConfig"]["Tmpfs"]
assert all(m["Type"] == "bind" for m in c["Mounts"])
assert any(m["Destination"] == "/credential" and not m["RW"] for m in c["Mounts"])
for path in sys.argv[1:]:
    value = Path(path).read_text().strip()
    assert not any(value in entry for entry in c["Config"]["Env"])
' "$root/authority-secret/delegation" "$root/iam-secret/resource-server"
done

# M5. This probe validates the private DSN file without connecting to PostgreSQL.
mkdir -p "$root/source-api"/{config,state,secrets,trust}
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext 'subjectAltName=DNS:localhost' -keyout "$root/source-api/config/tls.key" \
  -out "$root/pki/source-api.pem" 2>/dev/null
cp "$root/pki/source-api.pem" "$root/source-api/config/tls.pem"
cp tests/fixtures/source-api-binding-registry-example.json "$root/source-api/config/registry.json"
chmod 600 "$root/source-api/config/registry.json"
openssl rand -hex 32 > "$root/source-api/config/receipt.key"
printf '%s\n' 'host=quota.example.invalid dbname=fixture' > "$root/source-api/config/rate-database"
cat > "$root/source-api/config/adapter.json" <<'JSON'
{
  "listenAddress": "0.0.0.0",
  "listenPort": 8443,
  "maxWorkers": 4,
  "requestTimeoutSeconds": 10,
  "fetchPath": "/internal/sources/v1/fetch",
  "admission": {
    "installation": "fixture",
    "issuer": "https://iam.example.invalid/realms/ouf",
    "audience": "ouf-gateway",
    "scope": "ouf.source.api.fetch",
    "workloads": {"INGESTION": "ouf-ingestion", "ONBOARDING": "ouf-onboarding"}
  },
  "receiptKeyFile": "/config/receipt.key",
  "registryFile": "/config/registry.json",
  "secretsDirectory": "/secrets",
  "trustDirectory": "/trust",
  "stateDirectory": "/state",
  "tlsCertificateFile": "/config/tls.pem",
  "tlsPrivateKeyFile": "/config/tls.key",
  "rateDatabaseFile": "/config/rate-database"
}
JSON
sudo chown -R 65532:65532 "$root/source-api"
source_mounts=(-v "$root/source-api/config:/config:ro" -v "$root/source-api/state:/state:rw"
               -v "$root/source-api/secrets:/secrets:ro" -v "$root/source-api/trust:/trust:ro"
               -e OUF_SOURCE_API_CONFIGURATION=/config/adapter.json)
rc=0
timeout 20 docker run --rm "${hardened[@]}" "${source_mounts[@]}" \
  "$image" source-api-adapter extra >"$root/source-api-args.log" 2>&1 || rc=$?
[[ $rc == 2 ]]
source_api=$(docker run -d -p 127.0.0.1::8443 "${hardened[@]}" "${source_mounts[@]}" \
  "$image" source-api-adapter)
if ! expect_ready 204 "$source_api" --cacert "$root/pki/source-api.pem"; then
  docker logs "$source_api"
  exit 1
fi

# D-104. All peers are offline. Resolve the fixture names to the container's own
# loopback so the readiness probe never uses external DNS.
batch_mounts=(-v "$root/config:/config:ro" -v "$root/batch-pki:/pki:ro" -v "$root/batch-secret:/credential:ro")
batch_hosts=()
for peer in authorization rights mcp-state semantic; do
  batch_hosts+=(--add-host "$peer.invalid:127.0.0.1")
done
rc=0
timeout 20 docker run --rm "${hardened[@]}" "$image" analysis-batch extra >"$root/batch-args.log" 2>&1 || rc=$?
[[ $rc == 2 ]]
grep -Fxq 'expected one command: authority | iam-adapter | source-api-adapter | analysis-batch' "$root/batch-args.log"
rc=0
timeout 20 docker run --rm "${hardened[@]}" -e OUF_ANALYSIS_BATCH_PROFILE=relative.json \
  "$image" analysis-batch >"$root/batch-profile.log" 2>&1 || rc=$?
[[ $rc == 2 ]]
grep -Fxq 'OUF_ANALYSIS_BATCH_PROFILE must be an absolute path' "$root/batch-profile.log"
analysis_batch=$(docker run -d -p 127.0.0.1::8443 "${hardened[@]}" --user 65532:65532 \
  "${batch_mounts[@]}" "${batch_hosts[@]}" -e OUF_ANALYSIS_BATCH_PROFILE=/config/analysis-batch.json \
  "$image" analysis-batch)
batch_url=$(url "$analysis_batch")
for attempt in {1..30}; do
  live=$(curl "${curl_opts[@]}" --tlsv1.3 -o "$root/body" -w '%{http_code}' "$batch_url/health/live") || true
  if [[ $live == 204 ]]; then break; fi
  if [[ $(docker inspect -f '{{.State.Running}}' "$analysis_batch") != true ]]; then
    docker logs "$analysis_batch"
    exit 1
  fi
  sleep 1
done
[[ $live == 204 && ! -s "$root/body" ]]
[[ $(ready "$analysis_batch") == 503 && ! -s "$root/body" ]]
[[ $(curl "${curl_opts[@]}" --tlsv1.3 -o "$root/body" -w '%{http_code}' "${post[@]}" \
  "$batch_url/internal/analysis-batch/v1/issue") == 403 ]]
grep -Fq ANALYSIS_WORKLOAD_PROOF_REQUIRED "$root/body"
