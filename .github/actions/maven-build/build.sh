#!/usr/bin/env bash
set -euo pipefail

checkpoint=$1
build=$2
profile=maven-ci-v2

if [[ $GITHUB_RUN_ATTEMPT != 1 ]]; then
  if [[ ! -f $checkpoint ]]; then
    echo "::error::Maven retry checkpoint is unavailable. A rerun cannot establish an unused budget."
    exit 1
  fi
  case $(<"$checkpoint") in
    "$profile complete") ;;
    "$profile reserved")
      echo 'checkpoint=true' >> "$GITHUB_OUTPUT"
      echo "::error::The Maven retry budget is reserved by a failed or interrupted build in this CI run."
      exit 1
      ;;
    *)
      echo "::error::Unrecognized Maven retry checkpoint."
      exit 1
      ;;
  esac
fi

mkdir -p "$(dirname "$checkpoint")"
save_state() {
  printf '%s %s\n' "$profile" "$1" > "$checkpoint.tmp"
  mv -f "$checkpoint.tmp" "$checkpoint"
}

# Resolver owns the per-transfer counters. Reserve all five retries up front
# because a new JVM cannot recover those counters after a failed build.
save_state reserved
printf '%s\n' 'checkpoint=true' 'started=true' >> "$GITHUB_OUTPUT"

# The 14-minute build budget includes SDK installation and leaves time for
# checkpoint/cache upload in the shortest Maven job (20 minutes).
# Resolver scales this jittered fallback. Its Retry-After cap spans the whole
# build budget, so an HTTP-directed wait cannot be shortened into a retry.
jittered_interval=$((5000 + RANDOM % 1001))
resolver_args=()
for namespace in connector transport; do
  prefix="-Daether.$namespace.http.retryHandler"
  resolver_args+=("$prefix.count=5" "$prefix.interval=$jittered_interval" "$prefix.intervalMax=840000")
done
resolver_args+=(
  -Daether.connector.http.retryHandler.serviceUnavailable=429,503
  -Daether.transport.http.retryHandler.serviceUnavailable=429,502,503,504
)
export MAVEN_ARGS="${MAVEN_ARGS:+$MAVEN_ARGS }${resolver_args[*]}"

if timeout --kill-after=5s 835s bash -eo pipefail -c "$build"; then
  save_state complete
else
  status=$?
  echo "::error::Maven build exited with status $status. Its retry reservation remains in effect for this CI run."
  exit "$status"
fi
