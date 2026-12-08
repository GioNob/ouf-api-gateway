#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

action=.github/actions/maven-build
fixture=$(mktemp -d)
trap 'rm -f "$fixture/"{output,state,state.tmp,dependency.jar,unexpected,args}; rmdir "$fixture"' EXIT
export OUF_MAVEN_FIXTURE=$fixture GITHUB_OUTPUT=$fixture/output GITHUB_RUN_ATTEMPT=1

fail() {
  echo "$1" >&2
  exit 1
}

build() {
  bash "$action/build.sh" "$fixture/state" "$1"
}

# A cold build can finish some downloads before Resolver exhausts its retries.
if build 'touch "$OUF_MAVEN_FIXTURE/dependency.jar"; echo "status code: 429"; exit 42' > /dev/null; then
  fail 'an exhausted build must fail'
else
  [[ $? == 42 ]] || fail 'the build failure status was lost'
fi
[[ -f $fixture/dependency.jar && $(<"$fixture/state") == 'maven-ci-v2 reserved' ]]
grep -qx 'checkpoint=true' "$GITHUB_OUTPUT"
grep -qx 'started=true' "$GITHUB_OUTPUT"
# The workflow must publish both outputs after failure, even on a cold cache.
grep -Fq "if: always() && steps.build.outputs.checkpoint == 'true'" "$action/action.yml"
partial_save=$(sed -n '/name: Preserve partial Maven downloads/,/name: Save completed Maven dependency cache/p' "$action/action.yml")
grep -Fq "if: always() && steps.build.outputs.started == 'true' && steps.build.outcome != 'success'" <<< "$partial_save"
grep -Fq 'uses: actions/cache/save@v4' <<< "$partial_save"
grep -Fq 'path: /home/runner/.m2/repository' <<< "$partial_save"
grep -Fq -- '-partial-${{ github.run_id }}-${{ github.run_attempt }}' <<< "$partial_save"
[[ $(grep -Fc 'uses: ./.github/actions/maven-build' .github/workflows/ci.yml) == 4 ]]

# Reruns preserve the reservation without launching a fresh Resolver.
: > "$GITHUB_OUTPUT"
if GITHUB_RUN_ATTEMPT=2 build 'touch "$OUF_MAVEN_FIXTURE/unexpected"' > /dev/null; then
  fail 'a rerun accepted an exhausted retry reservation'
fi
[[ ! -e $fixture/unexpected && $(<"$fixture/state") == 'maven-ci-v2 reserved' ]]
grep -qx 'checkpoint=true' "$GITHUB_OUTPUT"
if grep -qx 'started=true' "$GITHUB_OUTPUT"; then
  fail 'the exhausted rerun reported a new build'
fi
: > "$GITHUB_OUTPUT"
rm "$fixture/state"
if GITHUB_RUN_ATTEMPT=2 build 'touch "$OUF_MAVEN_FIXTURE/unexpected"' > /dev/null; then
  fail 'a rerun accepted a missing checkpoint'
fi
[[ ! -e $fixture/unexpected ]]

# Both Resolver versions get the same jittered fallback, with Retry-After
# allowed up to the overall build budget. Across builds the delay varies.
first_interval=
varied=false
for _ in {1..8}; do
  build 'printf "%s\n" "$MAVEN_ARGS" > "$OUF_MAVEN_FIXTURE/args"'
  args=$(<"$fixture/args")
  [[ $args =~ aether\.connector\.http\.retryHandler\.interval=([0-9]+) ]] || fail 'missing fallback interval'
  interval=${BASH_REMATCH[1]}
  (( interval >= 5000 && interval <= 6000 )) || fail 'jitter exceeded 20%'
  [[ $args == *"aether.transport.http.retryHandler.interval=$interval "* ]]
  for namespace in connector transport; do
    [[ $args == *"aether.$namespace.http.retryHandler.intervalMax=840000 "* ]]
    [[ $args == *"aether.$namespace.http.retryHandler.count=5 "* ]]
  done
  first_interval=${first_interval:-$interval}
  if [[ $interval != "$first_interval" ]]; then
    varied=true
  fi
done
[[ $varied == true ]] || fail 'fallback interval was deterministic'

# A rerun after a successful Maven stage may rebuild local outputs.
GITHUB_RUN_ATTEMPT=2 build 'true'
[[ $(<"$fixture/state") == 'maven-ci-v2 complete' ]]
