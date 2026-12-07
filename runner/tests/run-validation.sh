#!/usr/bin/env bash
# Exercise the runner with a fake auditor; no database or network is used.
# Requires bash + jq (both are present in the runner image).
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/bin" "$work/lib" "$work/out" "$work/profile"
cp "$repo_root/runner/lib/db-connect.sh" "$work/lib/db-connect.sh"
# Isolate the generated-input path and keep the fake auditor ahead of installed
# CINC executables when this suite runs inside the runner image.
sed -e "s|/tmp/inputs.yml|$work/inputs.yml|g" -e '/^export PATH=/d' \
    "$repo_root/runner/run-validation.sh" >"$work/run-validation.sh"
printf '{}\n' >"$work/profile/rds-inputs.yml"
cat >"$work/bin/cinc-auditor" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = version ]; then
    echo fixture
    exit 0
fi
printf '%s\n' "$@" >"$TEST_ARGS"
for arg in "$@"; do
    case "$arg" in
        json:*) printf '%s\n' "$TEST_REPORT" >"${arg#json:}" ;;
    esac
done
printf '%b\n' "$TEST_STDOUT"
exit "$TEST_STATUS"
EOF
chmod +x "$work/bin/cinc-auditor"

export PATH="$work/bin:$PATH"
export DB_USER=fixture DB_PASSWORD=fixture DB_HOST=127.0.0.1 DB_PORT=1521
export DB_SERVICE=FREEPDB1 ORAQUERY_TLS=disable VCAP_SERVICES=''
export PROFILE_SOURCE="$work/profile" OUT_DIR="$work/out" VENDOR_CACHE="$work/cache"
export TEST_ARGS="$work/args" TEST_REPORT='{"profiles":[],"fixture":"preserved"}'
export JSON_OUTPUT='' CONTROLS='' INPUT_FILE='' SKIP_CUSTOMER_CONTROLS=''
export TEST_STDOUT TEST_STATUS RUN_LABEL

fail() { echo "FAIL: $*" >&2; exit 1; }

run_case() {
    RUN_LABEL="$1"
    shift
    actual_status=0
    bash "$work/run-validation.sh" "$@" >"$work/stdout" 2>"$work/stderr" || actual_status=$?
    [ "$actual_status" -eq "$expected_status" ] || {
        cat "$work/stderr" >&2
        fail "$RUN_LABEL: expected exit $expected_status, got $actual_status"
    }
    # tee must preserve the auditor's output, including any color escapes.
    printf '%b\n' "$TEST_STDOUT" >"$work/expected-stdout"
    tail -n "$(wc -l <"$work/expected-stdout")" "$work/stdout" >"$work/actual-stdout"
    cmp "$work/expected-stdout" "$work/actual-stdout" || fail "$RUN_LABEL: stdout changed"
    [ -z "$(find "$work/out" -name '.validation-*' -print)" ] || fail "temporary report files remain"
}

assert_summary() {
    local report
    report="$(sed -n 's/^JSON_REPORT_PATH=//p' "$work/stderr")"
    jq -e --argjson expected "$1" \
        '.summary == $expected and .profiles == [] and .fixture == "preserved"' \
        "$report" >/dev/null || fail "$RUN_LABEL: wrong summary or changed report"
    jq -e '.report and .timestamp_utc' "${report%.json}.meta.json" >/dev/null
    echo "PASS: $RUN_LABEL"
}

TEST_STDOUT='Profile Summary: 26 successful controls, 0 control failures, 63 controls skipped\nTest Summary: 49 successful, 0 failures, 63 skipped'
TEST_STATUS=101 expected_status=101
run_case requested-example --json
assert_summary '{"profile":{"success":26,"failure":0,"skipped":63},"test":{"success":49,"failure":0,"skipped":63}}'

TEST_STDOUT='\033[32mProfile Summary: 1 successful control, 1 control failure, 1 control skipped\033[0m\n\033[31mTest Summary: 2 successful, 1 failure, 1 skipped\033[0m'
TEST_STATUS=100 expected_status=100
run_case colored-failures --json --controls SV-fixture
assert_summary '{"profile":{"success":1,"failure":1,"skipped":1},"test":{"success":2,"failure":1,"skipped":1}}'
grep -Fx -- '--controls' "$work/args" >/dev/null
grep -Fx -- 'SV-fixture' "$work/args" >/dev/null

TEST_STDOUT='Profile Summary: 0 successful controls, 0 control failures, 0 controls skipped\nTest Summary: 0 successful, 0 failures, 0 skipped'
TEST_STATUS=0 expected_status=0 JSON_OUTPUT=1
run_case empty-env-enabled
assert_summary '{"profile":{"success":0,"failure":0,"skipped":0},"test":{"success":0,"failure":0,"skipped":0}}'
JSON_OUTPUT=''

TEST_STATUS=100 expected_status=100
run_case cli-only
if grep -q '^JSON_REPORT_PATH=' "$work/stderr" || grep -q '^json:' "$work/args"; then
    fail 'CLI-only run requested JSON'
fi
echo 'PASS: cli-only'

TEST_STDOUT='auditor failed before producing summaries'
TEST_STATUS=2 expected_status=2
run_case auditor-error --json
echo 'PASS: auditor-error'

TEST_STATUS=0 expected_status=1
run_case missing-summary --json
report="$(sed -n 's/^JSON_REPORT_PATH=//p' "$work/stderr")"
[ "$(cat "$report")" = "$TEST_REPORT" ] || fail 'original report changed on missing summary'
grep -q 'could not add the CLI summary' "$work/stderr"
echo 'PASS: missing-summary'

TEST_STDOUT='Profile Summary: 1 successful control, 0 control failures, 0 controls skipped\nTest Summary: 1 successful, 0 failures, 0 skipped'
TEST_REPORT='invalid JSON'
run_case invalid-json --json
report="$(sed -n 's/^JSON_REPORT_PATH=//p' "$work/stderr")"
[ "$(cat "$report")" = "$TEST_REPORT" ] || fail 'original malformed report changed'
grep -q 'could not add the CLI summary' "$work/stderr"
echo 'PASS: invalid-json'

TEST_REPORT=''
run_case empty-json --json
grep -q 'could not add the CLI summary' "$work/stderr"
echo 'PASS: empty-json'

TEST_REPORT='{"profiles":[],"fixture":"preserved"}'
TEST_STDOUT="$TEST_STDOUT\n$TEST_STDOUT"
run_case ambiguous-summary --json
grep -q 'could not add the CLI summary' "$work/stderr"
echo 'PASS: ambiguous-summary'
