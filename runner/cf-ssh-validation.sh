#!/bin/bash

skip_customer_controls_expect_no_failure() {
    /usr/local/bin/run-validation.sh --skip-customer-controls --json
    local profile_failures
    profile_failures=$(cat /out/*Z.json | jq -r '.summary.profile.failure')
    local test_failures
    test_failures=$(cat /out/*Z.json | jq -r '.summary.test.failure')
    local return_code=0
    if [[ $profile_failures -ne 0 ]]; then
        echo "ERROR: skip_customer_controls_expect_no_failure - Unexpected profile failures. Count = $profile_failures"
        return_code=1
    fi
    if [[ $test_failures -ne 0 ]]; then
        echo "ERROR: skip_customer_controls_expect_no_failure - Unexpected test failures. Count = $test_failures"
        return_code=1
    fi
    rm -fr /out/*.json
    return $return_code
}

all_controls_expect_failures() {
    /usr/local/bin/run-validation.sh --json
    local profile_failures
    profile_failures=$(cat /out/*Z.json | jq -r '.summary.profile.failure')
    local test_failures
    test_failures=$(cat /out/*Z.json | jq -r '.summary.test.failure')
    local return_code=0
    if [[ $profile_failures -eq 0 ]]; then
        echo "ERROR: all_controls_expect_failures - Expected profile failures. Found none."
        return_code=1
    fi
    if [[ $test_failures -eq 0 ]]; then
        echo "ERROR: all_controls_expect_failures - Expected test failures. Found none."
        return_code=1
    fi
    rm -fr /out/*.json
    return $return_code
}

all_controls_expect_no_failure() {
    /usr/local/bin/run-validation.sh --json
    local profile_failures
    profile_failures=$(cat /out/*Z.json | jq -r '.summary.profile.failure')
    local test_failures
    test_failures=$(cat /out/*Z.json | jq -r '.summary.test.failure')
    local return_code=0
    if [[ $profile_failures -ne 0 ]]; then
        echo "ERROR: all_controls_expect_no_failure - Unexpected profile failures. Count = $profile_failures"
        return_code=1
    fi
    if [[ $test_failures -ne 0 ]]; then
        echo "ERROR: all_controls_expect_no_failure - Unexpected test failures. Count = $test_failures"
        return_code=1
    fi
    rm -fr /out/*.json
    return $return_code
}


case "$1" in
    --skip-customer-controls-expect-no-failure)
        skip_customer_controls_expect_no_failure
        exit $?
        ;;
    --all-controls-expect-failures)
        all_controls_expect_failures
        exit $?
        ;;
    --all-controls-expect-no-failure)
        all_controls_expect_no_failure
        exit $?
        ;;
    *)
        echo "cf-ssh-validation <option>" >&2
        echo "    --skip-customer-controls-expect-no-failure" >&2
        echo "    --all-controls-expect-failures" >&2
        echo "    --all-controls-expect-no-failure" >&2
        exit 2
        ;;
esac
