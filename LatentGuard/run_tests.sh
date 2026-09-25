#!/usr/bin/env bash
# Run every LatentGuard test suite and report one summary.
#
#   bash run_tests.sh            # Python suites inside the ML container
#   bash run_tests.sh --go       # ...plus the Go suites in the proxy image
#
# The Python suites run INSIDE the container on purpose: ml/app is mounted
# there, so this tests the code the running service actually imports, with
# the dependencies it actually has. There is no local Python on the dev box.
set -u
export MSYS_NO_PATHCONV=1   # stop Git Bash rewriting /app/... into a Windows path

ML_CONTAINER="${ML_CONTAINER:-latentguard-ml}"
RUN_GO=0
[ "${1:-}" = "--go" ] && RUN_GO=1

PY_SUITES=(
    app.test_alerts
    app.test_settings
    app.test_password_policy
    app.test_password_reset
    app.rulegen.test_scoring
    app.rulegen.test_rule_severity
)

if ! docker ps --format '{{.Names}}' | grep -qx "$ML_CONTAINER"; then
    echo "ERROR: container '$ML_CONTAINER' is not running."
    echo "       Start the stack first:  docker compose -f infra/docker-compose.yml up -d"
    exit 2
fi

pass_total=0
fail_total=0
failed_suites=()

echo "=== Python suites (in $ML_CONTAINER) ==="
for suite in "${PY_SUITES[@]}"; do
    output="$(docker exec "$ML_CONTAINER" python -m "$suite" 2>&1)"
    status=$?
    # Each suite's last line is "N/M passed"; surface that, not the whole log.
    summary="$(echo "$output" | grep -E '^[0-9]+/[0-9]+ passed$' | tail -1)"
    if [ $status -eq 0 ] && [ -n "$summary" ]; then
        printf "  %-36s %s\n" "$suite" "$summary"
        passed="${summary%%/*}"
        total="${summary#*/}"; total="${total%% *}"
        pass_total=$((pass_total + passed))
        fail_total=$((fail_total + total - passed))
    else
        printf "  %-36s FAILED\n" "$suite"
        echo "$output" | grep -E '^FAIL|Error|Traceback' | sed 's/^/      /' | head -5
        failed_suites+=("$suite")
        fail_total=$((fail_total + 1))
    fi
done

if [ $RUN_GO -eq 1 ]; then
    echo
    echo "=== Go suites (proxy) ==="
    if docker run --rm -v "$(pwd)/proxy:/src" -w /src golang:1.22 go test ./... 2>&1 | tail -20; then
        echo "  go test completed"
    else
        echo "  go test FAILED"
        failed_suites+=("go")
        fail_total=$((fail_total + 1))
    fi
fi

echo
echo "-----------------------------------------------"
if [ ${#failed_suites[@]} -eq 0 ]; then
    echo "ALL GREEN: $pass_total assertions passed"
    exit 0
fi
echo "FAILURES in: ${failed_suites[*]}"
echo "$pass_total passed, $fail_total failed"
exit 1
