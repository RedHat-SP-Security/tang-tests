#!/bin/bash
# Shared helpers for the tang PQC test scenarios.
#
# Sourced by the tang sanity tests that carry ML-KEM verification phases.
# Must be sourced after beakerlib (uses rlLogInfo / rlFail).

# Detects whether the running tang server supports the PQC endpoints by
# probing /version. Sets the global PQC_ENABLED to true or false:
#
#   200 + hybrid_recovery: true   → PQC_ENABLED=true  (phases run)
#   200 + valid JSON, no feature  → PQC_ENABLED=false (legitimate skip)
#   200 + invalid JSON            → rlFail (broken build)
#   404                           → PQC_ENABLED=false (pre-PQC build, skip)
#   any other HTTP status / error → rlFail (server error)
#
# The tang server URL is the first argument (e.g. "http://localhost:80").
# Returns 0 when PQC is enabled, 1 otherwise.
pqc_gate() {
    local tang_url="$1"

    PQC_ENABLED=false
    VERSION_HTTP="$(curl -sS -o version.json -w '%{http_code}' "${tang_url}/version" 2>/dev/null || echo 000)"

    if [ "${VERSION_HTTP}" = "200" ]; then
        if jq -e '.features.hybrid_recovery == true' version.json >/dev/null 2>&1; then
            PQC_ENABLED=true
        elif jq -e . version.json >/dev/null 2>&1; then
            : # valid JSON, feature absent → legitimate skip
        else
            rlFail "tang /version returned 200 but the body is not valid JSON"
        fi
        rm -f version.json
    elif [ "${VERSION_HTTP}" != "404" ]; then
        rlFail "tang /version returned HTTP ${VERSION_HTTP}: expected 200 (PQC) or 404 (pre-PQC)"
    fi

    ${PQC_ENABLED} || rlLogInfo "tang does not report hybrid_recovery: the PQC phase will not run"
    ${PQC_ENABLED}
}
