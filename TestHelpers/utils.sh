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
    VERSION_HTTP="$(curl -sS --max-time 30 -o version.json -w '%{http_code}' "${tang_url}/version" 2>/dev/null || echo 000)"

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

# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
# Shared client scaffolding for the hybrid /rec-kem tests
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

# Constants of the hybrid-v1 wire format implemented by the PQC tang
# (latchset/tang#165, src/pqc.h). They are asserted, not discovered: if
# the protocol moves to a new version, the rec-kem tests must be
# updated with it rather than silently pass against a changed protocol.
KEM_ALG="ML-KEM-768"
SUITE="ECMR+${KEM_ALG}"
KEM_VERSION="hybrid-v1"
DIR_REQUEST="clevis-to-tang"
DIR_RESPONSE="tang-to-clevis"

# Fetch both advertisements from the running tang, verify the KEM
# advertisement signature and extract the recovery keys. Sets the
# kem_kid, exc_kid and sig_thp globals and writes adv-kem.jws,
# adv-kem-payload.json, kem.pub.jwk, adv.jws, adv-payload.json,
# sig.pub.jwk and exc.pub.jwk into the current directory. Meant to run
# after a Setup phase cleared and re-triggered the key store.
rec_kem_identify_keys() {
    rlRun "curl -fsS --max-time 30 \"http://localhost/adv-kem?alg=${KEM_ALG}\" -o adv-kem.jws" 0 "Fetch the KEM advertisement"
    rlRun "jose fmt -j- -Og payload -Su- < adv-kem.jws | jose b64 dec -i- > adv-kem-payload.json" 0 "Decode the KEM advertisement payload"
    rlRun "jq -e '[.keys[]? | select(.kty == \"AKP\" and .alg == \"${KEM_ALG}\")] | length == 1' adv-kem-payload.json" 0 "Exactly one ${KEM_ALG} AKP key is advertised"
    rlRun "jq -c '[.keys[]? | select(.kty == \"AKP\" and .alg == \"${KEM_ALG}\")][0]' adv-kem-payload.json > kem.pub.jwk" 0 "Extract the advertised ML-KEM public key"

    rlRun "curl -fsS --max-time 30 http://localhost/adv -o adv.jws" 0 "Fetch the classic advertisement"
    rlRun "jose fmt -j- -Og payload -Su- < adv.jws | jose b64 dec -i- > adv-payload.json" 0 "Decode the classic advertisement payload"
    rlRun "jq -c '[.keys[]? | select(.alg == \"ES512\")][0]' adv-payload.json > sig.pub.jwk" 0 "Extract the advertised signing key"
    rlRun "jq -c '[.keys[]? | select(.alg == \"ECMR\")][0]' adv-payload.json > exc.pub.jwk" 0 "Extract the advertised ECMR exchange key"

    rlRun "jose jws ver -i adv-kem.jws -k sig.pub.jwk" 0 "The KEM advertisement is signed by the advertised signing key"

    rlRun "kem_kid=\$(jose jwk thp -i kem.pub.jwk -a S256)" 0 "Calculate the KEM key thumbprint"
    rlRun "exc_kid=\$(jose jwk thp -i exc.pub.jwk)" 0 "Calculate the ECMR key thumbprint"
    rlRun "sig_thp=\$(jose jwk thp -i sig.pub.jwk)" 0 "Calculate the signing key thumbprint"
}

# Build the baseline (valid) recovery request every /rec-kem test
# starts from: the stored binding with its ek_digest proof of
# knowledge, the client ephemeral KEM keypair and the forward transport
# channel, wrapped in a dir+A256GCM transport JWE carrying the
# hybrid-v1 extension parameters. Sets the clevis_transport_ct,
# ek_digest and req_hdr globals and writes req-valid.json (the POST
# body), req-valid.json.blob (the transport JWE), baseline-hdr.json
# (the protected header, for mutation-based tests), enc_key.jwk,
# clevis-transport-key.jwk and intermediate files into the current
# directory. Returns 1 when the transport JWE cannot be built, so the
# caller decides how to abort.
rec_kem_build_baseline() {
    rlRun "jose jwk encap -i kem.pub.jwk > stored-encap.json" 0 "Encapsulate the stored binding"
    rlRun "jq -c .ss stored-encap.json > enc_key.jwk" 0 "Capture the stored shared secret"
    clevis_kem_ct="$(jq -r .ct stored-encap.json)"
    rlRun "ek_digest=\$(jose jwk thp -i enc_key.jwk -a S256)" 0 "Calculate the stored-secret digest"

    rlRun "jose jwk gen -i '{\"alg\":\"${KEM_ALG}\"}' -o clevis-kem-priv.jwk" 0 "Generate the client ephemeral KEM keypair"
    rlRun "jose jwk pub -i clevis-kem-priv.jwk -o clevis-kem-pub.jwk" 0 "Extract the client ephemeral public key"
    rlRun "jose jwk encap -i kem.pub.jwk > fwd-encap.json" 0 "Encapsulate the forward transport channel"
    clevis_transport_ct="$(jq -r .ct fwd-encap.json)"
    rlRun "jq -c .ss fwd-encap.json > clevis-transport-key.jwk" 0 "Capture the forward transport secret"

    rlRun "jq -n --arg ct \"\$clevis_kem_ct\" --slurpfile pub clevis-kem-pub.jwk --arg dg \"\$ek_digest\" '{clevis_kem_ct: \$ct, clevis_kem_pub: \$pub[0], ek_digest: \$dg}' > inner-payload.json" 0 "Assemble the inner payload"
    req_hdr="$(printf '{"protected":{"alg":"dir","enc":"A256GCM","crit":["kem_ver","suite","kem_kid","msg_dir"],"kem_ver":"%s","suite":"%s","kid":"%s","kem_kid":"%s","msg_dir":"%s"}}' \
        "$KEM_VERSION" "$SUITE" "$exc_kid" "$kem_kid" "$DIR_REQUEST")"
    printf '%s' "${req_hdr}" > baseline-hdr.json
    rlRun "jose jwe enc -i \"\$req_hdr\" -I inner-payload.json -k clevis-transport-key.jwk -c > req-valid.json.blob" 0 "Wrap the inner payload in the transport JWE" \
        || return 1
    rlRun "printf '{\"clevis_encrypted_blob\":\"%s\",\"clevis_transport_ct\":\"%s\"}' \"\$(cat req-valid.json.blob)\" \"\$clevis_transport_ct\" > req-valid.json" 0 "Assemble the baseline request body"
}

# POSTs the stored request file ($1) to /rec-kem/$2; leaves the status
# code in rec_kem_code and the body in rec-kem-resp.json.
rec_kem_post() {
    local req="$1" kid="$2" label="$3"
    rlRun "rec_kem_code=\$(curl -sS --max-time 30 -o rec-kem-resp.json -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary @\"${req}\" \"http://localhost/rec-kem/${kid}\")" 0 "POST ${label} to /rec-kem"
}

# Full recovery round trip: POSTs the stored request ($1) to
# /rec-kem/$2, asserts HTTP 200, decrypts the response with the client
# ephemeral private key ($3) and verifies the recovered secret matches
# the encapsulation secret ($4). Writes rec-kem-resp.json,
# tang-transport-key.jwk, resp-jwe.json and recovered-enc-key.jwk into
# the current directory.
rec_kem_roundtrip() {
    local req="$1" kid="$2" priv="$3" expected="$4" label="$5"
    local tang_transport_ct tang_encrypted_key
    local resp_prot resp_ekey resp_iv resp_ct resp_tag

    rec_kem_post "${req}" "${kid}" "${label}"
    rlAssertEquals "${label}: the recovery request succeeds with HTTP 200" "${rec_kem_code}" "200"
    # Nothing to decrypt without a 200; the failure is recorded already.
    [ "${rec_kem_code}" = "200" ] || return 0

    rlRun "jq -e '.tang_transport_ct and .tang_encrypted_key' rec-kem-resp.json" 0 "${label}: the response carries both envelope members"
    tang_transport_ct="$(jq -r .tang_transport_ct rec-kem-resp.json)"
    tang_encrypted_key="$(jq -r .tang_encrypted_key rec-kem-resp.json)"

    rlRun "jose jwk decap -i \"${priv}\" -c \"\$tang_transport_ct\" > tang-transport-key.jwk" 0 "${label}: decapsulate the return-channel shared secret"

    IFS='.' read -r resp_prot resp_ekey resp_iv resp_ct resp_tag <<< "${tang_encrypted_key}"
    rlRun "printf '{\"protected\":\"%s\",\"encrypted_key\":\"%s\",\"iv\":\"%s\",\"ciphertext\":\"%s\",\"tag\":\"%s\"}' \"\$resp_prot\" \"\$resp_ekey\" \"\$resp_iv\" \"\$resp_ct\" \"\$resp_tag\" > resp-jwe.json" 0 "${label}: rebuild the response JWE in general format"
    rlRun "jose jwe dec -i resp-jwe.json -k tang-transport-key.jwk > recovered-enc-key.jwk" 0 "${label}: decrypt the returned stored key"

    rlAssertEquals "${label}: the recovered stored key matches the encapsulation secret" \
        "$(jq -r .k recovered-enc-key.jwk)" "$(jq -r .k "${expected}")"
}
