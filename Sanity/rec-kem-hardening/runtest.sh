#!/bin/bash
# vim: dict+=/usr/share/beakerlib/dictionary.vim cpt=.,w,b,u,t,i,k
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   runtest.sh of /CoreOS/tang/Sanity/rec-kem-hardening
#   Description: Security hardening and oracle protection of /rec-kem
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   Copyright (c) 2026 Red Hat, Inc.
#
#   This program is free software: you can redistribute it and/or
#   modify it under the terms of the GNU General Public License as
#   published by the Free Software Foundation, either version 2 of the
#   License, or (at your option) any later version.
#
#   This program is distributed in the hope that it will be
#   useful, but WITHOUT ANY WARRANTY; without even the implied
#   warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
#   PURPOSE.  See the GNU General Public License for more details.
#
#   You should have received a copy of the GNU General Public License
#   along with this program; if not, write to the Free Software
#   Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
#   02110-1301, USA.
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

# Implements test strategy scenario T2.5 (/rec-kem security hardening
# and oracle protection) against the hybrid-v1 wire format implemented
# by the PQC tang (latchset/tang#165) and the jose KEM CLI
# (latchset/jose#184).
#
# Strategy phases deliberately NOT asserted here, because hybrid-v1
# does not implement them and the strategy defers their assertions
# until the protocol or product policy approves them:
#   - nonce replay protection: the request schema carries no nonce
#   - request rate-limiting: no throttling exists in the endpoint
#   - constant-time ek_digest comparison: a code-level property
#     (CRYPTO_memcmp) that a functional test cannot establish
#
# The client scaffolding (gates, advertisement handling, baseline
# request construction) intentionally mirrors Sanity/rec-kem-basic;
# once both tests land, the shared parts should be factored into a
# common helper.

# Include Beaker environment
. /usr/share/beakerlib/beakerlib.sh || exit 1

PACKAGE="tang"
PACKAGES="${PACKAGE} curl jose jq"

# Constants of the hybrid-v1 wire format (latchset/tang PQC branch,
# src/pqc.h). They are asserted, not discovered: if the protocol moves
# to a new version, this test must be updated with it rather than
# silently pass against a changed protocol.
KEM_ALG="ML-KEM-768"
SUITE="ECMR+${KEM_ALG}"
KEM_VERSION="hybrid-v1"
DIR_REQUEST="clevis-to-tang"
DIR_RESPONSE="tang-to-clevis"

# Response bodies of the error cases, per status class, for the
# fixed-shape verification in the last phase.
CASE_N=0
BODIES_400=()
BODIES_403=()

# Fail-closed exit for the Setup gates: restore the service state,
# remove the temporary directory (rlDie skips the Cleanup phase) and
# abort. The gates run before any key-store modification, so no file
# restore is needed on this path.
gate_die() {
    rlServiceRestore tangd.socket
    if [ -n "${TmpDir:-}" ]; then
        cd /
        rm -rf "${TmpDir}"
    fi
    rlDie "$1"
}

# Abort the test from any point after the Setup backup was taken:
# rlDie skips the Cleanup phase, so the service, the key store and the
# temporary directory must be restored here.
abort_test() {
    rlServiceRestore tangd.socket
    rlFileRestore
    if [ -n "${TmpDir:-}" ]; then
        cd /
        rm -rf "${TmpDir}"
    fi
    rlDie "$1"
}

# POST the request body ($1) to /rec-kem/$2 and assert the HTTP status
# ($3). The response body is kept so the final phase can prove all
# same-class errors are byte-identical.
post_expect() {
    local body="$1" kid="$2" want="$3" label="$4" code
    code="$(curl -sS -o "case-${CASE_N}.body" -w '%{http_code}' -X POST \
        -H 'Content-Type: application/json' --data-binary "@${body}" \
        "http://localhost/rec-kem/${kid}" 2>/dev/null || echo 000)"
    rlAssertEquals "${label} -> HTTP ${want}" "${code}" "${want}"
    # Record by the ACTUAL status class: the fixed-shape phase compares
    # what the server sent, and a case failing with an unexpected class
    # must not contaminate the other class' comparison set.
    [ "${code}" = "400" ] && BODIES_400+=("case-${CASE_N}.body")
    [ "${code}" = "403" ] && BODIES_403+=("case-${CASE_N}.body")
    CASE_N=$((CASE_N + 1))
}

# Wrap the payload file ($1) in a transport JWE built from the header
# file ($2) and write the request body to $3. The forward-channel
# secret defaults to the baseline one ($4 overrides it, needed where
# jose requires a different key size for the mutated algorithm); the
# server pins the header before any crypto, so a key the server could
# not derive still yields the pinned rejection.
wrap_payload() {
    local payload="$1" hdr="$2" out="$3" key="${4:-clevis-transport-key.jwk}"
    if ! jose jwe enc -i "${hdr}" -I "${payload}" -k "${key}" -c > "${out}.blob"; then
        # A failed build must not silently become a passing 400 for a
        # malformed envelope: the mutation was never exercised.
        abort_test "jose jwe enc failed while building ${out}: the mutated request was not built"
    fi
    printf '{"clevis_encrypted_blob":"%s","clevis_transport_ct":"%s"}' \
        "$(cat "${out}.blob")" "${clevis_transport_ct}" > "${out}"
}

rlJournalStart
    rlPhaseStartSetup
        rlAssertRpm --all || rlDie "cannot continue"
        rlRun "TmpDir=\$(mktemp -d)" 0 "Creating tmp directory"
        rlRun "pushd $TmpDir"

        rlRun "rlServiceStart tangd.socket"

        # This is a dedicated PQC endpoint test, not an optional phase
        # inside a classic test, so the PQC prerequisites are mandatory:
        # their absence is a failure, not a skip (per the test strategy,
        # release-gate tests fail when a mandatory dependency is absent).
        # Run this test against the PQC builds via the pqc-copr plan.
        # The gates run before any key-store modification, so the
        # fail-closed exit leaves the system untouched.
        VERSION_HTTP="$(curl -sS -o version.json -w '%{http_code}' http://localhost/version 2>/dev/null)" || VERSION_HTTP="000"
        if [ "${VERSION_HTTP}" != "200" ]; then
            gate_die "tang /version returned HTTP ${VERSION_HTTP}: expected 200 from a PQC-capable tang; run this test via the pqc-copr plan against the PQC builds"
        fi
        if ! jq -e '.features.hybrid_recovery == true' version.json >/dev/null 2>&1; then
            gate_die "tang does not report features.hybrid_recovery=true in /version (body: $(cat version.json))"
        fi
        rm -f version.json

        # jose must provide the ML-KEM API and the encap CLI (jose PR
        # #184); the baseline construction below depends on both.
        rlRun "jose jwk gen -i '{\"alg\":\"${KEM_ALG}\"}' -o jose-probe-priv.jwk" 0 "jose generates ${KEM_ALG} keys" \
            || gate_die "jose does not provide ${KEM_ALG}; run this test via the pqc-copr plan against the PQC builds"
        rlRun "jose jwk pub -i jose-probe-priv.jwk -o jose-probe-pub.jwk" 0 "jose extracts the public part of a KEM key" \
            || gate_die "jose cannot extract the public part of a KEM key"
        rlRun "jose jwk encap -i jose-probe-pub.jwk > probe-encap.json" 0 "jose jwk encap is available" \
            || gate_die "jose jwk encap is unavailable; run this test via the pqc-copr plan against the PQC builds"

        # Only now, with every prerequisite met, back up and regenerate
        # the key store: tang only (re)generates its key set when the
        # store is empty, and the test needs a full key set -- including
        # the ML-KEM keys -- generated by the tang under test. Abort
        # before deleting anything if the backup cannot be taken.
        rlRun "rlFileBackup --clean /var/db/tang/" 0 "Back up the existing tang keys" \
            || gate_die "could not back up /var/db/tang; refusing to touch the key store"
        rlRun "rm -f /var/db/tang/*.jwk /var/db/tang/.*.jwk" 0 "Remove existing keys"
        rlRun "curl -fsS http://localhost/adv -o /dev/null" 0 "Trigger the tang key generation"

        # Discover the recovery keys through the advertisements.
        rlRun "curl -fsS \"http://localhost/adv-kem?alg=${KEM_ALG}\" -o adv-kem.jws" 0 "Fetch the KEM advertisement"
        rlRun "jose fmt -j- -Og payload -Su- < adv-kem.jws | jose b64 dec -i- > adv-kem-payload.json" 0 "Decode the KEM advertisement payload"
        rlRun "jq -e '[.keys[]? | select(.kty == \"AKP\" and .alg == \"${KEM_ALG}\")] | length == 1' adv-kem-payload.json" 0 "Exactly one ${KEM_ALG} AKP key is advertised"
        rlRun "jq -c '[.keys[]? | select(.kty == \"AKP\" and .alg == \"${KEM_ALG}\")][0]' adv-kem-payload.json > kem.pub.jwk" 0 "Extract the advertised ML-KEM public key"

        rlRun "curl -fsS http://localhost/adv -o adv.jws" 0 "Fetch the classic advertisement"
        rlRun "jose fmt -j- -Og payload -Su- < adv.jws | jose b64 dec -i- > adv-payload.json" 0 "Decode the classic advertisement payload"
        rlRun "jq -c '[.keys[]? | select(.alg == \"ES512\")][0]' adv-payload.json > sig.pub.jwk" 0 "Extract the advertised signing key"
        rlRun "jq -c '[.keys[]? | select(.alg == \"ECMR\")][0]' adv-payload.json > exc.pub.jwk" 0 "Extract the advertised ECMR exchange key"

        rlRun "kem_kid=\$(jose jwk thp -i kem.pub.jwk -a S256)" 0 "Calculate the KEM key thumbprint"
        rlRun "exc_kid=\$(jose jwk thp -i exc.pub.jwk)" 0 "Calculate the ECMR key thumbprint"
        rlRun "sig_thp=\$(jose jwk thp -i sig.pub.jwk)" 0 "Calculate the signing key thumbprint"

        # Build the baseline (valid) request every mutation starts from.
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
        rlRun "jq -n --arg kv \"\$KEM_VERSION\" --arg suite \"\$SUITE\" --arg kid \"\$exc_kid\" --arg kk \"\$kem_kid\" --arg md \"\$DIR_REQUEST\" \
            '{protected: {alg: \"dir\", enc: \"A256GCM\", crit: [\"kem_ver\", \"suite\", \"kem_kid\", \"msg_dir\"], kem_ver: \$kv, suite: \$suite, kid: \$kid, kem_kid: \$kk, msg_dir: \$md}}' > baseline-hdr.json" 0 "Assemble the baseline protected header"
        wrap_payload inner-payload.json baseline-hdr.json req-valid.json
        rlRun "cp req-valid.json.blob baseline-blob.txt" 0 "Keep the baseline transport JWE"
    rlPhaseEnd

    rlPhaseStartTest "Baseline: the valid request is accepted"
        # Positive control: every rejection below is only meaningful if
        # the unmutated request succeeds.
        post_expect req-valid.json "${kem_kid}" 200 "Baseline request"
    rlPhaseEnd

    rlPhaseStartTest "ek_digest proof of knowledge (oracle protection)"
        # ek_digest is the only thing keeping /rec-kem from acting as a
        # decapsulation oracle for an intercepted clevis_kem_ct: without
        # proof of knowledge of the stored secret, the request must be
        # refused like any other malformed one.
        rlRun "jq -c --arg d INVALID_DIGEST_VALUE '.ek_digest = \$d' inner-payload.json > p-digest-len.json" 0 "Build a request with a wrongly-sized ek_digest"
        wrap_payload p-digest-len.json baseline-hdr.json req-digest-len.json
        post_expect req-digest-len.json "${kem_kid}" 400 "Wrongly-sized ek_digest rejected"

        rlRun "jose jwk gen -i '{\"kty\":\"oct\",\"bytes\":32}' -o other-secret.jwk" 0 "Generate an unrelated secret"
        rlRun "other_digest=\$(jose jwk thp -i other-secret.jwk -a S256)" 0 "Digest of the unrelated secret"
        rlRun "jq -c --arg d \"\$other_digest\" '.ek_digest = \$d' inner-payload.json > p-digest-val.json" 0 "Build a request with a wrong ek_digest of the right size"
        wrap_payload p-digest-val.json baseline-hdr.json req-digest-val.json
        post_expect req-digest-val.json "${kem_kid}" 400 "Wrong ek_digest of the correct size rejected"
    rlPhaseEnd

    rlPhaseStartTest "Transport JWE algorithm pinning"
        # Only direct A256GCM with an empty encrypted_key and no
        # compression is accepted, so a client cannot pick another
        # jose-supported algorithm against the raw shared secret or
        # inflate a decompression bomb.
        rlRun "jq -c '.protected.alg = \"A256KW\"' baseline-hdr.json > h-alg.json" 0 "Build a request with a non-dir algorithm"
        wrap_payload inner-payload.json h-alg.json req-alg.json
        post_expect req-alg.json "${kem_kid}" 400 "Non-dir algorithm (A256KW) rejected"

        # jose needs a 128-bit key to produce a dir+A128GCM JWE; the
        # server rejects the enc before any crypto, so the key the
        # server would derive is irrelevant here.
        rlRun "jose jwk gen -i '{\"kty\":\"oct\",\"bytes\":16}' -o short-key.jwk" 0 "Generate a 128-bit key"
        rlRun "jq -c '.protected.enc = \"A128GCM\"' baseline-hdr.json > h-enc.json" 0 "Build a request with a non-A256GCM encryption"
        wrap_payload inner-payload.json h-enc.json req-enc.json short-key.jwk
        post_expect req-enc.json "${kem_kid}" 400 "Non-A256GCM encryption rejected"

        rlRun "jq -c '.protected.zip = \"DEF\"' baseline-hdr.json > h-zip.json" 0 "Build a compressed request"
        wrap_payload inner-payload.json h-zip.json req-zip.json
        post_expect req-zip.json "${kem_kid}" 400 "Compressed request rejected"
    rlPhaseEnd

    rlPhaseStartTest "Protocol parameter pinning"
        # The extension parameters must match exactly what the server
        # derives from its own key: a client cannot make tang assert a
        # false parameter set or echo identifiers of keys it does not
        # hold.
        rlRun "jq -c '.protected.kem_ver = \"hybrid-v0\"' baseline-hdr.json > h-kemver.json" 0 "Build a request with a wrong protocol version"
        wrap_payload inner-payload.json h-kemver.json req-kemver.json
        post_expect req-kemver.json "${kem_kid}" 400 "Wrong kem_ver rejected"

        rlRun "jq -c --arg md \"\$DIR_RESPONSE\" '.protected.msg_dir = \$md' baseline-hdr.json > h-dir.json" 0 "Build a request with a reversed direction"
        wrap_payload inner-payload.json h-dir.json req-dir.json
        post_expect req-dir.json "${kem_kid}" 400 "Wrong msg_dir rejected"

        rlRun "jq -c --arg kk \"\$exc_kid\" '.protected.kem_kid = \$kk' baseline-hdr.json > h-kemkid.json" 0 "Build a request whose header kem_kid differs from the URL"
        wrap_payload inner-payload.json h-kemkid.json req-kemkid.json
        post_expect req-kemkid.json "${kem_kid}" 400 "Header kem_kid differing from the URL rejected"

        rlRun "jq -c '.protected.crit += [\"bogus\"]' baseline-hdr.json > h-crit.json" 0 "Build a request with an unknown crit entry"
        wrap_payload inner-payload.json h-crit.json req-crit.json
        post_expect req-crit.json "${kem_kid}" 400 "Unknown crit entry rejected"

        rlRun "jq -c '.protected.suite = \"ECMR+ML-KEM-1024\"' baseline-hdr.json > h-suite.json" 0 "Build a request declaring a different suite"
        wrap_payload inner-payload.json h-suite.json req-suite.json
        post_expect req-suite.json "${kem_kid}" 400 "Suite not matching the server KEM key rejected"

        rlRun "jq -c '.protected.kid = \"unknown-ecmr-kid\"' baseline-hdr.json > h-kid.json" 0 "Build a request with an unknown ECMR kid"
        wrap_payload inner-payload.json h-kid.json req-kid.json
        post_expect req-kid.json "${kem_kid}" 400 "Unknown ECMR kid rejected"
    rlPhaseEnd

    rlPhaseStartTest "Key type enforcement"
        # The URL thumbprint must select a usable KEM key: anything
        # else is refused before any exchange is attempted.
        post_expect req-valid.json "${exc_kid}" 403 "ECMR (EC) key thumbprint in the URL rejected"
        post_expect req-valid.json "${sig_thp}" 403 "Signing key thumbprint in the URL rejected"

        # A public-only AKP key cannot decapsulate, and a key whose
        # private member does not match its public one could only fail
        # at decapsulation time: both must be refused up front. tang
        # picks up store changes without a restart.
        rlRun "jose jwk gen -i '{\"alg\":\"${KEM_ALG}\"}' | jose jwk pub -i- > planted-pubonly.jwk" 0 "Generate a public-only KEM key"
        rlRun "cp planted-pubonly.jwk /var/db/tang/planted-pubonly.jwk" 0 "Plant the public-only key in the store"
        rlRun "chown tang:tang /var/db/tang/planted-pubonly.jwk" 0 "Match the store ownership"
        rlRun "chmod 0640 /var/db/tang/planted-pubonly.jwk" 0 "Match the store permissions"
        rlRun "pubonly_thp=\$(jose jwk thp -i planted-pubonly.jwk -a S256)" 0 "Calculate the planted key thumbprint"
        post_expect req-valid.json "${pubonly_thp}" 403 "Public-only KEM key rejected"

        rlRun "jose jwk gen -i '{\"alg\":\"${KEM_ALG}\"}' -o kem-a.jwk" 0 "Generate KEM key A"
        rlRun "jose jwk gen -i '{\"alg\":\"${KEM_ALG}\"}' -o kem-b.jwk" 0 "Generate KEM key B"
        rlRun "swapped_priv=\$(jose fmt -j kem-b.jwk -Og priv -u-)" 0 "Extract the private member of key B"
        rlRun "jose fmt -j kem-a.jwk -q \"\$swapped_priv\" -s priv -U -o planted-swapped.jwk" 0 "Combine the public part of A with the private part of B"
        rlRun "cp planted-swapped.jwk /var/db/tang/planted-swapped.jwk" 0 "Plant the corrupt key in the store"
        rlRun "chown tang:tang /var/db/tang/planted-swapped.jwk" 0 "Match the store ownership"
        rlRun "chmod 0640 /var/db/tang/planted-swapped.jwk" 0 "Match the store permissions"
        rlRun "swapped_thp=\$(jose jwk thp -i planted-swapped.jwk -a S256)" 0 "Calculate the corrupt key thumbprint"
        # Expected 403: the current tang PQC branch refuses such a key
        # up front through jwk_valid_for_kem_exchange(), which probes
        # the pub/priv pair with an encap/decap round trip (upstream
        # tests/rec asserts 403 too). A 400 here means the build only
        # fails at decapsulation time -- its material check is a
        # string-length check, predating the consistency probe -- and
        # the PQC build under test is stale: refresh it from the
        # current latchset/tang#165 head instead of weakening this
        # expectation.
        post_expect req-valid.json "${swapped_thp}" 403 "KEM key with mismatched private material rejected"

        # Inside the payload, the client KEM key must be an AKP key of
        # the same parameter set as the server key.
        rlRun "jq -c --slurpfile pub exc.pub.jwk '.clevis_kem_pub = \$pub[0]' inner-payload.json > p-eckey.json" 0 "Build a request carrying an EC key as the client KEM key"
        wrap_payload p-eckey.json baseline-hdr.json req-eckey.json
        post_expect req-eckey.json "${kem_kid}" 400 "EC key as the client KEM key rejected"

        if jose jwk gen -i '{"alg":"ML-KEM-1024"}' -o other-var-priv.jwk 2>/dev/null; then
            rlRun "jose jwk pub -i other-var-priv.jwk -o other-var-pub.jwk" 0 "Extract the ML-KEM-1024 public key"
            rlRun "jq -c --slurpfile pub other-var-pub.jwk '.clevis_kem_pub = \$pub[0]' inner-payload.json > p-varkey.json" 0 "Build a request carrying a different KEM variant"
            wrap_payload p-varkey.json baseline-hdr.json req-varkey.json
            post_expect req-varkey.json "${kem_kid}" 400 "Client KEM key with a different parameter set rejected"
        else
            rlLogInfo "jose without ML-KEM-1024 support: the variant-mismatch case cannot be built"
        fi
    rlPhaseEnd

    rlPhaseStartTest "Missing and malformed request fields"
        # Table-driven: each malformed request must be rejected with 400.
        rlRun "printf 'not-json' > req-notjson.json" 0 "Build a non-JSON body"
        post_expect req-notjson.json "${kem_kid}" 400 "Non-JSON body rejected"

        rlRun "printf '{\"foo\":\"bar\"}' > req-nomembers.json" 0 "Build a body without the envelope members"
        post_expect req-nomembers.json "${kem_kid}" 400 "Body without the envelope members rejected"

        rlRun "printf '{\"clevis_encrypted_blob\":\"a\",\"clevis_encrypted_blob\":\"b\",\"clevis_transport_ct\":\"c\"}' > req-dupmember.json" 0 "Build a body with duplicate members"
        post_expect req-dupmember.json "${kem_kid}" 400 "Duplicate body members rejected"

        rlRun "printf '{\"clevis_encrypted_blob\":\"x\"}' > req-noct.json" 0 "Build a body without the transport ciphertext"
        post_expect req-noct.json "${kem_kid}" 400 "Body without clevis_transport_ct rejected"

        rlRun "printf '{\"clevis_encrypted_blob\":\"not-a-jwe\",\"clevis_transport_ct\":\"AAAA\"}' > req-badjwe.json" 0 "Build a body with a malformed transport JWE"
        post_expect req-badjwe.json "${kem_kid}" 400 "Malformed transport JWE rejected"

        rlRun "jq -c 'del(.clevis_kem_ct)' inner-payload.json > p-noct.json" 0 "Build a payload without clevis_kem_ct"
        wrap_payload p-noct.json baseline-hdr.json req-noct-inner.json
        post_expect req-noct-inner.json "${kem_kid}" 400 "Payload without clevis_kem_ct rejected"

        rlRun "jq -c 'del(.clevis_kem_pub)' inner-payload.json > p-nopub.json" 0 "Build a payload without clevis_kem_pub"
        wrap_payload p-nopub.json baseline-hdr.json req-nopub.json
        post_expect req-nopub.json "${kem_kid}" 400 "Payload without clevis_kem_pub rejected"

        rlRun "jq -c 'del(.ek_digest)' inner-payload.json > p-nodg.json" 0 "Build a payload without ek_digest"
        wrap_payload p-nodg.json baseline-hdr.json req-nodg.json
        post_expect req-nodg.json "${kem_kid}" 400 "Payload without ek_digest rejected"

        # A garbage transport ciphertext that no KEM could produce.
        rlRun "jq -n --arg blob \"\$(cat baseline-blob.txt)\" --arg ct AAAA '{clevis_encrypted_blob: \$blob, clevis_transport_ct: \$ct}' > req-garbagect.json" 0 "Build a request with a garbage transport ciphertext"
        post_expect req-garbagect.json "${kem_kid}" 400 "Garbage transport ciphertext rejected"

        # A random ciphertext of exactly the ML-KEM-768 size: the
        # decapsulation itself succeeds through implicit rejection and
        # only the JWE decrypt fails, so this failure must be
        # indistinguishable from any other 400 (no validity oracle for
        # correctly sized ciphertexts).
        # Command substitution strips the b64 encoder's trailing
        # newline so the ciphertext keeps its exact size.
        rlRun "random_ct=\$(head -c 1088 /dev/urandom | jose b64 enc -I-)" 0 "Generate a random correctly-sized ciphertext"
        rlRun "jq -n --arg blob \"\$(cat baseline-blob.txt)\" --arg ct \"\$random_ct\" '{clevis_encrypted_blob: \$blob, clevis_transport_ct: \$ct}' > req-randomct.json" 0 "Build a request with a random correctly-sized ciphertext"
        post_expect req-randomct.json "${kem_kid}" 400 "Random correctly-sized transport ciphertext rejected"

        # A tampered transport JWE: flip the first character of the tag
        # (the fifth compact part). Unlike the final character, whose
        # low bits are non-significant base64 padding (jose even
        # rejects non-canonical ones), the first character encodes six
        # significant tag bits, so the mutation always changes the
        # authenticated tag and the rejection comes from the GCM
        # verification, not from an encoding quirk.
        rlRun "baseline_blob=\$(cat baseline-blob.txt)" 0 "Load the baseline transport JWE"
        rlRun "IFS=. read -r t_prot t_ekey t_iv t_ct t_tag <<< \"\$baseline_blob\"" 0 "Split the baseline transport JWE"
        t_repl="X"
        [ "${t_tag:0:1}" = "X" ] && t_repl="Y"
        rlRun "jq -n --arg blob \"\${t_prot}.\${t_ekey}.\${t_iv}.\${t_ct}.\${t_repl}\${t_tag#?}\" --arg ct \"\$clevis_transport_ct\" '{clevis_encrypted_blob: \$blob, clevis_transport_ct: \$ct}' > req-tampered.json" 0 "Build a request with a tampered transport JWE"
        post_expect req-tampered.json "${kem_kid}" 400 "Tampered transport JWE rejected"

        # An oversized protected header must be rejected before any
        # parsing or crypto (DoS guard).
        rlRun "big_pad=\$(head -c 8192 /dev/zero | tr '\0' 'A')" 0 "Generate padding"
        rlRun "jq -c --arg pad \"\$big_pad\" '.protected.pad = \$pad' baseline-hdr.json > h-big.json" 0 "Build a request with an oversized protected header"
        wrap_payload inner-payload.json h-big.json req-big.json
        post_expect req-big.json "${kem_kid}" 400 "Oversized protected header rejected"
    rlPhaseEnd

    rlPhaseStartTest "Fixed-shape error responses"
        # Acceptance criterion: all attack vectors are rejected with
        # fixed-shape responses. Every recorded response of a class
        # must be byte-identical to the first one of that class, so no
        # failure mode can be told apart from another and the endpoint
        # exposes no validity oracle.
        rlRun "test ${#BODIES_400[@]} -ge 12" 0 "Enough 400 cases were exercised (${#BODIES_400[@]})"
        rlRun "test ${#BODIES_403[@]} -ge 4" 0 "Enough 403 cases were exercised (${#BODIES_403[@]})"

        for body in "${BODIES_400[@]:1}"; do
            rlRun "cmp -s '${BODIES_400[0]}' '${body}'" 0 "This 400 body is identical to the first one"
        done
        for body in "${BODIES_403[@]:1}"; do
            rlRun "cmp -s '${BODIES_403[0]}' '${body}'" 0 "This 403 body is identical to the first one"
        done
        rlLogInfo "Common 400 body: $(head -c 200 "${BODIES_400[0]}")"
        rlLogInfo "Common 403 body: $(head -c 200 "${BODIES_403[0]}")"
    rlPhaseEnd

    rlPhaseStartCleanup
        # rlFileRestore --clean also removes the keys planted into the
        # store by the key-type phase.
        rlRun "rlServiceRestore tangd.socket" 0 "Restore the tangd.socket service state"
        rlRun "rlFileRestore" 0 "Restore the original tang keys"
        rlRun "popd"
        rlRun "rm -r $TmpDir" 0 "Removing tmp directory"
    rlPhaseEnd
rlJournalPrintText
rlJournalEnd
