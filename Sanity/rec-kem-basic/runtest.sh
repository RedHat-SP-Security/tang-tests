#!/bin/bash
# vim: dict+=/usr/share/beakerlib/dictionary.vim cpt=.,w,b,u,t,i,k
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   runtest.sh of /CoreOS/tang/Sanity/rec-kem-basic
#   Description: Basic operation of the hybrid /rec-kem recovery endpoint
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

# Implements test strategy scenario T2.4 (/rec-kem endpoint, basic
# operation) against the hybrid-v1 wire format implemented by the PQC
# tang (latchset/tang#165) and the jose KEM CLI (latchset/jose#184).

# Include Beaker environment
. /usr/share/beakerlib/beakerlib.sh || exit 1

PACKAGE="tang"
PACKAGES="${PACKAGE} curl jose jq"

KEM_ALG="ML-KEM-768"
SUITE="ECMR+${KEM_ALG}"
KEM_VERSION="hybrid-v1"
DIR_REQUEST="clevis-to-tang"
DIR_RESPONSE="tang-to-clevis"

rlJournalStart
    rlPhaseStartSetup
        rlAssertRpm --all || rlDie "cannot continue"
        rlRun "TmpDir=\$(mktemp -d)" 0 "Creating tmp directory"
        rlRun "pushd $TmpDir"

        rlRun "rlFileBackup --clean /var/db/tang/"
        rlRun "rlServiceStart tangd.socket"
        rlRun "rm -f /var/db/tang/*.jwk /var/db/tang/.*.jwk" 0 "Remove existing keys"
        rlRun "curl -fsS http://localhost/adv -o /dev/null" 0 "Trigger the tang key generation"

        VERSION_HTTP="$(curl -sS -o version.json -w '%{http_code}' http://localhost/version 2>/dev/null || echo 000)"
        if [ "${VERSION_HTTP}" != "200" ]; then
            rlDie "tang /version returned HTTP ${VERSION_HTTP}: expected 200 from a PQC-capable tang; run this test via the pqc-copr plan against the PQC builds"
        fi
        if ! jq -e '.features.hybrid_recovery == true' version.json >/dev/null 2>&1; then
            rlDie "tang does not report features.hybrid_recovery=true in /version (body: $(cat version.json))"
        fi
        rm -f version.json

        rlRun "jose jwk gen -i '{\"alg\":\"${KEM_ALG}\"}' -o jose-probe-priv.jwk" 0 "jose generates ${KEM_ALG} keys"
        rlRun "jose jwk pub -i jose-probe-priv.jwk -o jose-probe-pub.jwk" 0 "jose extracts the public part of a KEM key"
        rlRun "jose jwk encap -i jose-probe-pub.jwk > probe-encap.json" 0 "jose jwk encap is available"
        rlRun "jose jwk decap -i jose-probe-priv.jwk -c \"\$(jq -r .ct probe-encap.json)\" > probe-decap.json" 0 "jose jwk decap is available"
        rlAssertEquals "jose encap/decap round trip agrees on the shared secret" \
            "$(jq -r .ss.k probe-encap.json)" "$(jq -r .k probe-decap.json)"
    rlPhaseEnd

    rlPhaseStartTest "Fetch the advertisements and identify the recovery keys"
        rlRun "curl -fsS \"http://localhost/adv-kem?alg=${KEM_ALG}\" -o adv-kem.jws" 0 "Fetch the KEM advertisement"
        rlRun "jose fmt -j- -Og payload -Su- < adv-kem.jws | jose b64 dec -i- > adv-kem-payload.json" 0 "Decode the KEM advertisement payload"

        rlRun "jq -e '[.keys[]? | select(.kty == \"AKP\" and .alg == \"${KEM_ALG}\")] | length == 1' adv-kem-payload.json" 0 "Exactly one ${KEM_ALG} AKP key is advertised"
        rlRun "jq -c '[.keys[]? | select(.kty == \"AKP\" and .alg == \"${KEM_ALG}\")][0]' adv-kem-payload.json > kem.pub.jwk" 0 "Extract the advertised ML-KEM public key"

        rlRun "curl -fsS http://localhost/adv -o adv.jws" 0 "Fetch the classic advertisement"
        rlRun "jose fmt -j- -Og payload -Su- < adv.jws | jose b64 dec -i- > adv-payload.json" 0 "Decode the classic advertisement payload"
        rlRun "jq -c '[.keys[]? | select(.alg == \"ES512\")][0]' adv-payload.json > sig.pub.jwk" 0 "Extract the advertised signing key"
        rlRun "jq -c '[.keys[]? | select(.alg == \"ECMR\")][0]' adv-payload.json > exc.pub.jwk" 0 "Extract the advertised ECMR exchange key"

        rlRun "jose jws ver -i adv-kem.jws -k sig.pub.jwk" 0 "The KEM advertisement is signed by the advertised signing key"

        rlRun "kem_kid=\$(jose jwk thp -i kem.pub.jwk -a S256)" 0 "Calculate the KEM key thumbprint"
        rlRun "exc_kid=\$(jose jwk thp -i exc.pub.jwk)" 0 "Calculate the ECMR key thumbprint"
    rlPhaseEnd

    rlPhaseStartTest "Encapsulate client-side and POST the recovery request"
        rlRun "jose jwk encap -i kem.pub.jwk > stored-encap.json" 0 "Encapsulate against the advertised ML-KEM public key"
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
        rlRun "jose jwe enc -i \"\$req_hdr\" -I inner-payload.json -k clevis-transport-key.jwk -c > clevis-encrypted-blob.txt" 0 "Wrap the inner payload in the transport JWE"

        req_body="$(printf '{"clevis_encrypted_blob":"%s","clevis_transport_ct":"%s"}' "$(cat clevis-encrypted-blob.txt)" "$clevis_transport_ct")"
        rlRun "resp_code=\$(curl -sS -o rec-kem-resp.json -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d \"\$req_body\" \"http://localhost/rec-kem/${kem_kid}\")" 0 "POST the recovery request to /rec-kem"
        rlAssertEquals "The recovery request succeeds with HTTP 200" "${resp_code}" "200"
    rlPhaseEnd

    rlPhaseStartTest "Decrypt the response and verify the shared-secret boundary"
        rlRun "jq -e '.tang_transport_ct and .tang_encrypted_key' rec-kem-resp.json" 0 "The response carries both envelope members"
        tang_transport_ct="$(jq -r .tang_transport_ct rec-kem-resp.json)"
        tang_encrypted_key="$(jq -r .tang_encrypted_key rec-kem-resp.json)"

        rlRun "jose jwk decap -i clevis-kem-priv.jwk -c \"\$tang_transport_ct\" > tang-transport-key.jwk" 0 "Decapsulate the return-channel shared secret"

        IFS='.' read -r resp_prot resp_ekey resp_iv resp_ct resp_tag <<< "${tang_encrypted_key}"
        rlRun "printf '{\"protected\":\"%s\",\"encrypted_key\":\"%s\",\"iv\":\"%s\",\"ciphertext\":\"%s\",\"tag\":\"%s\"}' \"\$resp_prot\" \"\$resp_ekey\" \"\$resp_iv\" \"\$resp_ct\" \"\$resp_tag\" > resp-jwe.json" 0 "Rebuild the response JWE in general format"
        rlRun "jose jwe dec -i resp-jwe.json -k tang-transport-key.jwk > recovered-enc-key.jwk" 0 "Decrypt the returned stored key"

        rlAssertEquals "The recovered stored key matches the client-side encapsulation secret" \
            "$(jq -r .k recovered-enc-key.jwk)" "$(jq -r .k enc_key.jwk)"


        rlAssertNotEquals "The stored secret differs from the forward-channel transport secret" "$(jq -r .k enc_key.jwk)" "$(jq -r .k clevis-transport-key.jwk)"
        rlAssertNotEquals "The stored secret differs from the return-channel transport secret" "$(jq -r .k enc_key.jwk)" "$(jq -r .k tang-transport-key.jwk)"
        rlAssertNotEquals "The two transport secrets are independent of each other" "$(jq -r .k clevis-transport-key.jwk)" "$(jq -r .k tang-transport-key.jwk)"

        rlRun "printf '%s' \"\$resp_prot\" | jose b64 dec -i- > resp-hdr.json" 0 "Decode the response protected header"
        
        rlAssertEquals "Response protocol version" "$(jq -r .kem_ver resp-hdr.json)" "${KEM_VERSION}"
        rlAssertEquals "Response suite" "$(jq -r .suite resp-hdr.json)" "${SUITE}"
        rlAssertEquals "Response names the KEM key used" "$(jq -r .kem_kid resp-hdr.json)" "${kem_kid}"
        rlAssertEquals "Response names the ECMR key" "$(jq -r .kid resp-hdr.json)" "${exc_kid}"
        rlAssertEquals "Response direction" "$(jq -r .msg_dir resp-hdr.json)" "${DIR_RESPONSE}"
        rlAssertEquals "Response crit lists exactly the extension parameters" "$(jq -c .crit resp-hdr.json)" '["kem_ver","suite","kem_kid","msg_dir"]'
        rlRun "jq -e 'has(\"req_digest\") | not' resp-hdr.json" 0 "No request-only field is echoed in the response"
    rlPhaseEnd

    rlPhaseStartTest "Basic endpoint error behavior"
        rlRun "get_code=\$(curl -sS -o /dev/null -w '%{http_code}' \"http://localhost/rec-kem/${kem_kid}\")" 0 "GET the recovery endpoint"
        rlAssertEquals "GET /rec-kem is rejected with 405 Method Not Allowed" "${get_code}" "405"

        rlRun "unk_code=\$(curl -sS -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d \"\$req_body\" http://localhost/rec-kem/nonexistent)" 0 "POST to an unknown thumbprint"
        rlAssertEquals "An unknown thumbprint is rejected with 404" "${unk_code}" "404"

    rlPhaseEnd

    rlPhaseStartCleanup
        rlRun "rlServiceRestore tangd.socket" 0 "Restore the tangd.socket service state"
        rlRun "rlFileRestore" 0 "Restore the original tang keys"
        rlRun "popd"
        rlRun "rm -r $TmpDir" 0 "Removing tmp directory"
    rlPhaseEnd
rlJournalPrintText
rlJournalEnd
