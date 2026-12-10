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

# Include Beaker environment
. /usr/share/beakerlib/beakerlib.sh || exit 1

PACKAGE="tang"
PACKAGES="${PACKAGE} curl jose jq"

rlJournalStart
    rlPhaseStartSetup
        rlAssertRpm --all || rlDie "cannot continue"
        . ../../TestHelpers/utils.sh
        rlRun "TmpDir=\$(mktemp -d)" 0 "Creating tmp directory"
        rlRun "pushd $TmpDir"

        rlRun "rlServiceStart tangd.socket"

        # Back up the existing keys and empty the store: tang only
        # (re)generates its key set when the store is empty, and the
        # test needs a key set -- including the ML-KEM keys -- generated
        # by the tang under test. Abort before deleting anything if the
        # backup cannot be taken.
        rlRun "rlFileBackup --clean /var/db/tang/" 0 "Back up the existing tang keys" \
            || rlDie "could not back up /var/db/tang; refusing to touch the key store"
        rlRun "rm -f /var/db/tang/*.jwk /var/db/tang/.*.jwk" 0 "Remove existing keys"
        rlRun "curl -fsS --max-time 30 http://localhost/adv -o /dev/null" 0 "Trigger the tang key generation"
    rlPhaseEnd

    rlPhaseStartTest "Fetch the advertisements and identify the recovery keys"
        # Shared helper from TestHelpers/utils.sh.
        rec_kem_identify_keys
    rlPhaseEnd

    rlPhaseStartTest "Encapsulate client-side and POST the recovery request"
        # Shared helper from TestHelpers/utils.sh: builds req-valid.json.
        rec_kem_build_baseline
        rlRun "resp_code=\$(curl -sS --max-time 30 -o rec-kem-resp.json -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary @req-valid.json \"http://localhost/rec-kem/${kem_kid}\")" 0 "POST the recovery request to /rec-kem"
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
        # Compare the crit parameters as a set: the order of a valid
        # crit array is not significant and must not fail the test.
        rlRun "jq -e '(.crit | sort) == ([\"kem_ver\",\"suite\",\"kem_kid\",\"msg_dir\"] | sort)' resp-hdr.json" 0 "Response crit lists exactly the extension parameters"
        rlRun "jq -e 'has(\"req_digest\") | not' resp-hdr.json" 0 "No request-only field is echoed in the response"
    rlPhaseEnd

    rlPhaseStartTest "Basic endpoint error behavior"
        rlRun "get_code=\$(curl -sS --max-time 30 -o /dev/null -w '%{http_code}' \"http://localhost/rec-kem/${kem_kid}\")" 0 "GET the recovery endpoint"
        rlAssertEquals "GET /rec-kem is rejected with 405 Method Not Allowed" "${get_code}" "405"

        rlRun "unk_code=\$(curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary @req-valid.json http://localhost/rec-kem/nonexistent)" 0 "POST to an unknown thumbprint"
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
