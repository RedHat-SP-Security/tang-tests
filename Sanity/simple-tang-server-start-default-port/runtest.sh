#!/bin/bash
# vim: dict+=/usr/share/beakerlib/dictionary.vim cpt=.,w,b,u,t,i,k
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   runtest.sh of /CoreOS/tang/Sanity/simple-tang-server-start
#   Description: Smoke run tang server
#   Author: Martin Zeleny <mzeleny@redhat.com>
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   Copyright (c) 2019 Red Hat, Inc.
#
#   This program is free software: you can redistribute it and/or
#   modify it under the terms of the GNU General Public License as
#   published by the Free Software Foundation, either version 2 of
#   the License, or (at your option) any later version.
#
#   This program is distributed in the hope that it will be
#   useful, but WITHOUT ANY WARRANTY; without even the implied
#   warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
#   PURPOSE.  See the GNU General Public License for more details.
#
#   You should have received a copy of the GNU General Public License
#   along with this program. If not, see http://www.gnu.org/licenses/.
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

# Include Beaker environment
. /usr/bin/rhts-environment.sh || :
. /usr/share/beakerlib/beakerlib.sh || exit 1

PACKAGE="tang"
PACKAGES="${PACKAGE} curl jq"
TANG="tangd.socket"

rlJournalStart
    rlPhaseStartSetup
        rlAssertRpm --all
        [[ "${IN_PLACE_UPGRADE,,}" == "old" ]] && rlRun "systemctl enable ${TANG}"
        [[ "${IN_PLACE_UPGRADE,,}" != "new" ]] && {
          rlRun "systemctl start ${TANG}"
          rlRun "sleep 1"
        }

        # Backup any possibly existing keys then remove them.
        rlRun "rlFileBackup --clean /var/db/tang/"
        rlRun "rm -f /var/db/tang/*.jwk"
        rlRun "rm -f /var/db/tang/.*.jwk"

        # A tang that reports hybrid_recovery supports the PQC endpoints;
        # the ML-KEM phase below only runs when this is true, so it does
        # not show up as a passing-but-empty phase on older builds. A
        # /version response that is neither 200 (PQC build) nor 404
        # (pre-PQC build) is a server error, not a capability signal.
        PQC_ENABLED=false
        VERSION_HTTP="$(curl -sS -o version.json -w '%{http_code}' "http://localhost/version" 2>/dev/null || echo 000)"
        if [ "${VERSION_HTTP}" = "200" ]; then
            jq -e '.features.hybrid_recovery == true' version.json >/dev/null 2>&1 && PQC_ENABLED=true
            rm -f version.json
        elif [ "${VERSION_HTTP}" != "404" ]; then
            rlFail "tang /version returned HTTP ${VERSION_HTTP}: expected 200 (PQC) or 404 (pre-PQC)"
        fi
        ${PQC_ENABLED} || rlLogInfo "tang does not report hybrid_recovery: the ML-KEM phase will not run"
    rlPhaseEnd

    rlPhaseStartTest "Check for active socket"
        rlRun "systemctl status ${TANG}"
    rlPhaseEnd

    rlPhaseStartTest "Force server to generate advertisment and get it by curl"
        # Make sure there are no leftover keys.
        rlRun "rm -f /var/db/tang/*.jwk"
        rlRun "rm -f /var/db/tang/.*.jwk"

        rlRun -s "curl -sS http://localhost/adv" 0
        rlAssertGrep '"payload":' $rlRun_LOG
        rlAssertGrep '"protected":' $rlRun_LOG
        rlAssertGrep '"signature":' $rlRun_LOG
        rm -f $rlRun_LOG
    rlPhaseEnd

    rlPhaseStartTest "Test tangd-keygen"
        # Make sure there are no leftover keys.
        rlRun "rm -f /var/db/tang/*.jwk"
        rlRun "rm -f /var/db/tang/.*.jwk"

        # Run the keygen.
        KEYGEN=/usr/libexec/tangd-keygen
        rlRun "${KEYGEN} /var/db/tang" 0

        rlRun -s "curl -sS http://localhost/adv" 0
        rlAssertGrep '"payload":' $rlRun_LOG
        rlAssertGrep '"protected":' $rlRun_LOG
        rlAssertGrep '"signature":' $rlRun_LOG
        rm -f $rlRun_LOG
    rlPhaseEnd

    if ${PQC_ENABLED}; then
    rlPhaseStartTest "Verify ML-KEM key generation and advertisement (PQC)"
        # The key store is only (re)generated when it is empty, so start
        # from a clean database to get a key set from the running tang.
        rlRun "rm -f /var/db/tang/*.jwk /var/db/tang/.*.jwk" 0 "Remove existing keys"
        rlRun "curl -fsS http://localhost/adv -o /dev/null" 0 "Trigger the tang key generation"

        # The AKP key is advertised through /adv-kem, never in the
        # classic /adv.
        rlRun -s "curl -fsS 'http://localhost/adv-kem?alg=ML-KEM-768'" 0 "Fetch the KEM advertisement"
        rlRun "jose fmt -j- -Og payload -Su- < $rlRun_LOG | jose b64 dec -i- > adv-kem-payload.json" 0 "Decode the KEM advertisement payload"
        rlRun "jq -e 'any(.keys[]?; .kty == \"AKP\" and .alg == \"ML-KEM-768\")' adv-kem-payload.json" 0 "The ML-KEM-768 AKP key is generated and advertised"
        rm -f $rlRun_LOG adv-kem-payload.json

        # Legacy ECMR selection is unaffected by the AKP presence: the
        # classic advertisement still carries the ES512 signing key and
        # the ECMR exchange key, and no AKP key leaks into it.
        rlRun -s "curl -fsS 'http://localhost/adv'" 0 "Fetch the classic advertisement"
        rlRun "jose fmt -j- -Og payload -Su- < $rlRun_LOG | jose b64 dec -i- > adv-payload.json" 0 "Decode the classic advertisement payload"
        rlRun "jq -e 'any(.keys[]?; .alg == \"ES512\") and any(.keys[]?; .alg == \"ECMR\")' adv-payload.json" 0 "Legacy signing and ECMR keys are still advertised"
        rlRun "jq -e 'any(.keys[]?; .kty == \"AKP\") | not' adv-payload.json" 0 "No AKP key leaks into the classic advertisement"
        rm -f $rlRun_LOG adv-payload.json
    rlPhaseEnd
    fi

    [[ -z "${IN_PLACE_UPGRADE}" ]] && {
      rlPhaseStartCleanup
          rlRun "systemctl stop ${TANG}"
          rlRun "sleep 1"
          rlRun "systemctl status ${TANG}" 1-100
          rlRun "rlFileRestore"
      rlPhaseEnd
    }
rlJournalPrintText
rlJournalEnd
