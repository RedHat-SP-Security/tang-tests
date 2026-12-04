#!/bin/bash
# vim: dict=/usr/share/beakerlib/dictionary.vim cpt=.,w,b,u,t,i,k
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   Author: Patrik Koncity <pkoncityt@redhat.com>
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   Copyright (c) 2025 Red Hat, Inc.
#
#   This copyrighted material is made available to anyone wishing
#   to use, modify, copy, or redistribute it subject to the terms
#   and conditions of the GNU General Public License version 2.
#
#   This program is distributed in the hope that it will be
#   useful, but WITHOUT ANY WARRANTY; without even the implied
#   warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
#   PURPOSE. See the GNU General Public License for more details.
#
#   You should have received a copy of the GNU General Public
#   License along with this program; if not, write to the Free
#   Software Foundation, Inc., 51 Franklin Street, Fifth Floor,
#   Boston, MA 02110-1301, USA.
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

# Include Beaker environment
. /usr/share/beakerlib/beakerlib.sh || exit 1

TESTDIR=`pwd`

function checkFile() {
    MUSTEXIST=false
    if [ "$1" == "-e" ]; then
        MUSTEXIST=true
        shift
    fi
    FILEPATH=$1
    OWNER=$2
    GROUP=$3
    if "$MUSTEXIST" || [ -e "$FILEPATH" ]; then
        ls -ld $FILEPATH
        rlRun "ls -ld $FILEPATH | grep -qE '$OWNER[ ]*$GROUP'"
    fi
}

rlJournalStart
    rlPhaseStartTest
        rlServiceStart tangd.socket
        rlRun "systemctl status tangd.socket" 0 "Confirm that tangd is running"
        # verify user account
        rlRun -s "id tang"
        rlRun "grep -E 'groups=[0-9]+\(tang\)' $rlRun_LOG"
        rlRun "grep -E 'gid=[0-9]+\(tang\)' $rlRun_LOG"
        rlRun "grep -E 'uid=[0-9]+\(tang\)' $rlRun_LOG"

        # A tang that reports hybrid_recovery also generates an ML-KEM key.
        # Detect it here so the block below is simply not entered on older
        # builds. A /version response that is neither 200 (PQC build) nor
        # 404 (pre-PQC build) is a server error, not a capability signal.
        PQC_ENABLED=false
        VERSION_HTTP="$(curl -sS -o version.json -w '%{http_code}' http://localhost/version 2>/dev/null || echo 000)"
        if [ "${VERSION_HTTP}" = "200" ]; then
            jq -e '.features.hybrid_recovery == true' version.json >/dev/null 2>&1 && PQC_ENABLED=true
            rm -f version.json
        elif [ "${VERSION_HTTP}" != "404" ]; then
            rlFail "tang /version returned HTTP ${VERSION_HTTP}: expected 200 (PQC) or 404 (pre-PQC)"
        fi

        # check /var files
        checkFile -e /var/db/tang tang tang
        if ${PQC_ENABLED}; then
            # The key store is only (re)generated when it is empty, so back
            # up whatever is there and start from a clean database.
            rlRun "rlFileBackup --clean /var/db/tang/" 0 "Back up the existing tang keys"
            rlRun "rm -f /var/db/tang/*.jwk /var/db/tang/.*.jwk" 0 "Remove existing keys"
            rlRun "curl -fsS http://localhost/adv -o /dev/null" 0 "Trigger the tang key generation"
            kem_jwk=""
            for _jwk in /var/db/tang/*.jwk; do
                [ -e "${_jwk}" ] || continue
                if [ "$(jose fmt -j "${_jwk}" -Og kty -u- 2>/dev/null)" = "AKP" ]; then
                    kem_jwk="${_jwk}"
                    break
                fi
            done
            if [ -n "${kem_jwk}" ]; then
                rlPass "The ML-KEM key file was generated"
                checkFile -e "${kem_jwk}" tang tang
            else
                rlFail "The ML-KEM key file was not generated"
            fi
            rlRun "rlFileRestore" 0 "Restore the original tang keys"
        else
            rlLogInfo "tang does not report hybrid_recovery: the ML-KEM ownership check will not run"
        fi
        # check random /usr file
        checkFile /usr/lib/sysusers.d/tang.conf root root
	    rlServiceStop tangd.socket
    rlPhaseEnd
rlJournalPrintText
rlJournalEnd
