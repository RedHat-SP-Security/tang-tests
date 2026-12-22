#!/bin/bash
# vim: dict+=/usr/share/beakerlib/dictionary.vim cpt=.,w,b,u,t,i,k
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   runtest.sh of /CoreOS/tang/Sanity/kem-key-store-lifecycle
#   Description: ML-KEM key store lifecycle: rotation to shredding
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   Copyright (c) 2026 Red Hat, Inc.
#
#   This program is free software; you can redistribute it and/or
#   modify it under the terms of the GNU General Public License as
#   published by the Free Software Foundation, either version 2 of
#   the License, or (at your option) any later version.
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

PACKAGE="tang"
PACKAGES="${PACKAGE} curl jose jq coreutils"

# Decoded ML-KEM-768 encapsulation key size (FIPS 203: 384k + 32, k = 3).
KEM_PUB_BYTES=1184

# rlDie skips the Cleanup phase, so restore by hand first.
abort_test() {
    rlServiceRestore tangd.socket
    rlFileRestore || :
    rm -rf /var/db/tang/quarantine
    if [ -n "${TmpDir:-}" ]; then
        cd /
        rm -rf "${TmpDir}"
    fi
    rlDie "$1"
}

assert_rec_kem_rejected() {
    local req="$1" kid="$2" label="$3"
    rec_kem_post "${req}" "${kid}" "${label}"
    rlAssertEquals "${label}: the request is rejected with HTTP 404" "${rec_kem_code}" "404"
}

# Asserts the on-disk properties of the advertised ML-KEM key ($1 = its S256
# thumbprint): the file exists in the key store, is named after the
# thumbprint, declares ML-KEM-768 with the deriveKey permission, carries the
# 1184-byte encapsulation key together with the private member, and keeps
# the tang:tang ownership with mode 0440. Called both for the bootstrapped
# key and for the key tangd-rotate-keys creates: the daemon healing path and
# the rotation script are separate code paths that must agree on the layout.
assert_kem_key_file() {
    local kid="$1"
    local kem_file=""
    local _jwk

    # tang bootstraps several ML-KEM variants; pick the advertised key.
    for _jwk in /var/db/tang/*.jwk; do
        [ -e "${_jwk}" ] || continue
        if [ "$(jose fmt -j "${_jwk}" -Og kty -u- 2>/dev/null)" = "AKP" ] \
            && [ "$(jose jwk thp -i "${_jwk}" -a S256 2>/dev/null)" = "${kid}" ]; then
            kem_file="${_jwk}"
            break
        fi
    done
    if [ -n "${kem_file}" ]; then
        rlPass "The advertised ML-KEM key file exists on disk"
    else
        abort_test "the advertised ML-KEM key file was not found in /var/db/tang"
    fi

    rlAssertEquals "The file name is the S256 thumbprint of the key" \
        "$(basename "${kem_file}" .jwk)" "${kid}"
    rlAssertEquals "The key declares the ML-KEM-768 algorithm" \
        "$(jose fmt -j "${kem_file}" -Og alg -u-)" "${KEM_ALG}"
    rlRun "jose jwk use -i \"${kem_file}\" -r -u deriveKey -o /dev/null" 0 "The key is permitted for deriveKey"
    rlAssertEquals "The encapsulation key has the ML-KEM-768 size" \
        "$(jq -j .pub "${kem_file}" | jose b64 dec -i- | wc -c)" "${KEM_PUB_BYTES}"
    rlRun "jq -e '.pub and .priv' \"${kem_file}\"" 0 "The key file carries both public and private members"
    rlAssertEquals "The key file is owned by tang:tang" \
        "$(stat -c '%U:%G' "${kem_file}")" "tang:tang"
    rlAssertEquals "The key file is group-readable only (0440)" \
        "$(stat -c '%a' "${kem_file}")" "440"
}

rlJournalStart
    rlPhaseStartSetup
        rlAssertRpm --all || rlDie "cannot continue"

        # A missing tool must fail before the original keys are gone.
        rlRun "test -x /usr/libexec/tangd-rotate-keys" 0 "tangd-rotate-keys is installed" \
            || rlDie "/usr/libexec/tangd-rotate-keys not found"

        . ../../TestHelpers/utils.sh
        rlRun "TmpDir=\$(mktemp -d)" 0 "Creating tmp directory"
        rlRun "pushd $TmpDir"

        rlRun "rlServiceStart tangd.socket"

        # tang regenerates its key set only when the store is empty.
        rlRun "rlFileBackup --clean /var/db/tang/" 0 "Back up the existing tang keys" \
            || abort_test "could not back up /var/db/tang; refusing to touch the key store"
        rlRun "rm -f /var/db/tang/*.jwk /var/db/tang/.*.jwk" 0 "Remove existing keys"
        rlRun "curl -fsS --max-time 30 http://localhost/adv -o /dev/null" 0 "Trigger the tang key generation"
    rlPhaseEnd

    rlPhaseStartTest "ML-KEM key generation"
        rec_kem_identify_keys

        rlRun "jq -e 'any(.keys[]?; .kty == \"AKP\") | not' adv-payload.json" 0 "No AKP key leaks into the classic advertisement"

        assert_kem_key_file "${kem_kid}"
    rlPhaseEnd

    rlPhaseStartTest "Key rotation preserves existing bindings"
        rec_kem_build_baseline \
            || abort_test "could not build the pre-rotation binding request"

        old_kem_kid="${kem_kid}"
        rlRun "cp req-valid.json old-req.json" 0 "Keep the pre-rotation request"
        rlRun "cp clevis-kem-priv.jwk old-clevis-kem-priv.jwk" 0 "Keep the pre-rotation client ephemeral key"
        rlRun "cp enc_key.jwk old-enc-key.jwk" 0 "Keep the pre-rotation encapsulation secret"
        rlRun "cp sig.pub.jwk old-sig.pub.jwk" 0 "Keep the pre-rotation signing key"

        rec_kem_roundtrip old-req.json "${old_kem_kid}" old-clevis-kem-priv.jwk old-enc-key.jwk "The pre-rotation binding"

        rlRun "/usr/libexec/tangd-rotate-keys -d /var/db/tang -v" 0 "Rotate the tang keys"

        rlRun "test -f \"/var/db/tang/.${old_kem_kid}.jwk\"" 0 "The old ML-KEM key is archived as a hidden file"
        rlAssertEquals "The archived key keeps the tang:tang ownership" \
            "$(stat -c '%U:%G' "/var/db/tang/.${old_kem_kid}.jwk")" "tang:tang"
        rlAssertEquals "The archived key keeps the 0440 mode" \
            "$(stat -c '%a' "/var/db/tang/.${old_kem_kid}.jwk")" "440"
        rlAssertEquals "The archived file still holds the pre-rotation key" \
            "$(jose jwk thp -i "/var/db/tang/.${old_kem_kid}.jwk" -a S256)" "${old_kem_kid}"

        rec_kem_identify_keys
        rlAssertNotEquals "A new ML-KEM key is advertised after the rotation" "${kem_kid}" "${old_kem_kid}"

        # tang 17 retains the pre-rotation signer and co-signs /adv-kem with
        # it, keeping the advertisement verifiable for bindings created
        # before the rotation. identify_keys verifies only the new signer.
        rlRun "jose jws ver -i adv-kem.jws -k old-sig.pub.jwk" 0 \
            "The post-rotation KEM advertisement is still signed by the retained pre-rotation signer"

        assert_kem_key_file "${kem_kid}"

        rec_kem_roundtrip old-req.json "${old_kem_kid}" old-clevis-kem-priv.jwk old-enc-key.jwk "The pre-rotation binding after the rotation"
    rlPhaseEnd

    rlPhaseStartTest "Key revocation"
        # Revocation: manual removal, as tangd-rotate-keys documents for
        # hidden keys. Quarantined on the same filesystem, so the shred
        # later overwrites the original blocks.
        rlRun "mkdir -p /var/db/tang/quarantine" 0 "Create the quarantine directory"
        rlRun "mv \"/var/db/tang/.${old_kem_kid}.jwk\" /var/db/tang/quarantine/" 0 "Revoke: withdraw the archived key from the key store"
        rlRun "test -f \"/var/db/tang/quarantine/.${old_kem_kid}.jwk\"" 0 "The revoked key material is retained in quarantine"

        assert_rec_kem_rejected old-req.json "${old_kem_kid}" "The revoked-key recovery request"
        rlRun "rev_code=\$(curl -sS --max-time 30 -o /dev/null -w '%{http_code}' \"http://localhost/adv-kem/${old_kem_kid}\")" 0 "Fetch the KEM advertisement for the revoked key"
        rlAssertEquals "The revoked key is gone from /adv-kem too" "${rev_code}" "404"

        rec_kem_identify_keys
        rec_kem_build_baseline \
            || abort_test "could not build the post-revocation binding request"
        rec_kem_roundtrip req-valid.json "${kem_kid}" clevis-kem-priv.jwk enc_key.jwk "The re-bound binding"
    rlPhaseEnd

    rlPhaseStartTest "Key shredding"
        rlRun "shred -u \"/var/db/tang/quarantine/.${old_kem_kid}.jwk\"" 0 "Shred the revoked key material"
        rlRun "test ! -e \"/var/db/tang/quarantine/.${old_kem_kid}.jwk\"" 0 "The shredded material is gone"
        # Sweep the key store by thumbprint, not by name: no copy of the
        # revoked key may survive under any file name.
        for _jwk in /var/db/tang/*.jwk /var/db/tang/.*.jwk; do
            [ -e "${_jwk}" ] || continue
            [ "$(jose jwk thp -i "${_jwk}" -a S256 2>/dev/null)" != "${old_kem_kid}" ] || rlFail "Key material for ${old_kem_kid} is still present in the key store (${_jwk})"
        done

        assert_rec_kem_rejected old-req.json "${old_kem_kid}" "The shredded-key recovery request"

        rec_kem_roundtrip req-valid.json "${kem_kid}" clevis-kem-priv.jwk enc_key.jwk "The new-key binding after the shredding"
    rlPhaseEnd

    rlPhaseStartCleanup
        rlRun "rlServiceRestore tangd.socket" 0 "Restore the tangd.socket service state"
        rlRun "rlFileRestore" 0 "Restore the original tang keys"
        rlRun "rm -rf /var/db/tang/quarantine" 0 "Remove the quarantine directory"
        rlRun "popd"
        rlRun "rm -r $TmpDir" 0 "Removing tmp directory"
    rlPhaseEnd
rlJournalPrintText
rlJournalEnd
