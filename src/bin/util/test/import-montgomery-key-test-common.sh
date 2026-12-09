#! /bin/bash
#
# Copyright (c) 2026 SoftHSMv2 contributors
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Common logic for the X25519/X448 key-pair import tests (issue #647): the
# imported keys must be CKK_EC_MONTGOMERY keys usable for key agreement.
#
# Required variables (set by the caller before sourcing this file):
#   ALGO_NAME        – human-readable algorithm name, e.g. "X25519"
#   OPENSSL_ALGO     – OpenSSL algorithm identifier, e.g. "X25519"
#   TOKEN_DIR_NAME   – token directory name, e.g. "tokens-x25519"
#
# Optional variables:
#   CONFIG_MACRO     – config.h macro set when the curve is built in, e.g. "WITH_ED448"

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/test-common.sh"

if ! is_eddsa_module ; then
	echo "This test requires SoftHSM2 with EDDSA support, skipping." >&2
	exit 77
fi

if is_botan_module ; then
	echo "This test requires the OpenSSL-based SoftHSM2, skipping." >&2
	exit 77
fi

if test -n "$CONFIG_MACRO" && ! build_has "$CONFIG_MACRO" ; then
	echo "This test requires SoftHSM2 with $ALGO_NAME support, skipping." >&2
	exit 77
fi

case $openssl_version in
*"OpenSSL 0."*|\
*"OpenSSL 1.0."*|\
*"OpenSSL 1.1.0"*)
	echo "$openssl_version does not support $ALGO_NAME (requires >= 1.1.1)" >&2
	exit 77
	;;
esac

if test "$RUNNER_OS" = "Windows" ; then
	CHECK_TOOL="$CWD"/"${CONFIG:-Debug}"/ec-montgomery-check.exe
else
	CHECK_TOOL="$CWD"/ec-montgomery-check
fi
if ! test -x "$CHECK_TOOL" ; then
	echo "error: $CHECK_TOOL not found" >&2
	exit 1
fi

# ---------- token configuration ----------

setup_tokendir

# ---------- execution ----------

set -e

TOKEN_PIN=4321
TOKEN_ID=01
KEY_FILE="$TOKEN_DIR"/openssl_test_key
PEER_KEY_FILE="$TOKEN_DIR"/openssl_peer_key
PEER_PUB_PEM="$TOKEN_DIR"/openssl_peer_pub.pem
PEER_PUB_RAW="$TOKEN_DIR"/openssl_peer_pub.raw
EXPECTED_SECRET="$TOKEN_DIR"/expected.secret
DERIVED_SECRET="$TOKEN_DIR"/derived.secret
IMPORT_OUT="$TOKEN_DIR"/import.out
INIT_OUT="$TOKEN_DIR"/init.out
CHECK_OUT="$TOKEN_DIR"/check.out

if ! softhsm2_tool --init-token --label test0 --slot free --so-pin 12345678 --pin $TOKEN_PIN >"$INIT_OUT" 2>&1; then
	fail "Failed to init token" "$INIT_OUT"
fi

openssl genpkey -algorithm "$OPENSSL_ALGO" -out "$KEY_FILE"
openssl genpkey -algorithm "$OPENSSL_ALGO" -out "$PEER_KEY_FILE"
openssl pkey -in "$PEER_KEY_FILE" -pubout -out "$PEER_PUB_PEM"
# The raw public value is the last 32 (X25519) or 56 (X448) bytes of the SubjectPublicKeyInfo.
case $OPENSSL_ALGO in
X25519) RAW_LEN=32 ;;
X448) RAW_LEN=56 ;;
esac
openssl pkey -in "$PEER_KEY_FILE" -pubout -outform DER | tail -c $RAW_LEN > "$PEER_PUB_RAW"
openssl pkeyutl -derive -inkey "$KEY_FILE" -peerkey "$PEER_PUB_PEM" -out "$EXPECTED_SECRET"

if ! softhsm2_tool --import "$KEY_FILE" --import-type keypair --id $TOKEN_ID --label test_key --token test0 --pin $TOKEN_PIN >"$IMPORT_OUT" 2>&1; then
	fail "Failed to import $ALGO_NAME key" "$IMPORT_OUT"
fi

if ! grep -q "The X25519/X448 key pair with label=test_key has been imported." "$IMPORT_OUT"; then
	fail "ERROR: Expected $ALGO_NAME import success message" "$IMPORT_OUT"
fi

if ! "$CHECK_TOOL" "$P11MODULE" $TOKEN_PIN test_key "$PEER_PUB_RAW" "$DERIVED_SECRET" >"$CHECK_OUT" 2>&1; then
	fail "ERROR: imported $ALGO_NAME key is not a usable CKK_EC_MONTGOMERY key" "$CHECK_OUT" "$IMPORT_OUT"
fi

if ! cmp -s "$EXPECTED_SECRET" "$DERIVED_SECRET" ; then
	fail "ERROR: ECDH secret derived by the token differs from the OpenSSL one for $ALGO_NAME"
fi

clean_tokendir
