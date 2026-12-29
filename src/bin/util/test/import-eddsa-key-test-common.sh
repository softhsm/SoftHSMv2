#! /bin/bash
#
# Copyright (c) 2026 SoftHSMv2 contributors
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Common logic for EdDSA key-pair import tests.
#
# Required variables (set by the caller before sourcing this file):
#   ALGO_NAME        – human-readable algorithm name, e.g. "Ed25519"
#   OPENSSL_ALGO     – OpenSSL algorithm identifier, e.g. "ED25519"
#   TOKEN_DIR_NAME   – token directory name, e.g. "tokens-ed25519"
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

# ---------- token configuration ----------

setup_tokendir

# ---------- execution ----------

set -e

TOKEN_PIN=4321
TOKEN_ID=01
KEY_FILE="$TOKEN_DIR"/openssl_test_key
IMPORT_OUT="$TOKEN_DIR"/import.out
INIT_OUT="$TOKEN_DIR"/init.out

if ! softhsm2_tool --init-token --label test0 --slot free --so-pin 12345678 --pin $TOKEN_PIN >"$INIT_OUT" 2>&1; then
	fail "Failed to init token" "$INIT_OUT"
fi

openssl genpkey -algorithm "$OPENSSL_ALGO" -out "$KEY_FILE"

if ! softhsm2_tool --import "$KEY_FILE" --import-type keypair --id $TOKEN_ID --label test_key --token test0 --pin $TOKEN_PIN >"$IMPORT_OUT" 2>&1; then
	fail "Failed to import $ALGO_NAME key" "$IMPORT_OUT"
fi

if ! grep -q "The EDDSA key pair with label=test_key has been imported." "$IMPORT_OUT"; then
	fail "ERROR: Expected $ALGO_NAME import success message" "$IMPORT_OUT"
fi

clean_tokendir
