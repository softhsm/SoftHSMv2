#! /bin/bash
#
# Copyright (c) 2026 SoftHSMv2 contributors
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Test of an OpenSSL application that signs with SoftHSM2 keys through the
# libp11 engine. The application makes the engine the default for the RSA
# and EC keys of the process, which includes the keys that SoftHSM2 builds
# for its own use. With OpenSSL that only works for the openssl-v1 crypto
# backend.
#
# Requires OpenSSL 1.1.1 or 3 and the libp11 engine. The engine is looked
# up in the OpenSSL ENGINESDIR; set PKCS11_ENGINE_MODULE to override the
# location. The test is skipped when either is missing.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/test-common.sh"

if ! is_botan_module && ! build_has WITH_OPENSSL_BACKEND '"v1"' ; then
	echo "Engine applications need the openssl-v1 or botan crypto backend, skipping." >&2
	exit 77
fi

case $openssl_version in
*"OpenSSL 1.1.1"*|\
*"OpenSSL 3."*)
	;;
*)
	echo "$openssl_version has no engine support, skipping." >&2
	exit 77
	;;
esac

if ! openssl engine >/dev/null 2>&1 ; then
	echo "$openssl_version is built without engine support, skipping." >&2
	exit 77
fi

# ---------- locate the PKCS#11 engine ----------

if test -n "$PKCS11_ENGINE_MODULE" ; then
	if ! test -f "$PKCS11_ENGINE_MODULE" ; then
		echo "error: PKCS11_ENGINE_MODULE=$PKCS11_ENGINE_MODULE does not exist" >&2
		exit 1
	fi
else
	ENGINESDIR=$(openssl version -e | sed -n 's/^ENGINESDIR: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p')
	if test -z "$ENGINESDIR" ; then
		echo "cannot determine OpenSSL ENGINESDIR, skipping." >&2
		exit 77
	fi
	for N in pkcs11 libpkcs11 ; do
		for S in so dll ; do
			test -f "$ENGINESDIR/$N.$S" || continue
			PKCS11_ENGINE_MODULE="$ENGINESDIR/$N.$S"
			break
		done
		test -n "$PKCS11_ENGINE_MODULE" && break
	done
	if test -z "$PKCS11_ENGINE_MODULE" ; then
		echo "libp11 engine not found in $ENGINESDIR, skipping." >&2
		exit 77
	fi
fi

# ---------- token and OpenSSL configuration ----------

TOKEN_DIR_NAME="tokens-p11engine"
setup_tokendir

ENGINE_CONF="$TOKEN_DIR"/openssl.cnf
cat > "$ENGINE_CONF" <<EOC
openssl_conf = openssl_init

[openssl_init]
engines = engine_sect

[engine_sect]
pkcs11 = pkcs11_sect

[pkcs11_sect]
engine_id = pkcs11
dynamic_path = $(native_path "$PKCS11_ENGINE_MODULE")
MODULE_PATH = $(native_path "$P11MODULE")
init = 0
EOC

# Only the commands that use the token load the engine
engine_openssl() {
	OPENSSL_CONF="$ENGINE_CONF" "$OPENSSL" ${1+"$@"}
}

# ---------- execution ----------

set -e

TOKEN_PIN=4321
DATA_FILE="$TOKEN_DIR"/data
INIT_OUT="$TOKEN_DIR"/init.out
IMPORT_OUT="$TOKEN_DIR"/import.out
SIGN_OUT="$TOKEN_DIR"/sign.out
VERIFY_OUT="$TOKEN_DIR"/verify.out

if ! softhsm2_tool --init-token --label test0 --slot free --so-pin 12345678 --pin $TOKEN_PIN >"$INIT_OUT" 2>&1; then
	fail "Failed to init token" "$INIT_OUT"
fi

echo "SoftHSM2 libp11 engine test" > "$DATA_FILE"

# Usage: sign_and_verify name id genpkey-options...
# Import a new key, sign with it through the engine and verify the result
# with the software copy of the key.
sign_and_verify() {
	local name=$1 id=$2
	shift 2
	local key_file="$TOKEN_DIR/$name.key" pub_file="$TOKEN_DIR/$name.pub" sig_file="$TOKEN_DIR/$name.sig"
	local key_uri="pkcs11:token=test0;id=%$id;type=private;pin-value=$TOKEN_PIN"

	openssl genpkey ${1+"$@"} -out "$key_file" 2>/dev/null
	openssl pkey -in "$key_file" -pubout -out "$pub_file"

	if ! softhsm2_tool --import "$key_file" --import-type keypair --id "$id" --label "$name" --token test0 --pin $TOKEN_PIN >"$IMPORT_OUT" 2>&1; then
		fail "Failed to import the $name key" "$IMPORT_OUT"
	fi

	engine_openssl dgst -sha256 -engine pkcs11 -keyform engine -sign "$key_uri" -out "$sig_file" "$DATA_FILE" >"$SIGN_OUT" 2>&1 \
		|| fail "openssl dgst -sign with the $name key via the libp11 engine failed with exit status $?" "$SIGN_OUT"

	if ! openssl dgst -sha256 -verify "$pub_file" -signature "$sig_file" "$DATA_FILE" >"$VERIFY_OUT" 2>&1; then
		fail "Verification of the $name signature failed" "$VERIFY_OUT"
	fi
}

sign_and_verify rsa 01 -algorithm RSA -pkeyopt rsa_keygen_bits:2048

if build_has WITH_ECC ; then
	sign_and_verify ec 02 -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve
fi

clean_tokendir
