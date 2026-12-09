#! /bin/bash
#
# Copyright (c) 2026 SoftHSMv2 contributors
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Imports raw AES key files with the real softhsm2-util: valid 16/24/32 byte
# files must import (and, when pkcs11-tool is available, be usable); files
# with an invalid length or that cannot be read must be rejected without
# creating an object.

TOKEN_DIR_NAME="tokens-aes-import"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/test-common.sh"

setup_tokendir

set -e

TOKEN_PIN=4321
OUT="$TOKEN_DIR"/import.out

if ! softhsm2_tool --init-token --label test0 --slot free --so-pin 12345678 --pin $TOKEN_PIN >"$OUT" 2>&1; then
	fail "Failed to init token" "$OUT"
fi

# Prefer a deterministic key so the imported object can be checked by encryption
make_key() { # <file> <len>
	head -c "$2" /dev/zero | tr '\0' 'k' > "$1"
}

import() { # <file> <label> <id>
	softhsm2_tool --import "$1" --import-type aes --id "$3" --label "$2" --token test0 --pin $TOKEN_PIN >"$OUT" 2>&1
}

HAVE_P11TOOL=
if command -v pkcs11-tool >/dev/null 2>&1 && command -v xxd >/dev/null 2>&1 ; then
	HAVE_P11TOOL=1
fi

count_objects() {
	pkcs11-tool --module "$P11MODULE" --token-label test0 --login --pin $TOKEN_PIN --list-objects --type secrkey 2>/dev/null | grep -c "^Secret Key Object" || true
}

# ---------- valid lengths are imported ----------

n=0
for len in 16 24 32 ; do
	n=$((n + 1))
	KEY_FILE="$TOKEN_DIR"/aes-$len.key
	make_key "$KEY_FILE" $len
	if ! import "$KEY_FILE" aes$len 0$n ; then
		fail "Failed to import a $len byte AES key" "$OUT"
	fi
done

if test -n "$HAVE_P11TOOL" ; then
	if test "$(count_objects)" != 3 ; then
		fail "Expected 3 AES objects after importing valid keys"
	fi

	# The imported 16 byte key must encrypt like the key file does
	echo -n "0123456789abcdef" > "$TOKEN_DIR"/plain
	pkcs11-tool --module "$P11MODULE" --token-label test0 --login --pin $TOKEN_PIN \
		--id 01 --encrypt -m AES-ECB --input-file "$TOKEN_DIR"/plain --output-file "$TOKEN_DIR"/cipher >/dev/null 2>&1 \
		|| fail "Encrypting with the imported AES key failed"
	openssl enc -aes-128-ecb -nopad -K "$(xxd -p "$TOKEN_DIR"/aes-16.key | tr -d '\n')" \
		-in "$TOKEN_DIR"/plain -out "$TOKEN_DIR"/expected
	cmp "$TOKEN_DIR"/cipher "$TOKEN_DIR"/expected || fail "Imported AES key does not match the key file"
fi

# ---------- invalid inputs are rejected ----------

for len in 0 1 15 17 33 1024 2000 ; do
	KEY_FILE="$TOKEN_DIR"/bad-$len.key
	make_key "$KEY_FILE" $len
	if import "$KEY_FILE" bad$len 0f ; then
		fail "A $len byte AES key file was imported" "$OUT"
	fi
done

# A directory opens but cannot be read
mkdir "$TOKEN_DIR"/keydir
if import "$TOKEN_DIR"/keydir baddir 0f ; then
	fail "A directory was imported as an AES key" "$OUT"
fi

# A missing file
if import "$TOKEN_DIR"/missing.key badmissing 0f ; then
	fail "A missing file was imported as an AES key" "$OUT"
fi

if test -n "$HAVE_P11TOOL" && test "$(count_objects)" != 3 ; then
	fail "Rejected key files must not create objects"
fi

clean_tokendir
