#! /bin/bash
#
# Copyright (c) 2026 SoftHSMv2 contributors
#
# SPDX-License-Identifier: BSD-2-Clause
#

ALGO_NAME="X25519"
OPENSSL_ALGO="X25519"
TOKEN_DIR_NAME="tokens-x25519"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/import-montgomery-key-test-common.sh"
