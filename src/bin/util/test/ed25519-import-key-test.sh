#! /bin/bash
#
# Copyright (c) 2026 SoftHSMv2 contributors
#
# SPDX-License-Identifier: BSD-2-Clause
#

ALGO_NAME="Ed25519"
OPENSSL_ALGO="ED25519"
TOKEN_DIR_NAME="tokens-ed25519"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/eddsa-import-key-test-common.sh"
