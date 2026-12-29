#! /bin/bash
#
# Copyright (c) 2026 SoftHSMv2 contributors
#
# SPDX-License-Identifier: BSD-2-Clause
#

ALGO_NAME="X448"
OPENSSL_ALGO="X448"
TOKEN_DIR_NAME="tokens-x448"
CONFIG_MACRO="WITH_ED448"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/import-montgomery-key-test-common.sh"
