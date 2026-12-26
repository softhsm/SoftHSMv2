#! /bin/bash
#
# Copyright (c) 2026 SoftHSMv2 contributors
#
# SPDX-License-Identifier: BSD-2-Clause
#

ALGO_NAME="Ed448"
OPENSSL_ALGO="ED448"
TOKEN_DIR_NAME="tokens-ed448"
CONFIG_MACRO="WITH_ED448"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/eddsa-import-key-test-common.sh"
