/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _SOFTHSM_V2_SOFTHSM2_UTIL_AES_H
#define _SOFTHSM_V2_SOFTHSM2_UTIL_AES_H

#include <stdio.h>

// Maximum number of bytes read from an AES key file
#define SOFTHSM_UTIL_MAX_AES_KEY_FILE_SIZE 1024

// Read a raw AES key from the stream. Fails (returns false) on read errors
// even if some bytes were read, and when the amount of data read is not a
// valid AES key length (16, 24 or 32 bytes).
bool crypto_read_aes_key_stream(FILE* fp, unsigned char* buf, size_t bufSize, size_t* keyLength);

#endif // !_SOFTHSM_V2_SOFTHSM2_UTIL_AES_H
