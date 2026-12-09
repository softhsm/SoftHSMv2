/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <config.h>
#include "softhsm2-util-aes.h"

bool crypto_read_aes_key_stream(FILE* fp, unsigned char* buf, size_t bufSize, size_t* keyLength)
{
	size_t len = fread(buf, 1, bufSize, fp);
	if (ferror(fp))
	{
		fprintf(stderr, "ERROR: Could not read the secret key file.\n");
		return false;
	}
	if (len != 16 && len != 24 && len != 32)
	{
		fprintf(stderr, "ERROR: The secret key file must contain exactly 16, 24 or 32 bytes.\n");
		return false;
	}
	*keyLength = len;
	return true;
}
