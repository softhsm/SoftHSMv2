/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLAESWrap.cpp

 AES key wrapping with the AWS-LC key wrap functions
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLAES.h"
#include <openssl/aes.h>
#include <openssl/mem.h>

// wrap = 1 -> wrapping
// wrap = 0 -> unwrapping
bool OSSLAES::wrapUnwrapKey(const SymmetricKey* key, const SymWrap::Type mode, const ByteString& in, ByteString& out, const int wrap) const
{
	const char *prefix = wrap ? "" : "un";

	if (key == NULL ||
	    ((key->getBitLen() != 128) &&
	     (key->getBitLen() != 192) &&
	     (key->getBitLen() != 256)))
	{
		ERROR_MSG("Invalid AES key for the %swrap operation", prefix);
		return false;
	}

	ByteString keyBits = key->getKeyBits();
	AES_KEY aesKey;
	int rv = wrap ? AES_set_encrypt_key(keyBits.const_byte_str(), key->getBitLen(), &aesKey)
		      : AES_set_decrypt_key(keyBits.const_byte_str(), key->getBitLen(), &aesKey);
	if (rv != 0)
	{
		ERROR_MSG("Failed to set the AES key for the %swrap operation", prefix);
		return false;
	}

	// 1 input byte could be expanded to two AES blocks
	out.resize(in.size() + 2 * AES_BLOCK_SIZE - 1);
	size_t outLen = 0;
	bool ok = false;

	if (mode == SymWrap::AES_KEYWRAP)
	{
		// RFC 3394 AES key wrap
		int len = wrap ? AES_wrap_key(&aesKey, NULL, &out[0], in.const_byte_str(), in.size())
			       : AES_unwrap_key(&aesKey, NULL, &out[0], in.const_byte_str(), in.size());
		ok = (len > 0);
		if (ok) outLen = len;
	}
	else if (mode == SymWrap::AES_KEYWRAP_PAD)
	{
		// RFC 5649 AES key wrap with pad
		ok = wrap ? AES_wrap_key_padded(&aesKey, &out[0], &outLen, out.size(), in.const_byte_str(), in.size())
			  : AES_unwrap_key_padded(&aesKey, &out[0], &outLen, out.size(), in.const_byte_str(), in.size());
	}
	else
	{
		ERROR_MSG("unknown AES key wrap mode %i", mode);
	}

	OPENSSL_cleanse(&aesKey, sizeof(aesKey));

	if (!ok)
	{
		ERROR_MSG("Failed AES %swrap operation", prefix);
		out.wipe();
		return false;
	}

	out.resize(outLen);
	return true;
}
