/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLEDDSAInit.cpp

 EdDSA signature setup with the pre-hash and context variants (OpenSSL 3.2+)
 *****************************************************************************/

#include "config.h"
#ifdef WITH_EDDSA
#include "log.h"
#include "OSSLEDDSA.h"
#include "EDDSAMechanismParam.h"
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/params.h>

bool OSSLEDDSA::initDigest(EVP_MD_CTX* ctx, EVP_PKEY* pkey, size_t orderLength, const MechanismParam* mechanismParam, bool sign)
{
	bool preHash = false;
	ByteString contextData;
	if (mechanismParam != NULL && mechanismParam->isOfType(EDDSAMechanismParam::type))
	{
		EDDSAMechanismParam* eddsaParam = (EDDSAMechanismParam*) mechanismParam;
		preHash = eddsaParam->prehash;
		contextData = eddsaParam->contextData;
	}

	// Select the instance: the order length is 32 for Ed25519 and 57 for Ed448
	const char* instance = NULL;
	if (orderLength == 32)
	{
		if (preHash)
		{
			instance = "Ed25519ph";
		}
		else if (contextData.size() > 0)
		{
			instance = "Ed25519ctx";
		}
	}
	else if (orderLength == 57)
	{
		instance = preHash ? "Ed448ph" : "Ed448";
	}
	else
	{
		ERROR_MSG("EDDSA: Unknown EdDSA key size: %zu", orderLength);
		return false;
	}

	OSSL_PARAM params[3];
	size_t i = 0;
	if (instance != NULL)
	{
		params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, (char*) instance, 0);
	}
	if (contextData.size() > 0)
	{
		params[i++] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void*) contextData.const_byte_str(), contextData.size());
	}
	params[i] = OSSL_PARAM_construct_end();

	int rv = sign ? EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, pkey, params)
		      : EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, pkey, params);
	if (!rv)
	{
		unsigned long err = ERR_get_error();
		ERROR_MSG("EDDSA %s init failed (0x%08X): %s", sign ? "sign" : "verify", err, ERR_error_string(err, NULL));
		return false;
	}

	return true;
}
#endif
