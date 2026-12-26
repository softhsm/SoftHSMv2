/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLEDDSAInit.cpp

 EdDSA signature setup for libraries that only have the pure variants
 *****************************************************************************/

#include "config.h"
#ifdef WITH_EDDSA
#include "log.h"
#include "OSSLEDDSA.h"
#include "EDDSAMechanismParam.h"
#include <openssl/err.h>

bool OSSLEDDSA::initDigest(EVP_MD_CTX* ctx, EVP_PKEY* pkey, size_t /*orderLength*/, const MechanismParam* mechanismParam, bool sign)
{
	if (mechanismParam != NULL && mechanismParam->isOfType(EDDSAMechanismParam::type))
	{
		EDDSAMechanismParam* eddsaParam = (EDDSAMechanismParam*) mechanismParam;
		if (eddsaParam->prehash || eddsaParam->contextData.size() > 0)
		{
			ERROR_MSG("EDDSA: Pre-hash and context data are not supported by this crypto library");
			return false;
		}
	}

	int rv = sign ? EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey)
		      : EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey);
	if (!rv)
	{
		unsigned long err = ERR_get_error();
		ERROR_MSG("EDDSA %s init failed (0x%08X): %s", sign ? "sign" : "verify", err, ERR_error_string(err, NULL));
		return false;
	}

	return true;
}
#endif
