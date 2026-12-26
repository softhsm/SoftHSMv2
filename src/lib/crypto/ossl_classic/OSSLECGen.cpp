/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLECGen.cpp

 OpenSSL EC key generation with the classic API
 *****************************************************************************/

#include "config.h"
#ifdef WITH_ECC
#include "log.h"
#include "OSSLECDSA.h"
#include "OSSLECDH.h"
#include "ECParameters.h"
#include "OSSLECKeyPair.h"
#include "OSSLComp.h"
#include "OSSLUtil.h"
#include <openssl/ec.h>
#include <openssl/err.h>
#include <string.h>

// Generate a key-pair on the curve of the parameters
static bool generateECKeyPair(AsymmetricKeyPair** ppKeyPair, AsymmetricParameters* parameters, const char* algo)
{
	// Check parameters
	if ((ppKeyPair == NULL) ||
	    (parameters == NULL))
	{
		return false;
	}

	if (!parameters->areOfType(ECParameters::type))
	{
		ERROR_MSG("Invalid parameters supplied for %s key generation", algo);

		return false;
	}

	ECParameters* params = (ECParameters*) parameters;

	// Generate the key-pair
	EC_KEY* eckey = EC_KEY_new();
	if (eckey == NULL)
	{
		ERROR_MSG("Failed to instantiate OpenSSL %s object", algo);

		return false;
	}

	EC_GROUP* grp = OSSL::byteString2grp(params->getEC());
	EC_KEY_set_group(eckey, grp);
	EC_GROUP_free(grp);

	if (!EC_KEY_generate_key(eckey))
	{
		ERROR_MSG("%s key generation failed (0x%08X)", algo, ERR_get_error());

		EC_KEY_free(eckey);

		return false;
	}

	EVP_PKEY* pkey = OSSL::newPKey(eckey);
	if (pkey == NULL)
	{
		ERROR_MSG("Failed to instantiate OpenSSL %s key object", algo);

		return false;
	}

	// Create an asymmetric key-pair object to return
	OSSLECKeyPair* kp = new OSSLECKeyPair();

	((OSSLECPublicKey*) kp->getPublicKey())->setFromOSSL(pkey);
	((OSSLECPrivateKey*) kp->getPrivateKey())->setFromOSSL(pkey);

	*ppKeyPair = kp;

	// Release the key
	EVP_PKEY_free(pkey);

	return true;
}

// Key factory
bool OSSLECDSA::generateKeyPair(AsymmetricKeyPair** ppKeyPair, AsymmetricParameters* parameters, RNG* /*rng = NULL */)
{
	return generateECKeyPair(ppKeyPair, parameters, "ECDSA");
}

bool OSSLECDH::generateKeyPair(AsymmetricKeyPair** ppKeyPair, AsymmetricParameters* parameters, RNG* /*rng = NULL */)
{
	return generateECKeyPair(ppKeyPair, parameters, "ECDH");
}

#endif
