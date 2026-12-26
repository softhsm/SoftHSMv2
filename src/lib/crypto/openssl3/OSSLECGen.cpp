/*
 * Copyright (c) 2010 SURFnet bv
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLECGen.cpp

 OpenSSL EC key generation with the provider API
 *****************************************************************************/

#include "config.h"
#ifdef WITH_ECC
#include "log.h"
#include "OSSLECDSA.h"
#include "OSSLECDH.h"
#include "ECParameters.h"
#include "OSSLECKeyPair.h"
#include "OSSLPKey.h"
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
	EVP_PKEY* curve = OSSL::newECKey(params->getEC(), ByteString(), ByteString());
	EVP_PKEY* eckey = OSSL::generateKey(curve);
	EVP_PKEY_free(curve);
	if (eckey == NULL)
	{
		ERROR_MSG("%s key generation failed (0x%08X)", algo, ERR_get_error());

		return false;
	}

	// Create an asymmetric key-pair object to return
	OSSLECKeyPair* kp = new OSSLECKeyPair();

	((OSSLECPublicKey*) kp->getPublicKey())->setFromOSSL(eckey);
	((OSSLECPrivateKey*) kp->getPrivateKey())->setFromOSSL(eckey);

	*ppKeyPair = kp;

	// Release the key
	EVP_PKEY_free(eckey);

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
