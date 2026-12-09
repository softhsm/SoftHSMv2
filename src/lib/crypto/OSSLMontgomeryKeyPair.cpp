/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLMontgomeryKeyPair.cpp

 OpenSSL Montgomery (X25519/X448) key-pair class
 *****************************************************************************/

#include "config.h"
#ifdef WITH_EDDSA
#include "OSSLMontgomeryKeyPair.h"

// Return the public key
PublicKey* OSSLMontgomeryKeyPair::getPublicKey()
{
	return &pubKey;
}

const PublicKey* OSSLMontgomeryKeyPair::getConstPublicKey() const
{
	return &pubKey;
}

// Return the private key
PrivateKey* OSSLMontgomeryKeyPair::getPrivateKey()
{
	return &privKey;
}

const PrivateKey* OSSLMontgomeryKeyPair::getConstPrivateKey() const
{
	return &privKey;
}
#endif
