/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 BotanMontgomeryKeyPair.cpp

 Botan Montgomery (X25519) key-pair class
 *****************************************************************************/

#include "config.h"
#ifdef WITH_EDDSA
#include "BotanMontgomeryKeyPair.h"

// Return the public key
PublicKey* BotanMontgomeryKeyPair::getPublicKey()
{
	return &pubKey;
}

const PublicKey* BotanMontgomeryKeyPair::getConstPublicKey() const
{
	return &pubKey;
}

// Return the private key
PrivateKey* BotanMontgomeryKeyPair::getPrivateKey()
{
	return &privKey;
}

const PrivateKey* BotanMontgomeryKeyPair::getConstPrivateKey() const
{
	return &privKey;
}
#endif
