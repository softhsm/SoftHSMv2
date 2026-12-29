/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 BotanMontgomeryKeyPair.h

 Botan Montgomery (X25519) key-pair class
 *****************************************************************************/

#ifndef _SOFTHSM_V2_BotanMONTGOMERYKEYPAIR_H
#define _SOFTHSM_V2_BotanMONTGOMERYKEYPAIR_H

#include "config.h"
#include "AsymmetricKeyPair.h"
#include "BotanMontgomeryPublicKey.h"
#include "BotanMontgomeryPrivateKey.h"

class BotanMontgomeryKeyPair : public AsymmetricKeyPair
{
public:
	// Return the public key
	virtual PublicKey* getPublicKey();
	virtual const PublicKey* getConstPublicKey() const;

	// Return the private key
	virtual PrivateKey* getPrivateKey();
	virtual const PrivateKey* getConstPrivateKey() const;

private:
	// The public key
	BotanMontgomeryPublicKey pubKey;

	// The private key
	BotanMontgomeryPrivateKey privKey;
};

#endif // !_SOFTHSM_V2_BotanMONTGOMERYKEYPAIR_H
