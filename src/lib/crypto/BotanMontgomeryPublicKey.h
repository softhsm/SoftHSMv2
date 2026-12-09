/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 BotanMontgomeryPublicKey.h

 Botan Montgomery (X25519) public key class
 *****************************************************************************/

#ifndef _SOFTHSM_V2_BOTANMONTGOMERYPUBLICKEY_H
#define _SOFTHSM_V2_BOTANMONTGOMERYPUBLICKEY_H

#include "config.h"
#include "MontgomeryPublicKey.h"
#include <botan/pk_keys.h>

class BotanMontgomeryPublicKey : public MontgomeryPublicKey
{
public:
	// Constructors
	BotanMontgomeryPublicKey();

	BotanMontgomeryPublicKey(const Botan::Public_Key* inKey);

	// Destructor
	virtual ~BotanMontgomeryPublicKey();

	// The type
	static const char* type;

	// Check if the key is of the given type
	virtual bool isOfType(const char* inType);

	// Setters for the public key components
	virtual void setEC(const ByteString& inEC);
	virtual void setA(const ByteString& inA);

	// Set from Botan representation
	virtual void setFromBotan(const Botan::Public_Key* inKey);

	// Retrieve the Botan representation of the key
	Botan::Public_Key* getBotanKey();

private:
	// Not copyable, the key owns its Botan key
	BotanMontgomeryPublicKey(const BotanMontgomeryPublicKey&);
	BotanMontgomeryPublicKey& operator=(const BotanMontgomeryPublicKey&);

	// The internal Botan representation
	Botan::Public_Key* key;

	// Create the Botan representation of the key
	void createBotanKey();
};

#endif // !_SOFTHSM_V2_BOTANMONTGOMERYPUBLICKEY_H
