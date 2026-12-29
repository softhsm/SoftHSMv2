/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 BotanMontgomeryPrivateKey.h

 Botan Montgomery (X25519) private key class
 *****************************************************************************/

#ifndef _SOFTHSM_V2_BOTANMONTGOMERYPRIVATEKEY_H
#define _SOFTHSM_V2_BOTANMONTGOMERYPRIVATEKEY_H

#include "config.h"
#include "MontgomeryPrivateKey.h"
#include <botan/pk_keys.h>

class BotanMontgomeryPrivateKey : public MontgomeryPrivateKey
{
public:
	// Constructors
	BotanMontgomeryPrivateKey();

	BotanMontgomeryPrivateKey(const Botan::Private_Key* inKey);

	// Destructor
	virtual ~BotanMontgomeryPrivateKey();

	// The type
	static const char* type;

	// Check if the key is of the given type
	virtual bool isOfType(const char* inType);

	// Setters for the private key components
	virtual void setK(const ByteString& inK);
	virtual void setEC(const ByteString& inEC);

	// Encode into PKCS#8 DER
	virtual ByteString PKCS8Encode();

	// Decode from PKCS#8 BER
	virtual bool PKCS8Decode(const ByteString& ber);

	// Set from Botan representation
	virtual void setFromBotan(const Botan::Private_Key* inKey);

	// Retrieve the Botan representation of the key
	Botan::Private_Key* getBotanKey();

private:
	// Not copyable, the key owns its Botan key
	BotanMontgomeryPrivateKey(const BotanMontgomeryPrivateKey&);
	BotanMontgomeryPrivateKey& operator=(const BotanMontgomeryPrivateKey&);

	// The internal Botan representation
	Botan::Private_Key* key;

	// Create the Botan representation of the key
	void createBotanKey();
};

#endif // !_SOFTHSM_V2_BOTANMONTGOMERYPRIVATEKEY_H
