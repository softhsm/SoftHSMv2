/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 BotanMontgomeryPublicKey.cpp

 Botan Montgomery (X25519) public key class
 *****************************************************************************/

#include "config.h"
#ifdef WITH_EDDSA
#include "log.h"
#include "DerUtil.h"
#include "BotanMontgomeryPublicKey.h"
#include "BotanUtil.h"
#include <string.h>
#include <botan/curve25519.h>

// Constructors
BotanMontgomeryPublicKey::BotanMontgomeryPublicKey()
{
	key = NULL;
}

BotanMontgomeryPublicKey::BotanMontgomeryPublicKey(const Botan::Public_Key* inKey)
{
	key = NULL;

	setFromBotan(inKey);
}

// Destructor
BotanMontgomeryPublicKey::~BotanMontgomeryPublicKey()
{
	delete key;
}

// The type
/*static*/ const char* BotanMontgomeryPublicKey::type = "Botan Montgomery Public Key";

// Check if the key is of the given type
bool BotanMontgomeryPublicKey::isOfType(const char* inType)
{
	return !strcmp(type, inType) || MontgomeryPublicKey::isOfType(inType);
}

// Set from Botan representation
void BotanMontgomeryPublicKey::setFromBotan(const Botan::Public_Key* inKey)
{
	const Botan::Curve25519_PublicKey* x25519 = dynamic_cast<const Botan::Curve25519_PublicKey*>(inKey);
	if (x25519 == NULL)
	{
		ERROR_MSG("Not an X25519 key");
		return;
	}

	std::vector<uint8_t> pub = x25519->public_value();
	ByteString raw;
	raw.resize(pub.size());
	memcpy(&raw[0], &pub[0], pub.size());

	setEC(BotanUtil::oid2ByteString(BotanUtil::x25519_oid));
	setA(DERUTIL::raw2Octet(raw));
}

// Setters for the public key components
void BotanMontgomeryPublicKey::setEC(const ByteString& inEC)
{
	MontgomeryPublicKey::setEC(inEC);

	delete key;
	key = NULL;
}

void BotanMontgomeryPublicKey::setA(const ByteString& inA)
{
	MontgomeryPublicKey::setA(inA);

	delete key;
	key = NULL;
}

// Retrieve the Botan representation of the key
Botan::Public_Key* BotanMontgomeryPublicKey::getBotanKey()
{
	if (!key)
	{
		createBotanKey();
	}

	return key;
}

// Create the Botan representation of the key
void BotanMontgomeryPublicKey::createBotanKey()
{
	if (ec.size() == 0 || a.size() == 0) return;

	delete key;
	key = NULL;

	try
	{
		if (BotanUtil::byteString2Oid(ec) != BotanUtil::x25519_oid) return;

		// The point is the raw key (PKCS#11 v3.1+) or a DER octet string of it
		ByteString raw = a;
		if (raw.size() != 32)
			raw = DERUTIL::octet2Raw(a);
		if (raw.size() != 32) return;

		std::vector<uint8_t> pub(raw.size());
		memcpy(&pub[0], raw.const_byte_str(), raw.size());
		key = new Botan::Curve25519_PublicKey(pub);
	}
	catch (...)
	{
		ERROR_MSG("Could not create the Botan public key");
	}
}
#endif
