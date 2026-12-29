/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 BotanMontgomeryPrivateKey.cpp

 Botan Montgomery (X25519) private key class
 *****************************************************************************/

#include "config.h"
#ifdef WITH_EDDSA
#include "log.h"
#include "BotanMontgomeryPrivateKey.h"
#include "BotanUtil.h"
#include <string.h>
#include <botan/pkcs8.h>
#include <botan/ber_dec.h>
#include <botan/der_enc.h>
#include <botan/asn1_oid.h>
#include <botan/curve25519.h>

// Constructors
BotanMontgomeryPrivateKey::BotanMontgomeryPrivateKey()
{
	key = NULL;
}

BotanMontgomeryPrivateKey::BotanMontgomeryPrivateKey(const Botan::Private_Key* inKey)
{
	key = NULL;

	setFromBotan(inKey);
}

// Destructor
BotanMontgomeryPrivateKey::~BotanMontgomeryPrivateKey()
{
	delete key;
}

// The type
/*static*/ const char* BotanMontgomeryPrivateKey::type = "Botan Montgomery Private Key";

// Check if the key is of the given type
bool BotanMontgomeryPrivateKey::isOfType(const char* inType)
{
	return !strcmp(type, inType) || MontgomeryPrivateKey::isOfType(inType);
}

// Set from Botan representation
void BotanMontgomeryPrivateKey::setFromBotan(const Botan::Private_Key* inKey)
{
	const Botan::Curve25519_PrivateKey* x25519 = dynamic_cast<const Botan::Curve25519_PrivateKey*>(inKey);
	if (x25519 == NULL)
	{
		ERROR_MSG("Not an X25519 key");
		return;
	}

	Botan::secure_vector<uint8_t> priv = x25519->get_x();
	ByteString raw;
	raw.resize(priv.size());
	memcpy(&raw[0], &priv[0], priv.size());

	setEC(BotanUtil::oid2ByteString(BotanUtil::x25519_oid));
	setK(raw);
}

// Setters for the private key components
void BotanMontgomeryPrivateKey::setK(const ByteString& inK)
{
	MontgomeryPrivateKey::setK(inK);

	delete key;
	key = NULL;
}

void BotanMontgomeryPrivateKey::setEC(const ByteString& inEC)
{
	MontgomeryPrivateKey::setEC(inEC);

	delete key;
	key = NULL;
}

// Encode into PKCS#8 DER
ByteString BotanMontgomeryPrivateKey::PKCS8Encode()
{
	ByteString der;
	createBotanKey();
	if (key == NULL) return der;
	const Botan::secure_vector<uint8_t> ber = Botan::PKCS8::BER_encode(*key);
	der.resize(ber.size());
	memcpy(&der[0], &ber[0], ber.size());
	return der;
}

// Decode from PKCS#8 BER
bool BotanMontgomeryPrivateKey::PKCS8Decode(const ByteString& ber)
{
	Botan::DataSource_Memory source(ber.const_byte_str(), ber.size());
	if (source.end_of_data()) return false;
	Botan::secure_vector<uint8_t> keydata;
	Botan::AlgorithmIdentifier alg_id;
	try
	{
		Botan::BER_Decoder(source)
		.start_cons(Botan::SEQUENCE)
			.decode_and_check<size_t>(0, "Unknown PKCS #8 version number")
			.decode(alg_id)
			.decode(keydata, Botan::OCTET_STRING)
			.discard_remaining()
		.end_cons()
		.verify_end();
		if (keydata.empty())
			throw Botan::Decoding_Error("PKCS #8 private key decoding failed");
		if (alg_id.oid != BotanUtil::x25519_oid)
		{
			ERROR_MSG("Decoded private key not X25519");

			return false;
		}

		Botan::Curve25519_PrivateKey decoded(alg_id, keydata);
		setFromBotan(&decoded);
	}
	catch (std::exception& e)
	{
		ERROR_MSG("Decode failed on %s", e.what());

		return false;
	}

	return true;
}

// Retrieve the Botan representation of the key
Botan::Private_Key* BotanMontgomeryPrivateKey::getBotanKey()
{
	if (!key)
	{
		createBotanKey();
	}

	return key;
}

// Create the Botan representation of the key
void BotanMontgomeryPrivateKey::createBotanKey()
{
	if (ec.size() == 0 || k.size() == 0) return;

	delete key;
	key = NULL;

	try
	{
		if (BotanUtil::byteString2Oid(ec) != BotanUtil::x25519_oid) return;
		if (k.size() != 32) return;

		Botan::secure_vector<uint8_t> priv(k.size());
		memcpy(&priv[0], k.const_byte_str(), k.size());
		key = new Botan::Curve25519_PrivateKey(priv);
	}
	catch (...)
	{
		ERROR_MSG("Could not create the Botan private key");
	}
}
#endif
