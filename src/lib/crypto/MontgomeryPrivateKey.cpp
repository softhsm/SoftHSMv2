/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 MontgomeryPrivateKey.cpp

 Montgomery (X25519/X448) private key class
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "MontgomeryPrivateKey.h"
#include <string.h>

/*static*/ const char* MontgomeryPrivateKey::type = "Abstract Montgomery private key";

bool MontgomeryPrivateKey::isOfType(const char* inType)
{
	return !strcmp(type, inType);
}

unsigned long MontgomeryPrivateKey::getBitLength() const
{
	return getOutputLength() * 8;
}

unsigned long MontgomeryPrivateKey::getOutputLength() const
{
	return k.size();
}

void MontgomeryPrivateKey::setK(const ByteString& inK)
{
	k = inK;
}

void MontgomeryPrivateKey::setEC(const ByteString& inEC)
{
	ec = inEC;
}

const ByteString& MontgomeryPrivateKey::getK() const
{
	return k;
}

const ByteString& MontgomeryPrivateKey::getEC() const
{
	return ec;
}

ByteString MontgomeryPrivateKey::serialise() const
{
	return ec.serialise() +
	       k.serialise();
}

bool MontgomeryPrivateKey::deserialise(ByteString& serialised)
{
	ByteString dEC = ByteString::chainDeserialise(serialised);
	ByteString dK = ByteString::chainDeserialise(serialised);

	if ((dEC.size() == 0) ||
	    (dK.size() == 0))
	{
		return false;
	}

	setEC(dEC);
	setK(dK);

	return true;
}
