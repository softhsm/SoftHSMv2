/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 MontgomeryPublicKey.cpp

 Montgomery (X25519/X448) public key class
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "DerUtil.h"
#include "MontgomeryPublicKey.h"
#include <string.h>

/*static*/ const char* MontgomeryPublicKey::type = "Abstract Montgomery public key";

bool MontgomeryPublicKey::isOfType(const char* inType)
{
	return !strcmp(type, inType);
}

unsigned long MontgomeryPublicKey::getBitLength() const
{
	return getOutputLength() * 8;
}

unsigned long MontgomeryPublicKey::getOutputLength() const
{
	return DERUTIL::octet2Raw(a).size();
}

void MontgomeryPublicKey::setEC(const ByteString& inEC)
{
	ec = inEC;
}

void MontgomeryPublicKey::setA(const ByteString& inA)
{
	a = inA;
}

const ByteString& MontgomeryPublicKey::getEC() const
{
	return ec;
}

const ByteString& MontgomeryPublicKey::getA() const
{
	return a;
}

ByteString MontgomeryPublicKey::serialise() const
{
	return ec.serialise() +
	       a.serialise();
}

bool MontgomeryPublicKey::deserialise(ByteString& serialised)
{
	ByteString dEC = ByteString::chainDeserialise(serialised);
	ByteString dA = ByteString::chainDeserialise(serialised);

	if ((dEC.size() == 0) ||
	    (dA.size() == 0))
	{
		return false;
	}

	setEC(dEC);
	setA(dA);

	return true;
}
