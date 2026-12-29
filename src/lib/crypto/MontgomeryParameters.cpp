/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 MontgomeryParameters.cpp

 Montgomery (X25519/X448) curve parameters, only used for key generation
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "MontgomeryParameters.h"
#include <string.h>

// The type
/*static*/ const char* MontgomeryParameters::type = "Montgomery parameters";

void MontgomeryParameters::setEC(const ByteString& inEC)
{
	ec = inEC;
}

const ByteString& MontgomeryParameters::getEC() const
{
	return ec;
}

bool MontgomeryParameters::areOfType(const char* inType)
{
	return (strcmp(type, inType) == 0);
}

ByteString MontgomeryParameters::serialise() const
{
	return ec.serialise();
}

bool MontgomeryParameters::deserialise(ByteString& serialised)
{
	ByteString dEC = ByteString::chainDeserialise(serialised);

	if (dEC.size() == 0)
	{
		return false;
	}

	setEC(dEC);

	return true;
}
