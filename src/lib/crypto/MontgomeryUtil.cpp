/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 MontgomeryUtil.cpp

 Helpers for the Montgomery (X25519/X448) key types
 *****************************************************************************/

#include "config.h"
#include "MontgomeryUtil.h"
#include <string.h>

/*static*/ bool MontgomeryUtil::isSupported(const ByteString& ecParams)
{
	if (getCurveFamily(ecParams) != Montgomery)
		return false;

#ifndef WITH_ED448
	// id-X448 is 1.3.101.111, or the name curve448
	static const unsigned char x448Oid[] = { 0x06, 0x03, 0x2b, 0x65, 0x6f };
	static const char x448Name[] = "curve448";
	const unsigned char* der = ecParams.const_byte_str();
	size_t len = ecParams.size();
	if (len == sizeof(x448Oid) && memcmp(der, x448Oid, len) == 0)
		return false;
	if (len == sizeof(x448Name) + 1 && der[0] == 0x13 && memcmp(der + 2, x448Name, sizeof(x448Name) - 1) == 0)
		return false;
#endif

	return true;
}

/*static*/ MontgomeryUtil::CurveFamily MontgomeryUtil::getCurveFamily(const ByteString& ecParams)
{
	// id-X25519, id-X448, id-Ed25519, id-Ed448: 1.3.101.{110,111,112,113}
	static const unsigned char oidPrefix[] = { 0x06, 0x03, 0x2b, 0x65 };
	// curve25519, curve448, edwards25519, edwards448 as PrintableString
	static const char* const montgomeryNames[] = { "curve25519", "curve448" };
	static const char* const edwardsNames[] = { "edwards25519", "edwards448" };

	const unsigned char* der = ecParams.const_byte_str();
	size_t len = ecParams.size();

	if (len == sizeof(oidPrefix) + 1 && memcmp(der, oidPrefix, sizeof(oidPrefix)) == 0)
	{
		switch (der[sizeof(oidPrefix)])
		{
			case 0x6e:
			case 0x6f:
				return Montgomery;
			case 0x70:
			case 0x71:
				return Edwards;
			default:
				return UnknownCurve;
		}
	}

	// PrintableString with a short form length
	if (len >= 2 && der[0] == 0x13 && der[1] == len - 2)
	{
		for (size_t i = 0; i < sizeof(montgomeryNames) / sizeof(montgomeryNames[0]); i++)
		{
			if (strlen(montgomeryNames[i]) == len - 2 && memcmp(der + 2, montgomeryNames[i], len - 2) == 0)
				return Montgomery;
		}
		for (size_t i = 0; i < sizeof(edwardsNames) / sizeof(edwardsNames[0]); i++)
		{
			if (strlen(edwardsNames[i]) == len - 2 && memcmp(der + 2, edwardsNames[i], len - 2) == 0)
				return Edwards;
		}
	}

	return UnknownCurve;
}
