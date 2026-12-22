/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSAttributeTests.cpp

 Contains test cases to test the object store attribute implementation
 *****************************************************************************/

#include <stdlib.h>
#include <string.h>
#include <map>
#include <set>
#include <cppunit/extensions/HelperMacros.h>
#include "OSAttributeTests.h"
#include "OSAttribute.h"
#include "ByteString.h"
#include "cryptoki.h"

CPPUNIT_TEST_SUITE_REGISTRATION(OSAttributeTests);

void OSAttributeTests::setUp()
{
}

void OSAttributeTests::tearDown()
{
}

void OSAttributeTests::testPeekValue()
{
	ByteString value;

	// Boolean
	bool boolValue = true;
	OSAttribute boolAttr(boolValue);
	CPPUNIT_ASSERT(boolAttr.peekValue(value));
	CPPUNIT_ASSERT(value.size() == sizeof(boolValue));
	CPPUNIT_ASSERT(memcmp(value.const_byte_str(), &boolValue, sizeof(boolValue)) == 0);

	// Unsigned long
	unsigned long ulongValue = 0x12345678;
	OSAttribute ulongAttr(ulongValue);
	CPPUNIT_ASSERT(ulongAttr.peekValue(value));
	CPPUNIT_ASSERT(value.size() == sizeof(ulongValue));
	CPPUNIT_ASSERT(memcmp(value.const_byte_str(), &ulongValue, sizeof(ulongValue)) == 0);

	// Byte string
	ByteString bytes("0102030405");
	OSAttribute bytesAttr(bytes);
	CPPUNIT_ASSERT(bytesAttr.peekValue(value));
	CPPUNIT_ASSERT(value == bytes);

	// An empty byte string replaces the previous value with an empty one
	ByteString empty;
	OSAttribute emptyAttr(empty);
	CPPUNIT_ASSERT(emptyAttr.peekValue(value));
	CPPUNIT_ASSERT(value.size() == 0);

	// Mechanism type set
	std::set<CK_MECHANISM_TYPE> mechs;
	mechs.insert(CKM_RSA_PKCS);
	mechs.insert(CKM_AES_CBC);
	OSAttribute mechsAttr(mechs);
	CPPUNIT_ASSERT(mechsAttr.peekValue(value));
	CPPUNIT_ASSERT(value.size() == 2 * sizeof(CK_MECHANISM_TYPE));
	CK_MECHANISM_TYPE expectedMechs[] = { CKM_RSA_PKCS, CKM_AES_CBC };
	CPPUNIT_ASSERT(memcmp(value.const_byte_str(), expectedMechs, sizeof(expectedMechs)) == 0);

	// An empty mechanism type set gives an empty value
	std::set<CK_MECHANISM_TYPE> noMechs;
	OSAttribute noMechsAttr(noMechs);
	CPPUNIT_ASSERT(noMechsAttr.peekValue(value));
	CPPUNIT_ASSERT(value.size() == 0);

	// An attribute map has no value to peek
	std::map<CK_ATTRIBUTE_TYPE,OSAttribute> attrMap;
	attrMap.insert(std::pair<CK_ATTRIBUTE_TYPE,OSAttribute>(CKA_TOKEN, boolAttr));
	OSAttribute mapAttr(attrMap);
	CPPUNIT_ASSERT(!mapAttr.peekValue(value));
}
