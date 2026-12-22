/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSAttributeTests.h

 Contains test cases to test the object store attribute implementation
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSATTRIBUTETESTS_H
#define _SOFTHSM_V2_OSATTRIBUTETESTS_H

#include <cppunit/extensions/HelperMacros.h>

class OSAttributeTests : public CppUnit::TestFixture
{
	CPPUNIT_TEST_SUITE(OSAttributeTests);
	CPPUNIT_TEST(testPeekValue);
	CPPUNIT_TEST_SUITE_END();

public:
	void testPeekValue();

	void setUp();
	void tearDown();

private:
};

#endif // !_SOFTHSM_V2_OSATTRIBUTETESTS_H
