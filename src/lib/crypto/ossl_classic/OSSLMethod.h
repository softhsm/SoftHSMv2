/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLMethod.h

 Selection of the built-in implementation for the low-level key objects
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLMETHOD_H
#define _SOFTHSM_V2_OSSLMETHOD_H

#include "config.h"
#include <openssl/rsa.h>
#include <openssl/dsa.h>
#include <openssl/dh.h>
#ifdef WITH_ECC
#include <openssl/ec.h>
#endif

namespace OSSL
{
	// Use the OpenSSL implementation and not any engine
	static inline void useBuiltinMethod(RSA* rsa)
	{
		RSA_set_method(rsa, RSA_PKCS1_OpenSSL());
	}

	static inline void useBuiltinMethod(DSA* dsa)
	{
		DSA_set_method(dsa, DSA_OpenSSL());
	}

	static inline void useBuiltinMethod(DH* dh)
	{
		DH_set_method(dh, DH_OpenSSL());
	}

#ifdef WITH_ECC
	static inline void useBuiltinMethod(EC_KEY* eckey)
	{
		EC_KEY_set_method(eckey, EC_KEY_OpenSSL());
	}
#endif
}

#endif // !_SOFTHSM_V2_OSSLMETHOD_H
