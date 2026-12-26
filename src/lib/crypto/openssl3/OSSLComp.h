/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLComp.h

 Adaptation of the shared OpenSSL code to the OpenSSL 3.0+ backend
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLCOMP_H
#define _SOFTHSM_V2_OSSLCOMP_H

#include <openssl/dh.h>
#include <openssl/evp.h>

namespace OSSL
{
	// Let the library pad the DH secret, it does that in constant time
	static inline bool padDHSecret(EVP_PKEY_CTX* ctx)
	{
		return EVP_PKEY_CTX_set_dh_pad(ctx, 1) > 0;
	}
}

#endif // !_SOFTHSM_V2_OSSLCOMP_H
