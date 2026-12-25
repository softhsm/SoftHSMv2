/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 softhsm2-keyconv-ossl.h

 Header file for OpenSSL implemented
 *****************************************************************************/

#ifndef _SOFTHSM_V2_SOFTHSM2_KEYCONV_OSSL_H
#define _SOFTHSM_V2_SOFTHSM2_KEYCONV_OSSL_H

#include "softhsm2-keyconv.h"
#include <openssl/evp.h>

// Create the key from the key material with the API of the crypto backend
EVP_PKEY* crypto_rsa_pkey(key_material_t* pkey);
EVP_PKEY* crypto_dsa_pkey(key_material_t* pkey);

#endif // !_SOFTHSM_V2_SOFTHSM2_KEYCONV_OSSL_H
