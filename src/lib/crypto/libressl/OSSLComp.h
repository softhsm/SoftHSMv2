/*
 * Copyright (c) 2026 SoftHSMv2 contributors
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*****************************************************************************
 OSSLComp.h

 Adaptation of the shared OpenSSL code to the LibreSSL backend
 *****************************************************************************/

#ifndef _SOFTHSM_V2_OSSLCOMP_H
#define _SOFTHSM_V2_OSSLCOMP_H

#include "config.h"
#include "OSSLClassic.h"
#include "OSSLMethod.h"
#include <openssl/objects.h>

// LibreSSL has no Ed448 and X448, the identifiers keep the shared code the same
#define NID_ED448 NID_Ed448
#define EVP_PKEY_ED448 NID_Ed448
#define EVP_PKEY_X448 NID_X448

#endif // !_SOFTHSM_V2_OSSLCOMP_H
