project(softhsm_crypto)

set(INCLUDE_DIRS ${PROJECT_SOURCE_DIR}
                 ${PROJECT_SOURCE_DIR}/../common
                 ${PROJECT_SOURCE_DIR}/../data_mgr
                 ${PROJECT_SOURCE_DIR}/../object_store
                 ${PROJECT_SOURCE_DIR}/../pkcs11
                 ${PROJECT_SOURCE_DIR}/../slot_mgr
                 ${CRYPTO_INCLUDES}
                 )

set(SOURCES AESKey.cpp
            AsymmetricAlgorithm.cpp
            AsymmetricKeyPair.cpp
            CryptoFactory.cpp
            DerUtil.cpp
            DESKey.cpp
            DHParameters.cpp
            DHPrivateKey.cpp
            DHPublicKey.cpp
            DSAParameters.cpp
            DSAPrivateKey.cpp
            DSAPublicKey.cpp
            ECParameters.cpp
            ECPrivateKey.cpp
            ECPublicKey.cpp
            EDPrivateKey.cpp
            EDPublicKey.cpp
            EDDSAMechanismParam.cpp
            EDDSAUtil.cpp
            GOSTPrivateKey.cpp
            GOSTPublicKey.cpp
            HashAlgorithm.cpp
            MacAlgorithm.cpp
            MontgomeryParameters.cpp
            MontgomeryPrivateKey.cpp
            MontgomeryPublicKey.cpp
            MontgomeryUtil.cpp
            MLDSAMechanismParam.cpp
            MLDSAParameters.cpp
            MLDSAPrivateKey.cpp
            MLDSAPublicKey.cpp
            MLDSAUtil.cpp
            MLKEMParameters.cpp
            MLKEMPrivateKey.cpp
            MLKEMPublicKey.cpp
            MLKEMUtil.cpp
            RSAMechanismParam.cpp
            SLHDSAMechanismParam.cpp
            SLHDSAParameters.cpp
            SLHDSAPrivateKey.cpp
            SLHDSAPublicKey.cpp
            SLHDSAUtil.cpp
            RSAParameters.cpp
            RSAPrivateKey.cpp
            RSAPublicKey.cpp
            RSAUtil.cpp
            SymmetricAlgorithm.cpp
            SymmetricKey.cpp
            )

# Shared by all the implementations of the openssl backend
if(WITH_OPENSSL)
    list(APPEND SOURCES OSSLAES.cpp
                        OSSLChaCha20Poly1305.cpp
                        OSSLCMAC.cpp
                        OSSLCryptoFactory.cpp
                        OSSLDES.cpp
                        OSSLDH.cpp
                        OSSLDHKeyPair.cpp
                        OSSLDSA.cpp
                        OSSLDSAKeyPair.cpp
                        OSSLECDH.cpp
                        OSSLECDSA.cpp
                        OSSLECKeyPair.cpp
                        OSSLEDDSA.cpp
                        OSSLEDKeyPair.cpp
                        OSSLEDPrivateKey.cpp
                        OSSLEDPublicKey.cpp
                        OSSLMontgomeryKeyPair.cpp
                        OSSLMontgomeryPrivateKey.cpp
                        OSSLMontgomeryPublicKey.cpp
                        OSSLMontgomery.cpp
                        OSSLEVPHashAlgorithm.cpp
                        OSSLEVPSymmetricAlgorithm.cpp
                        OSSLHMAC.cpp
                        OSSLMD5.cpp
                        OSSLRNG.cpp
                        OSSLRSA.cpp
                        OSSLRSAKeyPair.cpp
                        OSSLSHA1.cpp
                        OSSLSHA224.cpp
                        OSSLSHA256.cpp
                        OSSLSHA384.cpp
                        OSSLSHA512.cpp
                        OSSLSHA3_224.cpp
                        OSSLSHA3_256.cpp
                        OSSLSHA3_384.cpp
                        OSSLSHA3_512.cpp
                        OSSLUtil.cpp
                        )

    if(WITH_EDDSA_CONTEXT)
        list(APPEND SOURCES openssl3/OSSLEDDSAInit.cpp)
    else()
        list(APPEND SOURCES OSSLEDDSAInit.cpp)
    endif()

    # openssl-v3: the provider API of OpenSSL 3.0 and later
    if(WITH_OPENSSL_BACKEND STREQUAL "v3")
        list(APPEND SOURCES openssl3/OSSLBackend.cpp
                            openssl3/OSSLDHGen.cpp
                            openssl3/OSSLDHPrivateKey.cpp
                            openssl3/OSSLDHPublicKey.cpp
                            openssl3/OSSLDSAGen.cpp
                            openssl3/OSSLDSAPrivateKey.cpp
                            openssl3/OSSLDSAPublicKey.cpp
                            openssl3/OSSLECGen.cpp
                            openssl3/OSSLECPrivateKey.cpp
                            openssl3/OSSLECPublicKey.cpp
                            openssl3/OSSLEVPMac.cpp
                            openssl3/OSSLMLDSA.cpp
                            openssl3/OSSLMLDSAKeyPair.cpp
                            openssl3/OSSLMLDSAPrivateKey.cpp
                            openssl3/OSSLMLDSAPublicKey.cpp
                            openssl3/OSSLMLKEM.cpp
                            openssl3/OSSLMLKEMKeyPair.cpp
                            openssl3/OSSLMLKEMPrivateKey.cpp
                            openssl3/OSSLMLKEMPublicKey.cpp
                            openssl3/OSSLPKey.cpp
                            openssl3/OSSLRSAPrivateKey.cpp
                            openssl3/OSSLRSAPublicKey.cpp
                            openssl3/OSSLSLHDSA.cpp
                            openssl3/OSSLSLHDSAKeyPair.cpp
                            openssl3/OSSLSLHDSAPrivateKey.cpp
                            openssl3/OSSLSLHDSAPublicKey.cpp
                            )
    # Shared by the ones for the OpenSSL 1.1.1 API: v1, libressl and awslc
    else()
        list(APPEND SOURCES ossl_classic/OSSLDHGen.cpp
                            ossl_classic/OSSLDHPrivateKey.cpp
                            ossl_classic/OSSLDHPublicKey.cpp
                            ossl_classic/OSSLDSAGen.cpp
                            ossl_classic/OSSLDSAPrivateKey.cpp
                            ossl_classic/OSSLDSAPublicKey.cpp
                            ossl_classic/OSSLECGen.cpp
                            ossl_classic/OSSLECPrivateKey.cpp
                            ossl_classic/OSSLECPublicKey.cpp
                            ossl_classic/OSSLEVPCMacAlgorithm.cpp
                            ossl_classic/OSSLEVPMacAlgorithm.cpp
                            ossl_classic/OSSLRSAPrivateKey.cpp
                            ossl_classic/OSSLRSAPublicKey.cpp
                            )
    endif()

    # openssl-v1: OpenSSL 1.1.1, or a later one with its deprecated API
    if(WITH_OPENSSL_BACKEND STREQUAL "v1")
        list(APPEND SOURCES openssl1/OSSLBackend.cpp
                            openssl1/OSSLGOST.cpp
                            openssl1/OSSLGOSTKeyPair.cpp
                            openssl1/OSSLGOSTPrivateKey.cpp
                            openssl1/OSSLGOSTPublicKey.cpp
                            openssl1/OSSLGOSTR3411.cpp
                            )
    elseif(WITH_OPENSSL_BACKEND MATCHES "^(libressl|awslc)$")
        list(APPEND SOURCES ossl_classic/OSSLBackend.cpp)
    endif()

    # AWS-LC has its own functions for the AES key wrapping
    if(WITH_OPENSSL_BACKEND STREQUAL "awslc")
        list(APPEND SOURCES awslc/OSSLAESWrap.cpp)
    else()
        list(APPEND SOURCES OSSLAESWrap.cpp)
    endif()
endif(WITH_OPENSSL)

if(WITH_BOTAN)
    list(APPEND SOURCES BotanAES.cpp
                        BotanChaCha20Poly1305.cpp
                        BotanCryptoFactory.cpp
                        BotanDES.cpp
                        BotanDH.cpp
                        BotanDHKeyPair.cpp
                        BotanDHPrivateKey.cpp
                        BotanDHPublicKey.cpp
                        BotanDSA.cpp
                        BotanDSAKeyPair.cpp
                        BotanDSAPrivateKey.cpp
                        BotanDSAPublicKey.cpp
                        Botan_ecb.cpp
                        BotanECDH.cpp
                        BotanECDHKeyPair.cpp
                        BotanECDHPrivateKey.cpp
                        BotanECDHPublicKey.cpp
                        BotanECDSA.cpp
                        BotanECDSAKeyPair.cpp
                        BotanECDSAPrivateKey.cpp
                        BotanECDSAPublicKey.cpp
                        BotanEDDSA.cpp
                        BotanEDKeyPair.cpp
                        BotanEDPrivateKey.cpp
                        BotanEDPublicKey.cpp
                        BotanMontgomeryKeyPair.cpp
                        BotanMontgomeryPrivateKey.cpp
                        BotanMontgomeryPublicKey.cpp
                        BotanMontgomery.cpp
                        BotanGOST.cpp
                        BotanGOSTKeyPair.cpp
                        BotanGOSTPrivateKey.cpp
                        BotanGOSTPublicKey.cpp
                        BotanGOSTR3411.cpp
                        BotanHashAlgorithm.cpp
                        BotanMacAlgorithm.cpp
                        BotanMAC.cpp
                        BotanMD5.cpp
                        BotanRNG.cpp
                        BotanRSA.cpp
                        BotanRSAKeyPair.cpp
                        BotanRSAPrivateKey.cpp
                        BotanRSAPublicKey.cpp
                        BotanSHA1.cpp
                        BotanSHA224.cpp
                        BotanSHA256.cpp
                        BotanSHA384.cpp
                        BotanSHA512.cpp
                        BotanSHA3_224.cpp
                        BotanSHA3_256.cpp
                        BotanSHA3_384.cpp
                        BotanSHA3_512.cpp
                        BotanSymmetricAlgorithm.cpp
                        BotanUtil.cpp
                        )
endif(WITH_BOTAN)

if(WIN32)
	list(APPEND INCLUDE_DIRS ${PROJECT_SOURCE_DIR}/../win32)
ENDIF()

if(WITH_BOTAN AND CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
	# mute botan specific warnings
	# https://github.com/randombit/botan/issues/486
	list(APPEND COMPILE_OPTIONS "/wd4250;/wd4251;/wd4275;/wd4127;/wd4273")
endif()

include_directories(${INCLUDE_DIRS})
add_library(${PROJECT_NAME} OBJECT ${SOURCES})
target_compile_options(${PROJECT_NAME} PRIVATE ${COMPILE_OPTIONS})

# Versions before CMake 3.12 cannot use target_link_libraries on object
# libraries, a workaround exists in src/lib/CMakeLists.txt.
if(NOT CMAKE_VERSION VERSION_LESS "3.12")
        target_link_libraries(${PROJECT_NAME} ${CRYPTO_LIBS})
endif()

if(BUILD_TESTS)
    add_subdirectory(test)
endif(BUILD_TESTS)
