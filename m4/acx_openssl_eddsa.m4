AC_DEFUN([ACX_OPENSSL_EDDSA],[
	AC_MSG_CHECKING(for OpenSSL EDDSA ED25519 support)

	tmp_CPPFLAGS=$CPPFLAGS
	tmp_LIBS=$LIBS

	CPPFLAGS="$CPPFLAGS $CRYPTO_INCLUDES"
	LIBS="$CRYPTO_LIBS $LIBS"

	AC_LANG_PUSH([C])
	AC_CACHE_VAL([acx_cv_lib_openssl_ed25519_support],[
		acx_cv_lib_openssl_ed25519_support=no
		AC_RUN_IFELSE([
			AC_LANG_SOURCE([[
				#include <openssl/evp.h>
				#include <openssl/objects.h>
				int main()
				{
					EVP_PKEY_CTX *ctx;

					ctx = EVP_PKEY_CTX_new_id(NID_ED25519, NULL);
					if (ctx == NULL)
						return 1;
					EVP_PKEY_CTX_free(ctx);
					return 0;
				}
			]])
		],[
			AC_MSG_RESULT([Found ED25519])
			acx_cv_lib_openssl_ed25519_support=yes
		],[
			AC_MSG_RESULT([Cannot find ED25519])
			acx_cv_lib_openssl_ed25519_support=no
		],[
			AC_MSG_WARN([Cannot test, ED25519])
			acx_cv_lib_openssl_ed25519_support=yes
		])
	])

	AC_MSG_CHECKING(for OpenSSL EDDSA ED448 support)
	AC_CACHE_VAL([acx_cv_lib_openssl_ed448_support],[
		acx_cv_lib_openssl_ed448_support=no
		AC_RUN_IFELSE([
			AC_LANG_SOURCE([[
				#include <openssl/evp.h>
				#include <openssl/objects.h>
				int main()
				{
					EVP_PKEY_CTX *ctx;

					ctx = EVP_PKEY_CTX_new_id(NID_ED448, NULL);
					if (ctx == NULL)
						return 1;
					EVP_PKEY_CTX_free(ctx);
					return 0;
				}
			]])
		],[
			AC_MSG_RESULT([Found ED448])
			acx_cv_lib_openssl_ed448_support=yes
		],[
			AC_MSG_RESULT([Cannot find ED448])
			acx_cv_lib_openssl_ed448_support=no
		],[
			AC_MSG_WARN([Cannot test, ED448])
			acx_cv_lib_openssl_ed448_support=yes
		])
	])
	AC_LANG_POP([C])

	CPPFLAGS=$tmp_CPPFLAGS
	LIBS=$tmp_LIBS
	have_lib_openssl_ed25519_support="${acx_cv_lib_openssl_ed25519_support}"
	have_lib_openssl_ed448_support="${acx_cv_lib_openssl_ed448_support}"
])

# The pre-hash and context variants came with the EdDSA instances in OpenSSL 3.2
AC_DEFUN([ACX_OPENSSL_EDDSA_INSTANCES],[
	AC_MSG_CHECKING(for OpenSSL EDDSA instances)

	tmp_CPPFLAGS=$CPPFLAGS
	CPPFLAGS="$CPPFLAGS $CRYPTO_INCLUDES"

	AC_LANG_PUSH([C])
	AC_CACHE_VAL([acx_cv_lib_openssl_eddsa_instances],[
		AC_COMPILE_IFELSE([
			AC_LANG_SOURCE([[
				#include <openssl/core_names.h>
				int main()
				{
					const char *name = OSSL_SIGNATURE_PARAM_INSTANCE;
					return name == 0;
				}
			]])
		],[
			acx_cv_lib_openssl_eddsa_instances=yes
		],[
			acx_cv_lib_openssl_eddsa_instances=no
		])
	])
	AC_LANG_POP([C])
	AC_MSG_RESULT([$acx_cv_lib_openssl_eddsa_instances])

	CPPFLAGS=$tmp_CPPFLAGS
	have_lib_openssl_eddsa_instances="${acx_cv_lib_openssl_eddsa_instances}"
])
