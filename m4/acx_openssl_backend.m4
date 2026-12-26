# Find out which library implements the OpenSSL API and settle the
# implementation of the openssl crypto backend: the one that fits the
# library, or the selected one when the library can build it

AC_DEFUN([ACX_OPENSSL_BACKEND],[
	AC_MSG_CHECKING(for the library behind the OpenSSL API)

	tmp_CPPFLAGS=$CPPFLAGS
	CPPFLAGS="$CPPFLAGS $OPENSSL_INCLUDES"

	AC_LANG_PUSH([C])
	AC_COMPILE_IFELSE([
		AC_LANG_SOURCE([[
			#include <openssl/opensslv.h>
			#include <openssl/crypto.h>
			#ifndef LIBRESSL_VERSION_NUMBER
			#error "Not LibreSSL"
			#endif
			int main() { return 0; }
		]])
	],[
		openssl_library="libressl"
	],[
		AC_COMPILE_IFELSE([
			AC_LANG_SOURCE([[
				#include <openssl/opensslv.h>
				#include <openssl/crypto.h>
				#ifndef OPENSSL_IS_AWSLC
				#error "Not AWS-LC"
				#endif
				int main() { return 0; }
			]])
		],[
			openssl_library="awslc"
		],[
			AC_COMPILE_IFELSE([
				AC_LANG_SOURCE([[
					#include <openssl/opensslv.h>
					#include <openssl/crypto.h>
					#if defined(OPENSSL_IS_BORINGSSL) || OPENSSL_VERSION_NUMBER < 0x30000000L
					#error "Not OpenSSL 3.0 or later"
					#endif
					int main() { return 0; }
				]])
			],[
				openssl_library="openssl3"
			],[
				openssl_library="openssl1"
			])
		])
	])

	case "${openssl_library}" in
		libressl) AC_MSG_RESULT(LibreSSL);;
		awslc)    AC_MSG_RESULT(AWS-LC);;
		openssl3) AC_MSG_RESULT(OpenSSL 3.0 or later);;
		*)        AC_MSG_RESULT(OpenSSL 1.x);;
	esac

	AC_MSG_CHECKING(for the implementation of the OpenSSL crypto backend)
	case "${crypto_openssl_backend}-${openssl_library}" in
		detect-openssl3) crypto_openssl_backend="v3";;
		detect-openssl1) crypto_openssl_backend="v1";;
		detect-libressl) crypto_openssl_backend="libressl";;
		detect-awslc)    crypto_openssl_backend="awslc";;
		v3-openssl3|v1-openssl1|v1-openssl3) ;;
		libressl-libressl|awslc-awslc) ;;
		v3-openssl1)
			AC_MSG_RESULT(v3)
			AC_MSG_ERROR([openssl-v3 needs OpenSSL 3.0 or later. Use --with-crypto-backend=openssl or openssl-v1.]);;
		*)
			AC_MSG_RESULT(${crypto_openssl_backend})
			AC_MSG_ERROR([${crypto_backend} cannot be built with this library. Use --with-crypto-backend=openssl to take the implementation that fits it.]);;
	esac
	AC_MSG_RESULT(${crypto_openssl_backend})

	if test "x${crypto_openssl_backend}" = "xlibressl"; then
		AC_MSG_CHECKING(for LibreSSL version)
		AC_COMPILE_IFELSE([
			AC_LANG_SOURCE([[
				#include <openssl/opensslv.h>
				#if LIBRESSL_VERSION_NUMBER < 0x3090000fL
				#error "LibreSSL too old"
				#endif
				int main() { return 0; }
			]])
		],[
			AC_MSG_RESULT([>= 3.9.0])
		],[
			AC_MSG_RESULT([< 3.9.0])
			AC_MSG_ERROR([LibreSSL library too old (3.9.0 or later required)])
		])
	fi
	AC_LANG_POP([C])

	CPPFLAGS=$tmp_CPPFLAGS
])
