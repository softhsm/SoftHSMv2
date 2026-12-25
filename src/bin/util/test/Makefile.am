MAINTAINERCLEANFILES = 		$(srcdir)/Makefile.in

TESTS_ENVIRONMENT =		top_builddir='$(top_builddir)' top_srcdir='$(top_srcdir)' srcdir='$(srcdir)' builddir='$(builddir)'

TESTS = 			ed25519-import-key-test.sh x25519-import-key-test.sh \
				ed448-import-key-test.sh x448-import-key-test.sh \
				mldsa44-import-key-test.sh mlkem512-import-key-test.sh p11prov-test.sh \
				p11engine-test.sh

check_SCRIPTS =			$(TESTS)

EXTRA_DIST =			$(srcdir)/CMakeLists.txt \
				$(srcdir)/test-common.sh \
				$(srcdir)/import-key-test-common.sh \
				$(srcdir)/eddsa-import-key-test-common.sh \
				$(srcdir)/ed25519-import-key-test.sh \
				$(srcdir)/x25519-import-key-test.sh \
				$(srcdir)/ed448-import-key-test.sh \
				$(srcdir)/x448-import-key-test.sh \
				$(srcdir)/mldsa44-import-key-test.sh \
				$(srcdir)/mlkem512-import-key-test.sh \
				$(srcdir)/p11prov-test.sh \
				$(srcdir)/p11engine-test.sh
