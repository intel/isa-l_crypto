CFLAGS += -I ../../include -I ../../include/isa-l_crypto -I ../../include/internal -DNO_COMPAT_ISAL_CRYPTO_API_2_24
libs += ../../bin/isa-l_crypto.a
tests = $(patsubst %test.c, %test, $(wildcard *_test.c))

# Check if OpenSSL provides SM3 (some distributions build OpenSSL with no-sm3)
have_openssl_sm3 := $(shell \
	printf '\043include <openssl/evp.h>\nconst EVP_MD *sm3_md(void) { return EVP_sm3(); }\n' | \
	$(CC) $(CFLAGS) -Werror=implicit-function-declaration -x c -c - -o /dev/null > /dev/null 2>&1 && \
	echo yes)
ifneq ($(have_openssl_sm3),yes)
  tests := $(filter-out sm3_%,$(tests))
endif

tests: $(tests)
$(tests): $(libs)
%test: %test.c
	$(CC) $< $(libs) $(CFLAGS) $(LDLIBS) -o $@
$(libs):
	$(MAKE) -C ../../ -f Makefile.unx
test: $(addsuffix .run,$(tests))
	@echo ALL PASS
$(addsuffix .run,$(tests)): %.run: %
	$(SIM) ./$<
	@echo Completed run: $<
clean:
	$(RM) *.o $(tests)

$(tests): LDLIBS += -lcrypto
