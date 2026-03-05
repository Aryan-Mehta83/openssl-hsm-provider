# HSM Provider + Daemon top-level Makefile
# Builds: provider (OpenSSL 3 shared library), daemon (standalone executable)

CC     = gcc
CFLAGS = -Wall -Wextra -O2 -g

# ------------------------------------------------------------------------------
# Provider (OpenSSL 3 module): provider/provider.c -> lib/provider.so
# ------------------------------------------------------------------------------
PROVIDER_DIR   = provider
PROVIDER_SRC   = $(PROVIDER_DIR)/provider.c
PROVIDER_OUT   = lib
PROVIDER_SO    = $(PROVIDER_OUT)/hsm-provider.so

PROVIDER_CFLAGS = $(CFLAGS) -fPIC
PROVIDER_LDFLAGS = -shared
PROVIDER_LIBS  = -lcrypto

# Optional: use pkg-config for OpenSSL include path
OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null || true)

# ------------------------------------------------------------------------------
# Daemon: daemon/hsm_daemon.c -> bin/hsm_daemon
# ------------------------------------------------------------------------------
DAEMON_DIR    = daemon
DAEMON_SRC    = $(DAEMON_DIR)/hsm_daemon.c
DAEMON_OUT    = bin
DAEMON_BIN    = $(DAEMON_OUT)/hsm_daemon

# liboqs: try pkg-config first, then allow OQS_CFLAGS/OQS_LIBS override
# liboqs (when built with OpenSSL) needs libcrypto for RAND_*, CRYPTO_*, EVP_*, etc.
OQS_CFLAGS ?= $(shell pkg-config --cflags liboqs 2>/dev/null || echo "-I/usr/local/include")
OQS_LIBS   ?= $(shell pkg-config --libs liboqs 2>/dev/null || echo "-loqs -L/usr/local/lib")

DAEMON_CFLAGS = $(CFLAGS) $(OQS_CFLAGS)
DAEMON_LIBS  = $(OQS_LIBS) -lcrypto

# ------------------------------------------------------------------------------
# Test: test_provider/test_hsm_provider.c (exercises provider + daemon)
# ------------------------------------------------------------------------------
TEST_PROVIDER_DIR = test_provider
TEST_SRC          = $(TEST_PROVIDER_DIR)/test_hsm_provider.c
TEST_BIN          = $(TEST_PROVIDER_DIR)/test_hsm_provider

# ------------------------------------------------------------------------------
# Targets
# ------------------------------------------------------------------------------
.PHONY: all provider daemon test clean install dirs run-tests

all: dirs provider daemon

dirs:
	@mkdir -p $(PROVIDER_OUT) $(DAEMON_OUT)

# Provider shared library
provider: $(PROVIDER_SO)

$(PROVIDER_SO): $(PROVIDER_SRC)
	$(CC) $(PROVIDER_CFLAGS) $(OPENSSL_CFLAGS) -c $(PROVIDER_SRC) -o $(PROVIDER_OUT)/provider.o
	$(CC) $(PROVIDER_LDFLAGS) -o $(PROVIDER_SO) $(PROVIDER_OUT)/provider.o $(PROVIDER_LIBS)

# Daemon executable
daemon: $(DAEMON_BIN)

$(DAEMON_BIN): $(DAEMON_SRC)
	$(CC) $(DAEMON_CFLAGS) -o $(DAEMON_BIN) $(DAEMON_SRC) $(DAEMON_LIBS)

# Test program (depends on provider .so; daemon must be running to run tests)
test: provider $(TEST_BIN)

$(TEST_BIN): $(TEST_SRC)
	$(CC) $(CFLAGS) $(OPENSSL_CFLAGS) -o $(TEST_BIN) $(TEST_SRC) -lcrypto

# Run tests (start daemon first: ./bin/hsm_daemon &)
run-tests: test
	$(TEST_PROVIDER_DIR)/test_hsm_provider "$$(pwd)/$(PROVIDER_OUT)/hsm-provider.so"

clean:
	rm -rf $(PROVIDER_OUT) $(DAEMON_OUT)
	rm -f $(TEST_BIN)

# Optional: install provider to OpenSSL modules directory
install: all
	install -d /usr/local/lib/ossl-modules
	install -m 755 $(PROVIDER_SO) /usr/local/lib/ossl-modules/

uninstall:
	rm -f /usr/local/lib/ossl-modules/hsm-provider.so
