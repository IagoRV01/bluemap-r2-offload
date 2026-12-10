# bluemap-r2-offload
VERSION    ?= 1.0.0
PREFIX     ?= /usr/local
BINDIR     ?= $(PREFIX)/bin
DESTDIR    ?=

CC         ?= cc
PKG_CONFIG ?= pkg-config

# User-overridable flags (make CFLAGS=... LDFLAGS=...) are appended to the
# flags the build needs, never replacing them.
CFLAGS     ?= -O2 -g
LDFLAGS    ?=

BASE_CFLAGS  = -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wconversion -Wno-sign-conversion \
               -fstack-protector-strong -D_FORTIFY_SOURCE=2 -DBR2_VERSION='"$(VERSION)"' \
               $(shell $(PKG_CONFIG) --cflags libcurl libcrypto)
BASE_LDFLAGS = -pthread -Wl,-z,relro,-z,now
LIBS         = $(shell $(PKG_CONFIG) --libs libcurl libcrypto)

ALL_CFLAGS   = $(BASE_CFLAGS) $(CPPFLAGS) $(CFLAGS)
ALL_LDFLAGS  = $(BASE_LDFLAGS) $(LDFLAGS)

SRC = src/util.c src/s3.c src/tile.c src/offload.c src/quota.c
OBJ = $(SRC:.c=.o)
HDR = $(wildcard src/*.h)

all: bluemap-r2-offload

bluemap-r2-offload: $(OBJ) src/main.o
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ $(LIBS)

src/%.o: src/%.c $(HDR)
	$(CC) $(ALL_CFLAGS) -c -o $@ $<

tests/unit_tests: tests/unit_tests.c $(OBJ) $(HDR)
	$(CC) $(ALL_CFLAGS) -Isrc $(ALL_LDFLAGS) -o $@ tests/unit_tests.c $(OBJ) $(LIBS)

# The integration tests exit with 77 (skipped) when botocore is missing.
test: tests/unit_tests bluemap-r2-offload
	./tests/unit_tests
	./tests/integration.sh || [ $$? -eq 77 ]

check: test

install: bluemap-r2-offload
	install -D -m 0755 bluemap-r2-offload $(DESTDIR)$(BINDIR)/bluemap-r2-offload

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/bluemap-r2-offload

clean:
	rm -f src/*.o bluemap-r2-offload tests/unit_tests

.PHONY: all test check install uninstall clean
