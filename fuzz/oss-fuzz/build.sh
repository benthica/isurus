#!/bin/bash -eu
$CC $CFLAGS -std=c99 -D_GNU_SOURCE -DISURUS_LIBFUZZER -Iruntime \
  tests/fuzz/fuzz_crypto_and_protocols.c \
  $LIB_FUZZING_ENGINE -pthread \
  -o "$OUT/fuzz_crypto_and_protocols"
