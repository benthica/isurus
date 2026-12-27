#!/bin/bash -eu
$CC $CFLAGS -std=c99 -D_GNU_SOURCE -DISURUS_LIBFUZZER -Iruntime \
  -c tests/fuzz/fuzz_crypto_and_protocols.c \
  -o "$WORK/fuzz_crypto_and_protocols.o"

$CXX $CXXFLAGS \
  "$WORK/fuzz_crypto_and_protocols.o" \
  $LIB_FUZZING_ENGINE -pthread \
  -o "$OUT/fuzz_crypto_and_protocols"
