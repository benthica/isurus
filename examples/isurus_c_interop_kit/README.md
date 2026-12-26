# Isurus C99 Runtime Interop Kit

Minimal starter showing an Isurus `.isr` application paired with the unified
54-header C99 runtime SDK (`runtime/isurus_stack.h`, version
`isurus-stack-1.1.0`), including `isurus_reactor_net.h` under the network
subsystem.

## Contents

- `isurus.toml` — strict least-privilege policy (`allow = ["IO", "Env"]`, no `FFI` or network calls needed for the schema/contract example).
- `src/main.isr` — `#[derive(Json)]` mirror of `isurus_stack_capabilities_json()`, `#[no_heap]` contract-checked SDK module counts (`54` full / `43` with `ISURUS_STACK_NO_NETWORK`), power-of-two ring buffer checks matching `isurus_rnet_ring_t`, and built-in unit tests.

## Quickstart

From the repository root (after building the `isurus` CLI):

```sh
# 1. Verify the Isurus app
isurus check examples/isurus_c_interop_kit/src/main.isr
isurus test examples/isurus_c_interop_kit/src/main.isr
isurus build examples/isurus_c_interop_kit/src/main.isr

# 2. Verify the 54-header C99 SDK co-inclusion alongside the app (zero -lm)
cc -std=c99 -O2 -Wall -Wextra -Werror -Iruntime tests/test_wave10_stack_coinclusion.c -o /tmp/test_w10_coinclusion
/tmp/test_w10_coinclusion

# 3. Optional: opt out of the network subsystem (11 headers -> 43 total)
cc -std=c99 -O2 -Wall -Wextra -Werror -DISURUS_STACK_NO_NETWORK -Iruntime tests/test_isurus_stack_sdk.c -o /tmp/test_sdk_nonet
```

## Notes

- All 54 headers in `runtime/isurus_stack.h` are strict ISO C99, header-only, `static inline`, zero external dependencies, and require no `-lm`.
- Codegen-only PQC wrapper headers (`isurus_hybrid_sig*.h`, `isurus_mldsa.h`, `isurus_mlkem.h`, `isurus_xwing*.h`) remain intentionally excluded from `isurus_stack.h`.
