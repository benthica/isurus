# Isurus ownership, callable values, and trait bounds

## Goal

Make dynamic text and callback-heavy programs practical for long-running Isurus
processes. Extend the behavior already covered by the v2.2 callback, v2.4
static-trait, and v2.5 closure integration tests. Preserve existing source
syntax and behavior, scoped capabilities, taint and linear checks, strict C99
on Linux/macOS/Windows, and the compiler's zero-dependency Rust build.

This design covers the remaining parts of `ROADMAP.md` items 20 and 21 described
below. A full HTTP router belongs to item 22. The acceptance case here is
passing a Isurus request handler across an API boundary, with response strings
alive through the write and released afterward.

## Delivery order

| Slice | Outcome | Dependency |
| --- | --- | --- |
| Dynamic string and composite ownership | Reclaim managed allocations throughout ordinary Isurus code and keep recursive ownership shapes disallowed | Existing Perceus runtime and C99 emitter |
| Static trait bounds | Invoke a declared contract from one generic body specialized for multiple types | Existing static traits and monomorphization; independent of runtime ownership |
| Capturing callbacks | Invoke first-class values with captured state, including values returned or stored beyond their creation scope | Ownership rules and managed composite cleanup from the first slice |

The first two slices can be designed and verified independently, but both
can touch the checker, C emitter, and integration tests. Integrate through
separate branches and reconcile those files before starting callable lowering.

## Dynamic string and composite ownership

Use an immutable, managed string value with an explicit owner for dynamic bytes.
Literals have static storage. Treat borrowed foreign pointers as adapter
inputs and copy them when exposing values whose lifetime cannot be guaranteed.
Keep an explicit C `const char *` boundary wherever the existing FFI ABI uses
it. Convert runtime producers and consumers together: concatenation,
formatting, JSON, arguments and environment, file I/O, and network I/O all need
an explicit ownership contract. Existing public arena operations must remain
usable; managed Isurus strings that escape an arena mark remain valid after reset.

Pass inputs as borrows unless an operation explicitly consumes them. Return
managed values as owned results. Lower owned temporaries explicitly, including
nested calls, discarded expressions, matching, and `?`. Replacing a value
must acquire its new ownership before releasing the previous value. Generate
recursive retain/drop behavior for named and inline composites, including
collection elements and keys; container reads and consuming operations must
each define who owns their result. Preserve copy-on-write, evaluation order,
and cleanup on all normal and early exits. Keep `str` usable across `spawn`
with synchronized ownership at the thread boundary. Secret string storage
must have independent ownership when needed to prevent aliases of public
storage from being wiped; wipe secret backing bytes on final release.

Keep `E228_CYCLIC_TYPE` as the static prevention rule for recursive data
layouts, including those reachable through collections and wrappers. Do not
add a heap collector: existing safe Isurus has no demonstrated strong cycle
construction that requires one. Extend ownership-shape checks when callable
environments become owners. Sharing an acyclic object must remain legal. If
a proposed storage operation cannot be shown to preserve acyclic ownership
in the supported callable subset, reject it rather than silently leak.

**Acceptance:** Use a test allocation counter that includes managed string
buffers. In a single process, repeat formatting, JSON, file reads, and local
request/response I/O until bounded growth would be detectable, and require
live allocations to return to the starting count after each completed batch.
Cover early exits, discarded values, assignment and self-assignment, nested
collections/wrappers, sharing, arena reset, spawn, FFI, and secret cleanup.
Reject self/mutual recursion through collections/wrappers and allow acyclic
sharing. Compile native fixtures through `src/cc.rs` on the existing OS matrix.

## Static trait bounds

Add a single nominal trait bound per generic type parameter, as in
`fn describe[T: Describe](value: T)`. Preserve unbounded generic parameters
and the existing concrete receiver syntax. Allow `Self` as the trait
receiver for bounds shared by multiple implementing types; substitute the
implementation target when matching method signatures. For this slice, bounds
and implementations resolve within the declaring module. Existing module
imports continue to work as before.

Check bounded bodies against their declared contracts even when unused. Require
explicit conformance in each specialization. Resolve a qualified call by
trait, receiver type, and method; reject ambiguous unqualified calls instead
of selecting an arbitrary implementation. Give semantic lookups distinct
identities per specialization while preserving original spans for diagnostics.
Emit direct C99 calls and retain the existing exact capability checks for
implementations. Include impl bodies in existing policy and audit traversals,
preserve declarations through formatting, and report consistent errors
through CLI, LSP, and MCP. Heterogeneous trait values and runtime vtables are
outside this slice.

**Acceptance:** Run one generic function with two different conforming types in
one executable, including a concrete method with the same name on a second
trait. Reject missing conformance, undeclared methods in unused templates,
ambiguous method calls, and signature or scoped-capability mismatches.
Check formatting round trips and policy visibility of impl bodies, alongside
existing unbounded generic, callback, and trait tests.

## Capturing callable values

Preserve Isurus function-type syntax, named callback compatibility, and the
direct-call path. Represent a native callable that needs captured state as a
typed C99 invocation pointer plus an environment. Resolve captures by lexical
binding identity. Capture immutable snapshots by value; local mutation after
creation does not modify the environment. Start with synchronous callback
parameters, then support returning and storing owned environments. Reuse the
ownership rules above for retaining and releasing environments and their
contents. Initially reject mutation through a capture, linear or secret-bearing
captures, and owning captures of callable-containing values. Keep captured
callables non-Send for this slice, including after assignment, passing through
generics, or storage in composites. Preserve plain native C callback pointers
at the FFI boundary.

Publish a closure's effective capabilities in its callable type, including
inherited capabilities; enforce them at every indirect call. Keep taint and
policy checks on closure bodies. Extend generic callback inference for named
and inline callables. Format closure bodies and their `uses` clauses without
loss. Exercise `map`/`filter` through ordinary callback-taking functions. A
local HTTP example should pass a handler to a synchronous server function
using the existing bounded TCP operations, retain the request through the call
and the response through the write, and clean up on disconnect or timeout.

**Acceptance:** Execute named and anonymous callbacks and closures capturing
scalars, strings, and permitted composite values. Verify lexical shadowing,
aliasing, assignment, callback inference, and a returned closure invoked after
its creator exits. Reject indirect calls missing scoped capabilities and
forbidden captures or thread transfer. For the HTTP example, check partial
request reads, timeouts and disconnects, and repeated dynamic responses with
managed allocations returning to baseline. Full routing and asynchronous or
multi-threaded serving remain separate work.

## Documentation

Update `SPEC.md`, `README.md`, and `ROADMAP.md` alongside each implementation.
Record the already-shipped callback, non-capturing closure, static-trait, and
static-cycle-check behavior separately from new behavior. Mark a roadmap item
complete only for the scope actually shipped and verified.
