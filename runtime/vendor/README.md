# Embedded ML-KEM-768 backend

`mlkem_native.h` amalgamates the portable single compilation unit from
[`mlkem-native` v2.1.0](https://github.com/pq-code-package/mlkem-native/tree/4d69d6b0358e678e3a694ea1bb8404a41770f68e)
(commit `4d69d6b0358e678e3a694ea1bb8404a41770f68e`). The script
`import_mlkem.py` reads the pinned revision from a local upstream checkout and
inlines its portable source and headers; it does not rewrite the cryptographic
algorithms. The private integration uses the backend's caller-supplied entropy
API and Yant's OS CSPRNG. The Yant language does not expose deterministic
key generation or encapsulation.

See `mlkem_native.LICENSE` for upstream terms. Redistributors of generated
ML-KEM source or executables should include the applicable upstream notices.
The upstream implementation's formal-verification scope is described in its
README; using this backend does not make Yant a FIPS-validated module.
