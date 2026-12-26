# isurus-authd — Zero-Trust Identity Provider

Turnkey, zero-dependency ISO C99 identity provider daemon composing Isurus runtime primitives:

- **Passkeys (`isurus_webauthn.h`)**: Ed25519 WebAuthn assertion verification with anti-cloning `signCount` persistence and rollback rejection.
- **OAuth2 PKCE + MFA + CSRF (`isurus_oauth2_oidc.h`)**: Authorization Code + PKCE S256 verification, strict `redirect_uri` allowlisting, HMAC-SHA256 CSRF `state` validation, single-use codes, and RFC 6238 TOTP MFA with replay protection.
- **JWT / JWKS (`isurus_jwt_jwks.h`)**: EdDSA (`Ed25519`) JWT issuance/verification, key rotation, revocation, and RFC 7517 `/.well-known/jwks.json` publishing.
- **X.509 mTLS (`isurus_x509_der.h`)**: ASN.1 DER and PEM certificate parsing, UTC validity window checks, and RFC 6125 SAN DNS/IP matching.
- **Multi-Tenant RBAC/ABAC (`isurus_rbac_abac.h`)**: Role hierarchy inheritance, explicit deny precedence, strict tenant isolation, and attribute-based policy rules.

## Files

- `authd_core.h` — Strict ISO C99 header-only core (all `static inline`, zero external dependencies, no `-lm`).
- `main.c` — Runnable HTTP/1.1 & CLI daemon (`--self-test`, `--port <N>`).
- `test_authd.c` — Unit and negative-security test suite.

## Build & Run

```sh
# Self-test (ASan + UBSan)
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
   -I runtime -I products/isurus-authd \
   products/isurus-authd/main.c -o /tmp/isurus-authd
/tmp/isurus-authd --self-test

# Unit test suite (ASan + UBSan)
cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
   -I runtime -I products/isurus-authd \
   products/isurus-authd/test_authd.c -o /tmp/test_authd
/tmp/test_authd

# Run HTTP daemon
/tmp/isurus-authd --port 8080
```

## HTTP Endpoints

- `GET /` — Service metadata JSON.
- `GET /health` — Health status and live counters.
- `GET /.well-known/jwks.json` — Active (non-revoked) Ed25519 JWKS keyring.
- `GET /.well-known/openid-configuration` — OIDC discovery document.
- `POST /token/verify[?aud=...]` — Verify an EdDSA JWT in the request body (raw or `Bearer <jwt>`).
- `POST /mtls/verify[?host=...]` — Verify a PEM-encoded X.509 certificate in the request body.
- `GET /authz/check?tenant=...&user=...&role=...&dept=...&rtenant=...&resource=...&action=...&env=...&mtls=...` — Evaluate a Multi-Tenant RBAC/ABAC decision.
