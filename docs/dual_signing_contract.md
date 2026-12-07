# G1-Warrant Post-Quantum Dual-Signing Contract

G1-Warrant implements **dual-signed: Ed25519 + ML-DSA-65 (FIPS 204)** post-quantum signatures from the first record across standing authorization classes, release attestations, verdict attestations, NIST OSCAL 1.1.2 POA&M attestations, and WORM Merkle transparency checkpoints.

## Wire-Format Profile
- **`signing_profile` inside signed payload:** `"dual:ed25519+ml-dsa-65"`. Absent = legacy single-signed Ed25519 record. Present = verifier requires both Ed25519 and ML-DSA-65 valid; missing or tampered ML-DSA-65 fails closed.
- **DSSE `signatures[].alg`:** `"Ed25519"` (64 B) and `"ML-DSA-65"` (3,309 B, final NIST FIPS 204, `ctx = ""`).
- **`signature_basis` verdict field:** `"dual-verified"`, `"single-verified"`, or failure code (`dual-required`, `dual-missing-mldsa`, `dual-missing-ed25519`, `dual-invalid-mldsa`, `dual-invalid-ed25519`, `single-invalid`, `unsupported-signing-profile`).
- **Library:** Cloudflare CIRCL (`github.com/cloudflare/circl/sign/mldsa/mldsa65`, pure Go, `CGO_ENABLED=0`, distroless static image preserved).
- **Golden Test Vector (FIPS 204, `ctx=""`):** 32-byte seed `000102...1f` -> `pk_sha256 = d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9`, `det_sig_sha256 = 8f3eeb28b94b4f2cd6dec5f2da0deb11781ff1965688ffe4f935f2cfadc1a5a7`.
