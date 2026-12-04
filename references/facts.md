# Reference facts (checked 2026-12-04)

Re-check anything dated before quoting it in a report; cite the primary
source with its date.

## Quantum date and urgency

- **Mosca's inequality**: if *x* (years the data must stay secret) + *y*
  (years to migrate) > *z* (years until a cryptographically relevant quantum
  computer), data recorded today is already exposed. Use the review date as
  year 0.
- **Q (parameter)**: the assumed quantum year. Default **Q = 2035**, matching
  NIST IR 8547 (final, published 2026-10-27; https://doi.org/10.6028/NIST.IR.8547):
  quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, (EC)DH) are
  **deprecated after 2030 and disallowed after 2035**; hybrids are allowed
  during the transition. Check the report's tables for which key sizes get
  the 2030 step. Use an earlier Q (e.g. 2030–2032) when the customer's
  threat model or regulator asks for it, and say which Q you used.
- "Long-term data" = must stay secret past Q, i.e. secrecy lifetime
  ≥ Q − (review year).

## What is and is not quantum-vulnerable

- Vulnerable (Shor): RSA, DSA, DH, ECDH/X25519, ECDSA, Ed25519, all of TLS
  1.2 key exchange.
- Safe: AES (AES-128 remains acceptable; prefer AES-256 for data that must
  stay secret for decades), SHA-2/SHA-3, HMAC, ML-KEM (FIPS 203), ML-DSA
  (FIPS 204), SLH-DSA (FIPS 205), hybrid X25519MLKEM768.
- Key exchange is the urgent part (harvest now, decrypt later). Signatures
  only matter once a quantum computer exists, but long-lived and pinned keys
  take years to replace.

## Sizes (for "what breaks")

| Item | Bytes |
|---|---|
| X25519MLKEM768 client key share | 1,216 (vs 32 for X25519): ClientHello grows ~1.2 KB, often to 2 packets |
| X25519MLKEM768 server share | 1,120 |
| ML-DSA-44 signature / public key | 2,420 / 1,312 |
| ML-DSA-65 signature / public key | 3,309 / 1,952 |
| RSA-2048 signature / ECDSA P-256 signature | 256 / ~72 |

JWTs are base64url, so a signature costs ×4/3 on the wire: an ML-DSA-65
JWT signature alone is ~4.4 KB, above the 4 KB cookie limit, and large
against common 8–16 KB header limits. Certificate chains with ML-DSA keys
add ~10–15 KB per handshake. DKIM TXT records have 255-byte strings and a
practical record-size ceiling.

Known breakage from the larger ClientHello: TLS-inspecting middleboxes and
old load balancers/WAFs that assume a single-packet ClientHello.

## Runtimes and libraries: who offers ML-KEM by default as a TLS client

| Stack | PQ hybrid by default | Notes |
|---|---|---|
| OpenSSL | ≥ 3.5 | 3.0–3.4 are classical. Debian 12 = 3.0, Debian 13 = 3.5; Ubuntu 22.04/24.04 = 3.0, 25.04 = 3.4 (no ML-KEM), 25.10+ = 3.5; Amazon Linux 2023 images moved from 3.2 to 3.5 during 2026; RHEL/Fedora: check (all verified in containers 2026-12-04 except RHEL/Fedora) |
| Go `crypto/tls` | ≥ 1.24 | `GODEBUG=tlsmlkem=0` or explicit `CurvePreferences` without it disables it |
| Node.js | current 22.x (≥ 22.20) and 24.x | bundled OpenSSL 3.5; Node 20 is 3.0 (classical). Check `node -p process.versions.openssl`; a custom `ecdhCurve` can drop it |
| Java | JDK 27 (JEP 527, Sept 2026): X25519MLKEM768 first in the default named groups | JDK 24 added ML-KEM/ML-DSA APIs (JEP 496/497) but not hybrid TLS. Oracle: JDK 25 parity expected with the Oct 2026 CPU (verify the build), JDK 21/17 H1 2027, JDK 11/8 H2 2027 (roadmap, verify) |
| Python `ssl`, curl, nginx, HAProxy | follow the linked OpenSSL | nginx needs `ssl_ecdh_curve` to include `X25519MLKEM768` if it is set explicitly |
| Browsers | Chrome/Edge ≥ 131, Firefox ≥ 132 (desktop), Safari on Apple OS 26 | approximate first versions; all current releases do |
| OpenSSH | 9.0+ sntrup761x25519 default; 10.0+ mlkem768x25519-sha256 default | |
| Rust `rustls` | recent 0.23.x with the aws-lc-rs provider | the ring provider has no ML-KEM (verify the version) |

## Vendor edge defaults

| Vendor | Viewer/client side | Toward origin |
|---|---|---|
| Cloudflare | PQ by default on all plans | `origin_pqe` (`supported` default, `preferred`, `off`); PQ only if the origin offers it |
| AWS CloudFront | prefers hybrid PQ on all security policies, no action | AWS PQ readiness page: origin support "coming soon" (checked 2026-12-04) → classical [I] |
| AWS ALB/NLB | opt-in: listener policy containing `-PQ-` | n/a (backend TLS uses the target's stack) |
| AWS API Gateway (REST) | opt-in: `SecurityPolicy_*_PQ_2025_09` style policies | |
| AWS S3, KMS, other service endpoints | hybrid PQ on, client must offer it | |
| Fastly, Vercel, Netlify, GitHub Pages, others | measure with the probe | |

Source for AWS rows: https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/
