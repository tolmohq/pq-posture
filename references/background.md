# Background reference (checked 2026-12-04)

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
| GCP Application / proxy Network Load Balancers | SSL policy `postQuantumKeyExchange`: `ENABLED` now; default phased in from Oct 2026 (`DEFERRED` opts out until Oct 2027, then no opt-out). Check the policy: the default was still rolling out on 2026-12-04 | frontend only; LB → backend classical [I] |
| GCP Cloud Run, Firebase Hosting, Google APIs | hybrid PQ on: `*.run.app`, `*.web.app`, `storage.googleapis.com` negotiated X25519MLKEM768 [M 2026-12-04] | |
| Azure Front Door | hybrid PQ (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) via TLS key exchange policy, GA Nov 2026; `*.azurefd.net` negotiated X25519MLKEM768 [M] | client leg only; Front Door → origin is not covered |
| Azure App Service / Functions (App Service plan) | platform-managed X25519MLKEM768 rollout for inbound TLS from Nov 2026, no config; progressive, so probe your hosts. Functions on Container Apps not included | |
| Azure Application Gateway | no published PQ support found (2026-12-04): treat as classical until measured | |
| Azure management and sign-in APIs | classical: `management.azure.com` negotiated ECDH, `login.microsoftonline.com` classical [M 2026-12-04] | |
| Heroku | router hybrid PQ: `*.herokuapp.com` and Heroku's site negotiated X25519MLKEM768 [M 2026-12-04]; custom domains behind the router should match (probe them) | dyno-side TLS is your stack |
| Railway | edge hybrid PQ: `*.up.railway.app` negotiated X25519MLKEM768 [M 2026-12-04] | TCP proxy (`RailwayTCPProxy`) passes TLS through: your stack decides |
| Tailscale | control plane and DERP relays (TLS) negotiate X25519MLKEM768 [M 2026-12-04]; **data plane is WireGuard (X25519, no PSK): classical**, and users cannot set PSKs. Tailscale plans automatic PSK distribution, no date | n/a |
| Fastly, Vercel, Netlify, GitHub Pages, others | measure with the probe | |

Sources: AWS https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/ ·
GCP https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls ·
Azure Front Door https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy ·
Azure App Service https://azure.github.io/AppService/2026/11/09/post-quantum-tls-app-service-azure-functions.html ·
Tailscale https://tailscale.com/kb/1460/post-quantum-cryptography ·
[M] rows: `scripts/pq-probe.sh` from one vantage point on 2026-12-04.
