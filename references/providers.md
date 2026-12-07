# Provider → checks

Run a row only if the provider shows up in `tolmo --org $ORG integration list`
(graph data) or `tolmo --org $ORG query list` (live proxy). Provider names
are the ones `tolmo integration providers` prints. **verified** = run through
`tolmo` against a live org on 2026-12-04/06; **unverified** = documented
provider API or graph fact not yet seen on a live org: try it, and if it
returns nothing, use the fallback or record the gap instead of guessing.
**gap** = known missing today, fix in flight (noted inline).
Graph facts (`tls_*`, `key_*`, `cert_*`, `dnssec_*`) come first: they are
one Cypher query per question (queries.md → *Crypto graph facts*).

Exact commands for verified rows are in [queries.md](queries.md).

## Cloud and edge — Node → fact-key matrix

What each resource type carries today and how Tolmo got it. `measured` =
Tolmo's handshake or DNS lookup; `config` = read from the provider API;
`derived` = inherited (wildcard sibling) or vendor default. See queries.md
→ *Fact provenance* for the full vocabulary; the Cypher for each row is in
queries.md as well.

| Node | Fact keys | Provenance today |
|---|---|---|
| `Domain` | `p_tls_*`, `p_cert_*` | `measured` (Tolmo's HTTPS check); `derived` on wildcard siblings with `p_tls_inherited_from=<siblingFQDN>` (#10302); apex handshake captured even behind a 2xx redirect (#10306) |
| `ACMCertificate` | `p_key_*` | `measured` (ACM API) |
| `ELBv2Listener` | `p_tls_*` | `config` (SslPolicy classified; terminator `alb`/`nlb`) |
| `APIGatewayDomainName`, `APIGatewayRestAPI` | `p_tls_*` | `config` (SecurityPolicy) |
| `CloudFrontDistribution` | `p_ViewerCertificate`, `p_OriginSslProtocols`, `p_Origins` | native AWS props (parse `OriginProtocolPolicy`, `OriginSslProtocols.Items`) |
| `KMSKey` | `p_KeySpec`, `p_KeyUsage`, `p_KeyState`, `p_KeyManager` | native AWS props, always present |
| `KeyPair` | `p_KeyType` | native |
| `IAMOIDCProvider` | `p_Url` | native (identifies the trusted issuer) |
| `SAMLProvider` | `p_cert_*` | `measured` (parsed from SAML metadata) |
| `Route53HostedZone` | `p_dnssec_*` | `measured` |
| `CloudflareZone` | `p_tls_*`, `p_dnssec_*` (incl. `tls13_mode`, `ssl_mode`, `origin_pq_mode`) | `config` |
| `GCPSslPolicy`, `GCPTargetProxy` | `p_tls_*` | `config` (TargetProxy only when `terminatesTLS(kind)`) |
| `GCPSslCertificate` | `p_key_*` | `derived` for Google-MANAGED (RSA 2048, PQ-unsafe) — #10301; `measured` for SELF-MANAGED when PEM parses |
| `GCPServiceAccountKey`, `GCPKMSCryptoKeyVersion`, `GCPCertificate` | `p_key_*` | `measured` / `config` |
| `GCPWorkloadIdentityProvider` | `p_cert_*` | `measured` |
| `AzureResource` | `p_tls_*`, `p_key_*`, `p_cert_*` — **flattened top-level**, not inside `p_properties` | `config`; App Gateway / Front Door Std-Prem / App Service / Storage / SQL / Cosmos / Redis / Event Hubs / Service Bus / Key Vault keys — limited to kinds the transformer covers |

Non-table reads still worth running per provider:

- **aws** — listener protocol/port counts (SSH 22, raw TCP, plaintext HTTP); S3/EBS/RDS at-rest encryption; IAM Roles Anywhere trust anchors and ACM Private CA (`query -- aws rolesanywhere list-trust-anchors`, `acm-pca list-certificate-authorities`); site-to-site and Client VPN IKE proposals; Transfer Family SFTP/SSH `SecurityPolicyName`.
- **cloudflare** — live settings fallback through `query cloudflare /client/v4/zones/$ZID/settings/...`, `cache/origin_post_quantum_encryption`, `dnssec`; Tunnels/WARP via `/accounts/$ACCT/cfd_tunnel`.
- **gcp** — live SA keys, KMS, SSL policies via `query gcp /iam.googleapis.com/...`, `/cloudkms.googleapis.com/...`, `/compute.googleapis.com/.../sslPolicies`. A 403 "API has not been used ... or it is disabled" means the API is off; any other 403 is a missing role on the connected service account — keep the result unknown and list the API or role under "Not covered", do not treat it as empty.
- **azure** — Key Vault certificate details need the Key Vault Reader data-plane role (not requested by the integration); App registration federated credentials via `query azure` Graph API.
- **digitalocean**, **ovh** — load balancer TLS and certificates via graph / proxy (unverified).
- **k8s** — Ingress TLS secrets, controller `ssl-ciphers`/`ssl-ecdh-curve`, cert-manager `Issuer`/`ClusterIssuer` key alg, service-mesh mTLS roots (unverified).

## Hosting platforms

| Provider | Q | Check | Status |
|---|---|---|---|
| vercel, flyio, railway, heroku, render | 1,3 | Platform terminates TLS: probe the custom domains (`scripts/pq-probe.sh`), record the platform's PQ roadmap; origin/database links they own are inherited | unverified (probe works on any host) |
| neon, supabase, mongodbatlas, clickhouse | 2,3 | Database endpoints reached over the internet: probe the host (Postgres uses STARTTLS-like negotiation, so only HTTPS/API endpoints are probeable with this script) and record the vendor's roadmap | unverified |

## Identity

| Provider | Q | Check | Status |
|---|---|---|---|
| okta | 4 | Authorization-server signing keys: `query okta /api/v1/authorizationServers` then `/api/v1/authorizationServers/{id}/credentials/keys` (`alg`, `kty`, rotation mode) | unverified |
| okta | 4 | SAML app signing certs: `/api/v1/apps/{id}/credentials/keys` (`x5c`, expiry); these are pinned at partner SPs | unverified |
| google-workspace | 4 | SAML/SSO certs, DKIM key length per domain (graph `GoogleWorkspaceDomain`) | unverified (connected in test org but not in `query list`) |
| github | 4 | Org-level SSH CA, GitHub App private keys (count only), deploy keys | unverified |

## Code, CI and IaC

| Provider | Q | Check | Status |
|---|---|---|---|
| github | 1,5 | Code search for JWT algorithms, TLS config, runtimes, IaC TLS policies (`query github /search/code`) | verified |
| github, gitlab | 1 | SBOM packages and repo attribution (graph `SBOMManifest`/`SBOMPackage`) | verified (github) / unverified (gitlab) |
| github | 4 | `IAMOIDCProvider` for `token.actions.githubusercontent.com`: GitHub's OIDC signing key is inherited (RS256) | verified |
| hcpterraform | 5 | Workspaces exist → TLS policy is IaC (hours) vs click-ops: `query hcpterraform /api/v2/organizations/$TFORG/workspaces`; pair with code search for `ssl_policy` / `ssl-policy` | verified |
| pulumi | 5 | Stacks managing TLS policies | unverified |
| circleci, depot, dockerhub | 4 | Image signing (cosign keys vs keyless) | unverified |

## Security tools (reuse what they already found)

| Provider | Q | Check | Status |
|---|---|---|---|
| wiz | 1,4 | Existing crypto issues (weak TLS, expiring certs, key types) via `query wiz --file q.graphql` | unverified |
| snyk, socket, aikido | 1 | Crypto library advisories, weak-algorithm code findings (`query aikido '/issues/export?format=json'`, ...) | unverified (`socket` connected in test org but not proxyable) |
| datadog | 2 | Which TLS versions/curves clients actually negotiate (APM/RUM tags if collected) | unverified (proxy works: `query datadog /api/v1/validate`) |
| tolmo findings | all | `tolmo sql` over `findings` (see queries.md) | verified |

## Network and devices

| Provider | Q | Check | Status |
|---|---|---|---|
| tailscale | 2,4 | WireGuard tunnels: Noise IK with X25519 is classical; check whether PSKs are in use (Tailscale does not expose one) and the vendor's PQ roadmap | unverified |
| jamf, kandji, intune, workspace-one, crowdstrike, sentinelone, mde, sophos, carbon-black | 1 | OS and browser versions on the fleet → whether laptops offer ML-KEM (current Chrome/Edge/Firefox do; Apple OS 26 system networking does; check each vendor's notes for others) | unverified |

## Known residual gaps

- Apex 2xx-reachable fact loss on redirects — fixed by #10306 (apex handshake captured regardless of redirect, redirect targets promoted to domain candidates); rolling in as crawls catch up.
- `web_status=skipped_wildcard` observability not yet renamed in reports.
- Azure App Gateway / SQL / Front Door coverage depends on those ARM kinds existing in the subscription — inventory first (queries.md → *Azure*) before concluding a fact is missing.
- Application signing keys (JWT, cosign, GitHub App private keys) still read from SBOM + GitHub code search, not graph-facted yet.
