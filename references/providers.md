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

## Cloud and edge

| Provider | Q | Check | Source | Status |
|---|---|---|---|---|
| tolmo domain inventory | 1 | Measured TLS of every reachable host: version, group, `tls_pq_kex`, served certificate key | graph `Domain` `tls_*` / `cert_*` (probe only the gaps) | verified |
| aws | 1 | ALB/NLB policy classified: `tls_pq_kex`, `tls_min_version`, `tls_fips`, terminator; certificate via `USES_CERTIFICATE` | graph `ELBv2Listener` facts (fallback: `query -- aws elbv2 describe-listeners`) | verified |
| aws | 1,2 | Listener protocol/port counts: SSH (22), TCP passthrough, plaintext HTTP | graph `ELBv2Listener` | verified |
| aws | 1,2 | CloudFront viewer cert, origin protocol policy and `OriginSslProtocols` | graph `CloudFrontDistribution` | verified |
| aws | 1 | API Gateway custom domains and REST APIs: classified `SecurityPolicy` | graph `APIGatewayDomainName`/`APIGatewayRestAPI` `tls_*` (fallback: `query -- aws apigateway/apigatewayv2 get-domain-names`) | unverified (no API Gateway in test org) |
| aws | 1 | KMS key spec/usage/state; asymmetric key purpose | graph `KMSKey` | verified |
| aws | 1 | S3/EBS/RDS at-rest encryption | graph `S3Bucket`, `EBSVolume`, `RDSInstance`, `RDSCluster` | verified |
| aws | 1,4 | ACM certificate key, signature, expiry, issuer | graph `ACMCertificate` `key_*` | verified |
| aws | 4 | IAM OIDC providers (issuers your accounts trust) | graph `IAMOIDCProvider.p_Url` | verified |
| aws | 4 | SAML providers: signing certificate key, expiry, rollover | graph `SAMLProvider` `cert_*` (fallback: `query -- aws iam get-saml-provider`) | verified |
| aws | 4 | EC2 key pairs (`rsa`/`ed25519`) | graph `KeyPair.p_KeyType` | verified |
| aws | 4 | Route53 DNSSEC status and KSK; DKIM selectors | graph `Route53HostedZone` `dnssec_*`, `Route53RecordSet` (fallback: `query -- aws route53 get-dnssec`) | verified |
| aws | 4 | IAM Roles Anywhere trust anchors, ACM Private CA | `query -- aws rolesanywhere list-trust-anchors`, `acm-pca list-certificate-authorities` | unverified |
| aws | 2 | Site-to-site VPN (IKE proposals), Client VPN | `query -- aws ec2 describe-vpn-connections` | unverified |
| aws | 1 | Transfer Family SFTP / SSH policy | `query -- aws transfer list-servers` → `SecurityPolicyName` | unverified |
| cloudflare | 1,2,4 | Zone minimum TLS, TLS 1.3 (edge PQ), SSL mode, PQ to origin, DNSSEC | graph `CloudflareZone` facts | unverified (facts land on the next crawl) |
| cloudflare | 1,2,4 | Same, live | `query cloudflare /client/v4/zones/$ZID/settings/...`, `cache/origin_post_quantum_encryption`, `dnssec` | verified |
| cloudflare | 4 | DKIM selectors | graph `CloudflareDNSRecord` | verified |
| cloudflare | 2 | Tunnels / WARP (PQ by default on recent connectors) | `/client/v4/accounts/$ACCT/cfd_tunnel` | unverified |
| gcp | 1 | Load balancer proxies and SSL policies: `postQuantumKeyExchange`, minimum TLS, FIPS | graph `GCPTargetProxy`, `GCPSslPolicy` `tls_*` | verified |
| gcp | 1,4 | Service-account keys, Cloud KMS keys, certificates | graph `GCPServiceAccountKey`, `GCPKMSCryptoKey(Version)`, `GCPCertificate` `key_*` | verified |
| gcp | 1,4 | `GCPSslCertificate` `key_*` | graph (PEM not yet parsed today — known gap, fix in flight on sibling branch `feature/pq-gcp-azure-gaps`) | gap |
| gcp | 4 | Workload Identity SAML providers: signing certificate | graph `GCPWorkloadIdentityProvider` `cert_*` | verified |
| gcp | 1,4 | Same, live (SA keys, KMS, SSL policies) | `query gcp /iam.googleapis.com/...`, `/cloudkms.googleapis.com/...`, `/compute.googleapis.com/.../sslPolicies` (403 = API off) | verified |
| azure | 1 | App Gateway policy, Front Door (classic and Standard/Premium, incl. PQ), App Service: `tls_*`; Storage, SQL, Cosmos DB, Redis, Event Hubs, Service Bus: minimum TLS | graph `AzureResource` `tls_*` (flattened top-level; not in `p_properties`) | verified |
| azure | 1,4 | Key Vault keys (`kty`, size, curve); App Gateway uploaded certificates | graph `AzureResource` `key_*` / `cert_*` (top-level) | verified |
| azure | 4 | Key Vault certificate details | needs the Key Vault Reader data-plane role (not requested by the integration) | not covered |
| azure | 4 | App registrations' federated credentials (issuers trusted) | `query azure` (Graph API) | unverified |
| digitalocean, ovh | 1 | Load balancer TLS settings, certificates | graph / `query` | unverified |
| k8s | 1,4 | Ingress TLS secrets and controller TLS config (`ssl-ciphers`, `ssl-ecdh-curve`), cert-manager `Issuer`/`ClusterIssuer` key algorithm, service-mesh mTLS roots | graph | unverified |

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
