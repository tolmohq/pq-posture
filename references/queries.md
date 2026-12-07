# Queries for the PQ posture review

Facts first, probes second. Tolmo stores TLS, key, certificate, DNSSEC and
DKIM facts on the graph nodes, so each of the five PQ questions is a single
Cypher query against those facts. Probes become a verification step, run only
when a question needs a `measured` value and the graph says `derived` or the
fact is absent.

| # | Question | Direct answer (facts first) |
|---|---|---|
| 1 | Crypto inventory | *Crypto graph facts* → the per-node-type rollups cover `tls_*`, `key_*`, `cert_*`, `dnssec_*`, `dkim_*` for every provider in one query |
| 2 | Recordable surface | *Hosts and terminators* + *AWS edge* (CloudFront `OriginSslProtocols`, listener protocol counts) + Cloudflare `origin_pq_mode` — each read is a graph fact |
| 3 | Inherited crypto | *Vendors and existing findings* + `tls_terminator` on every TLS node classifies a flow as self-fixable vs vendor-waits |
| 4 | Trust anchors | `cert_*` on `SAMLProvider`, `IAMOIDCProvider.p_Url`, `KeyPair.p_KeyType`, `Route53HostedZone.p_dnssec_*`, DKIM selectors, Key Vault / KMS / GCP SA keys — all graph facts |
| 5 | Time to swap cost | `tls_terminator` → self-fixable (IaC/console) vs vendor-waits; HCP Terraform workspace presence → hours vs days; sizes from background.md |

**Fact provenance** (property `*_source`): `measured` = Tolmo's own handshake
(TLS probe, DNS lookup) with a `_checked_at` timestamp; `config` = read from
the provider's configuration API, fresh as of the node's last crawl;
`derived` = copied or defaulted. Two shapes of `derived` today:

- **Inherited from a wildcard sibling** (`Domain`): `tls_source=derived`
  with `tls_inherited_from=<siblingFQDN>` naming the probed sibling whose
  measurement was copied. Cite the sibling FQDN in the report so the
  inheritance is auditable.
- **Vendor default** (`GCPSslCertificate`, Google-MANAGED): `key_source=derived`
  with no inherited-from marker; the key alg/size (RSA 2048) is Google's
  issuance default, not a parsed PEM. Confirm before citing in the report.

Label `measured` and `config` facts **[M]** (both are an authoritative
reading); label `derived` facts **[D]** and say where they came from. A
`config` TLS policy describes what the server *offers*, not what a client
gets — pair it with a probe when the question needs the negotiated value.

**Interpretation**:
- `p_tls_pq_kex=true` ⇒ hybrid or pure ML-KEM is enabled.
- `p_tls_pq_kex=false` (explicit) ⇒ known negative: a predefined Azure
  AppGateway/Front Door policy, a GCP policy with `postQuantumKeyExchange`
  `DEFERRED`, or a Cloudflare zone without TLS 1.3.
- `p_tls_pq_kex` absent on a node with `p_tls_source` ⇒ **unknown**, not
  "not enabled". `ClassifyGCPSSLPolicy` leaves PQ absent for `DEFAULT`
  policies during Google's rollout; Azure data services (Storage, SQL,
  Cosmos DB, Redis, Event Hubs, Service Bus) carry only `tls_min_version`
  and no PQ decision. Treat absent as a measurement gap: probe a
  representative host, or record it under "Not covered".
- `tls_source=derived` with `tls_inherited_from` ⇒ the number is the sibling's;
  the host itself was not probed.
- `key_source=derived` on `GCPSslCertificate` ⇒ Google-issued default; confirm
  before citing.
- **When to re-probe**: only when the question needs a `measured` fact and
  the graph says `derived`, or when a `config` TLS policy is suspected stale.

Every command is read-only. `$ORG` is your org slug. One Cypher statement per
call, always with `--intent`. Add `--json` and parse with `jq`/Python when you
script: the table view sorts columns alphabetically, not in `RETURN` order.

Graph conventions: every node is `:GraphNode`; filter on `resourceType`; read
provider fields as `n.p_<Field>`; edges are `:GRAPH_EDGE {type:'...'}`. The
engine rejects `any()`/`all()` (use list comprehensions with `size()`), and
the SQL proxy rejects regex operators (`~*`, `SIMILAR TO`): use `ILIKE ANY`.
Every graphfact is stored with the `p_` prefix on the node. `tolmo cypher`
rewrites a bare `n.tls_pq_kex` to `n.p_tls_pq_kex` for readability, but the
raw property names are `p_tls_*`, `p_key_*`, `p_cert_*`, `p_dnssec_*`,
`p_dkim_*` — use them in the queries below so they also work outside the CLI.
Nested AWS fields (`p_Origins`, `p_AliasTarget`, `p_BucketEncryption`, ...)
come back as JSON strings: parse them client-side.
The Cypher proxy appends `LIMIT 1000` to a query that has no `LIMIT`. For an
inventory that can exceed it (hosts, listeners, certificates), count first,
then page with a stable order: `... ORDER BY d.p_fqdn SKIP 0 LIMIT 1000`,
`SKIP 1000`, ... until a page comes back short.

Status: **verified** = run against a live org (2026-12-04/05); **unverified** =
graph fact or provider API not yet seen on a live org: run it, and if it
returns nothing, fall back to the proxy command next to it.

## Crypto graph facts (read these first)

Tolmo writes the crypto facts this review needs on the graph nodes, in one
vocabulary across providers, so most questions are one Cypher query and need
no proxy call or AWS CLI:

| Family | Props (`n.p_<name>`) | Meaning |
|---|---|---|
| TLS endpoint | `tls_source`, `tls_checked_at`, `tls_min_version`, `tls_version`, `tls_cipher`, `tls_group`, `tls_pq_kex`, `tls_fips`, `tls_terminator` | `tls_pq_kex` = hybrid ML-KEM key exchange offered (config) or negotiated (measured) |
| Key / certificate | `<role>_key_alg`, `_key_size`, `_key_param`, `_key_pq_safe`, `_sig_alg`, `_not_after`, `_issuer`, `_source` | role prefix: `key_` (the node is a key or cert), `cert_` (cert it serves or signs with), `dnssec_` (zone KSK), `dkim_` |
| Key sets | `<role>_count`, `_key_algs`, `_min_rsa_bits`, `_all_pq_safe`, `_min_not_after` | several keys of one role (SAML rollover, App Gateway certs) |
| DNSSEC | `dnssec_status` (`active`/`pending`/`disabled`/`error`) | per zone |

Rules: use `<family>_source` as the **coverage** signal — `p_tls_source`
present means Tolmo has TLS facts for this node; `p_key_source` and
`p_cert_source` likewise. Never gate completeness on `p_tls_pq_kex IS NOT
NULL`: it is a **positive-only** fact, set to `true` only when Tolmo has
confirmed PQ key exchange is on. Absent `p_tls_pq_kex` on a node that has a
`p_tls_source` means **not enabled** (today this is most GCP SSL policies
and most Azure TLS configs: PQ is opt-in or not yet offered), not "unknown".
For other facts, absent on a node with no `*_source` is unknown. See the
"Fact provenance" block at the top of this file for the `measured | config
| derived` vocabulary and what `derived` means on `Domain` (wildcard sibling,
with `tls_inherited_from`) vs `GCPSslCertificate` (Google-managed default).

Which nodes carry what (the facts appear after each integration's next
crawl; a node type with no facts yet means "not crawled since", not "no"):

| Node | Facts | Status |
|---|---|---|
| `Domain` | measured `tls_version/cipher/group/pq_kex` + `cert_*` of the served leaf, from Tolmo's HTTPS check; `derived` with `tls_inherited_from=<siblingFQDN>` on wildcard-matched siblings (#10302) | verified |
| `ELBv2Listener` | `tls_*` config from `SslPolicy` (+ `tls_terminator` `alb`/`nlb`); edge `USES_CERTIFICATE` → `ACMCertificate` | verified |
| `ACMCertificate` | `key_*` (algorithm, size, signature, expiry, issuer) | verified |
| `SAMLProvider` | `cert_*` of the signing certificate + `cert_` set aggregates | verified |
| `Route53HostedZone` | `dnssec_status`, `dnssec_*` (active KSK) | verified |
| `APIGatewayDomainName`, `APIGatewayRestAPI` | `tls_*` config from `SecurityPolicy` | unverified |
| `CloudflareZone` | `tls_min_version`, `tls_pq_kex`, `ssl_mode`, `tls13_mode`, `origin_pq_mode`, `dnssec_*` | unverified |
| `GCPTargetProxy`, `GCPSslPolicy` | `tls_*` config (`postQuantumKeyExchange`, min version, FIPS); terminator `gcp-lb` | verified |
| `GCPServiceAccountKey`, `GCPKMSCryptoKey(Version)`, `GCPCertificate` | `key_*` | verified |
| `GCPSslCertificate` | `key_*` — `measured` from the PEM when parsable; `derived` (RSA 2048, PQ-unsafe) inferred from Google-MANAGED issuance default (#10301) | verified |
| `AzureResource` | App Gateway, Front Door (incl. `tls_pq_kex`), App Service: `tls_*` (flattened, top-level `p_tls_*`, not inside `p_properties`); Storage, SQL, Cosmos DB, Redis, Event Hubs, Service Bus: `tls_min_version`; Key Vault keys: `key_*` | verified |

```bash
tolmo --org $ORG cypher --intent "Inventory which node types carry crypto facts in this org" \
  "MATCH (n:GraphNode) WHERE n.p_tls_source IS NOT NULL OR n.p_key_source IS NOT NULL OR n.p_cert_source IS NOT NULL OR n.p_dnssec_source IS NOT NULL OR n.p_dkim_source IS NOT NULL RETURN n.resourceType AS t, count(n.p_tls_source) AS tls, count(n.p_key_source) AS key, count(n.p_cert_source) AS cert, count(n.p_dnssec_source) AS dnssec, count(n.p_dkim_source) AS dkim"
```
```bash
tolmo --org $ORG cypher --intent "Count TLS endpoints by PQ key exchange, minimum version and terminator across every provider" \
  "MATCH (n:GraphNode) WHERE n.p_tls_source IS NOT NULL RETURN n.resourceType AS t, n.p_tls_source AS src, n.p_tls_terminator AS term, n.p_tls_pq_kex AS pq, n.p_tls_min_version AS minv, count(*) AS c ORDER BY t, c DESC"
```
```bash
tolmo --org $ORG cypher --intent "Count keys and certificates by algorithm and PQ safety across every provider" \
  "MATCH (n:GraphNode) WHERE n.p_key_source IS NOT NULL OR n.p_cert_source IS NOT NULL RETURN n.resourceType AS t, coalesce(n.p_key_alg, n.p_cert_key_alg) AS alg, coalesce(n.p_key_size, n.p_cert_key_size) AS bits, coalesce(n.p_key_pq_safe, n.p_cert_key_pq_safe) AS pqSafe, count(*) AS c ORDER BY t, c DESC"
```

## Discovery (verified)

```bash
tolmo --org $ORG cypher --intent "Count resource types to see which crypto-relevant sources this org has" \
  "MATCH (n:GraphNode) RETURN n.resourceType AS t, count(*) AS c ORDER BY c DESC LIMIT 500"
```
```bash
tolmo --org $ORG cypher --json --intent "Learn the property names of one resource type" \
  "MATCH (n:GraphNode {resourceType:'KMSKey'}) RETURN [k IN keys(n) WHERE k STARTS WITH 'p_'] AS ks LIMIT 1"
```

## Hosts and terminators (verified)

Host list. `tolmo domains list --json` returns apex summaries (paged at 50)
and `Endpoint` nodes carry no host, so use `Domain` nodes:

```bash
tolmo --org $ORG cypher --intent "Count current resolved hostnames to decide whether to page the host list" \
  "MATCH (d:GraphNode {resourceType:'Domain'}) WHERE d.p_lifecycle_status='current' AND d.p_dns_status='resolved' RETURN count(d) AS hosts"
```

```bash
tolmo --org $ORG cypher --json --intent "List current resolved hostnames with Tolmo's measured TLS facts" \
  "MATCH (d:GraphNode {resourceType:'Domain'}) WHERE d.p_lifecycle_status='current' AND d.p_dns_status='resolved' RETURN d.p_fqdn AS fqdn, d.p_cname AS cname, d.p_web_status AS web, d.p_environment AS env, d.p_tls_version AS tlsVer, d.p_tls_group AS grp, d.p_tls_pq_kex AS pq, d.p_tls_checked_at AS checked, d.p_cert_key_alg AS certAlg, d.p_cert_key_size AS certBits, d.p_cert_issuer AS issuer, d.p_cert_not_after AS certNotAfter ORDER BY fqdn SKIP 0 LIMIT 1000"
```
These facts come from Tolmo's own HTTPS check of each host, so you do not
need to probe hosts that have them. `pq = false` means a client offering
`X25519MLKEM768` first (as browsers and Go do) got a classical group. Probe
only the gaps with `scripts/pq-probe.sh`:
- hosts with `web` `reachable` but no `pq` (the HTTPS check failed
  certificate verification or ended on another host after a redirect),
- hosts that are not websites (`web` `unreachable`): TLS tunnels, relays,
  mail and SSH endpoints; their load balancer listener usually has config
  facts (below),
- the minimum TLS version (`Domain` has no `tls_min_version` yet: the probe's
  `tls12` column answers it),
- vendor APIs you call (they are not your `Domain` nodes).
SQL equivalent: `tolmo --org $ORG sql "SELECT fqdn, cname, dns_status, web_status FROM domains WHERE lifecycle_status='current' AND dns_status='resolved'"`.

Group hosts by **terminator** (who terminates TLS) from DNS evidence:

```bash
tolmo --org $ORG cypher --json --intent "Group hosts by TLS terminator using CNAME, Route53 alias, Cloudflare proxy flag and LB evidence" \
  "MATCH (d:GraphNode {resourceType:'Domain'}) WHERE d.p_lifecycle_status='current' AND d.p_dns_status='resolved' OPTIONAL MATCH (d)-[:GRAPH_EDGE {type:'DOMAIN_EVIDENCE'}]-(r:GraphNode) WHERE r.resourceType IN ['Route53RecordSet','CloudflareDNSRecord','LoadBalancer','CloudFrontDistribution'] RETURN d.p_fqdn AS fqdn, d.p_cname AS cname, collect(DISTINCT r.resourceType) AS ev, collect(DISTINCT r.p_proxied) AS cfProxied, collect(DISTINCT r.p_AliasTarget) AS r53Alias, collect(DISTINCT r.p_DNSName) AS lbDns ORDER BY fqdn SKIP 0 LIMIT 1000"
```
Terminator key, in order: `cloudflare-proxy` if any `cfProxied` is true;
the Route53 alias `DNSName` (CloudFront distribution or LB); the LB DNS name;
the full CNAME target (`site.pages.dev`, `d123.cloudfront.net`); otherwise
the resolved address (`dig +short A`). Never group by cloud or address owner:
two load balancers in one account carry different policies. Collapse a
vendor's CNAME targets into one terminator only when the vendor applies one
TLS configuration to every customer (a shared CDN edge), and say so in the
report. When unsure whether two hosts share TLS settings, probe both: a
host's result stands for the others in its group only if they truly share
the terminator.
Hosts with NS delegation and no web service (callback sinks, name servers)
are not TLS services: list them, do not probe.

## AWS edge (verified)

TLS listeners with their policy classified (`tls_pq_kex`, `tls_min_version`,
`tls_fips`, `tls_terminator` `alb`/`nlb`), the load balancer and certificate:

```bash
tolmo --org $ORG cypher --json --intent "List TLS/HTTPS listeners with PQ key exchange, minimum TLS and certificate key" \
  "MATCH (l:GraphNode {resourceType:'ELBv2Listener'}) WHERE l.p_tls_source IS NOT NULL OPTIONAL MATCH (l)-[:GRAPH_EDGE {type:'ATTACHED_TO'}]->(lb:GraphNode) OPTIONAL MATCH (l)-[:GRAPH_EDGE {type:'USES_CERTIFICATE'}]->(c:GraphNode) RETURN l.accountId AS acct, lb.p_LoadBalancerName AS lb, lb.p_DNSName AS dns, l.p_Port AS port, l.p_Protocol AS proto, l.p_SslPolicy AS policy, l.p_tls_terminator AS term, l.p_tls_pq_kex AS pq, l.p_tls_min_version AS minv, l.p_tls_fips AS fips, collect(DISTINCT c.p_key_alg + '-' + toString(c.p_key_size)) AS certKeys"
```
A listener with `p_SslPolicy` but no `tls_pq_kex` has a policy name Tolmo's
classifier does not know yet: read the name (PQ policies contain `-PQ-`, e.g.
`ELBSecurityPolicy-TLS13-1-2-PQ-2025-09`, `...-FIPS-PQ-2025-09`).

Fallback, only if the graph looks stale (a listener changed since the last
crawl): read the live policy through the proxy. `--account` is required when
several AWS integrations exist; take it from the node's `accountId`.
```bash
tolmo --org $ORG query --account $ACCT -- aws elbv2 describe-listeners --region $REGION \
  --load-balancer-arn $ARN --query 'Listeners[?SslPolicy].[Port,Protocol,SslPolicy]' --output text
```

Non-TLS listeners (SSH, raw TCP passthrough, plaintext):

```bash
tolmo --org $ORG cypher --intent "Count listeners by protocol and port to find SSH, TCP passthrough and plaintext" \
  "MATCH (l:GraphNode {resourceType:'ELBv2Listener'}) RETURN l.p_Protocol AS proto, l.p_Port AS port, count(*) AS c ORDER BY c DESC"
```
```bash
tolmo --org $ORG cypher --intent "Get DNS names of load balancers that expose port 22 for an SSH KEX check" \
  "MATCH (l:GraphNode {resourceType:'ELBv2Listener'}) WHERE l.p_Port=22 MATCH (lb:GraphNode) WHERE lb.resourceKey=l.p_LoadBalancerArn RETURN lb.p_DNSName AS dns"
```
Then `bash "$PROBE" <dns>:22:ssh` (`$PROBE` is set in SKILL.md).

CloudFront viewer cert and the CDN → origin leg:

```bash
tolmo --org $ORG cypher --json --intent "Read CloudFront aliases, viewer cert and origin TLS protocols for the edge-to-origin leg" \
  "MATCH (c:GraphNode {resourceType:'CloudFrontDistribution'}) RETURN c.resourceKey AS id, c.p_Aliases AS aliases, c.p_ViewerCertificate AS vc, c.p_Origins AS origins"
```
Per origin: `CustomOriginConfig.OriginProtocolPolicy` (`http-only` =
plaintext) and `OriginSslProtocols.Items`. Viewer side prefers hybrid PQ by
default; AWS lists CloudFront → origin PQ as "coming soon" (checked
2026-12-04), so mark the origin leg classical **[I]**.

API Gateway custom domains and REST APIs (**unverified**: not yet run
against an org with API Gateway). Edge-optimized endpoints terminate on
CloudFront (`tls_terminator` `cloudfront`, no PQ fact):

```bash
tolmo --org $ORG cypher --json --intent "List API Gateway custom domains and REST APIs with their classified TLS policy" \
  "MATCH (d:GraphNode) WHERE d.resourceType IN ['APIGatewayDomainName','APIGatewayRestAPI'] RETURN d.resourceType AS t, d.accountId AS acct, d.region AS region, coalesce(d.p_DomainName, d.p_Name) AS name, d.p_SecurityPolicy AS policy, d.p_tls_terminator AS term, d.p_tls_pq_kex AS pq, d.p_tls_min_version AS minv"
```

Fallback through the proxy (live values, or HTTP/WebSocket APIs if the graph
has none):
```bash
tolmo --org $ORG query --account $ACCT -- aws apigateway get-domain-names --region $REGION --query 'items[].[domainName,securityPolicy]' --output text
tolmo --org $ORG query --account $ACCT -- aws apigatewayv2 get-domain-names --region $REGION --query 'Items[].[DomainName,DomainNameConfigurations[0].SecurityPolicy]' --output text
```

## Stored data (verified)

```bash
tolmo --org $ORG cypher --intent "Classify KMS keys by spec, usage and state" \
  "MATCH (n:GraphNode {resourceType:'KMSKey'}) RETURN n.p_KeySpec AS spec, n.p_KeyUsage AS usage, n.p_KeyManager AS mgr, n.p_KeyState AS state, count(*) AS c ORDER BY c DESC"
```
```bash
tolmo --org $ORG cypher --intent "Find what each asymmetric KMS key is for" \
  "MATCH (n:GraphNode {resourceType:'KMSKey'}) WHERE n.p_KeyState='Enabled' AND NOT n.p_KeySpec IN ['SYMMETRIC_DEFAULT','HMAC_224','HMAC_256','HMAC_384','HMAC_512'] RETURN n.accountId AS acct, n.p_KeySpec AS spec, n.p_KeyUsage AS usage, n.p_Description AS d"
```
```bash
tolmo --org $ORG cypher --intent "Count at-rest encryption across S3, EBS, RDS (symmetric AES-256 is PQ-safe)" \
  "MATCH (n:GraphNode) WHERE n.resourceType IN ['S3Bucket','EBSVolume','RDSInstance','RDSCluster'] RETURN n.resourceType AS t, CASE n.resourceType WHEN 'S3Bucket' THEN n.p_BucketEncryption IS NOT NULL WHEN 'EBSVolume' THEN n.p_Encrypted ELSE n.p_StorageEncrypted END AS encrypted, count(*) AS c ORDER BY t"
```
DynamoDB is always encrypted at rest (AWS-owned key if no `SSEDescription`).

## Certificates and signing keys (verified)

```bash
tolmo --org $ORG cypher --intent "List ACM certificate keys, signature, expiry and what uses them" \
  "MATCH (n:GraphNode {resourceType:'ACMCertificate'}) RETURN n.p_DomainName AS name, n.p_key_alg AS alg, n.p_key_size AS bits, n.p_key_sig_alg AS sig, n.p_key_pq_safe AS pqSafe, n.p_key_issuer AS issuer, n.p_key_not_after AS notAfter, n.p_Type AS type, n.p_InUseBy AS inUse"
```
```bash
tolmo --org $ORG cypher --intent "List EC2 key pair types (SSH trust anchors)" \
  "MATCH (n:GraphNode {resourceType:'KeyPair'}) RETURN n.p_KeyType AS type, count(*) AS c"
```
```bash
tolmo --org $ORG cypher --intent "List IAM OIDC issuers your AWS accounts trust" \
  "MATCH (n:GraphNode {resourceType:'IAMOIDCProvider'}) RETURN n.p_Url AS url, n.accountId AS acct"
```
```bash
tolmo --org $ORG cypher --intent "List SAML providers with their signing certificate key, expiry and rollover count" \
  "MATCH (n:GraphNode) WHERE n.resourceType IN ['SAMLProvider','GCPWorkloadIdentityProvider'] AND n.p_cert_source IS NOT NULL RETURN n.resourceType AS t, n.resourceKey AS id, n.accountId AS acct, n.p_cert_key_alg AS alg, n.p_cert_key_size AS bits, n.p_cert_key_pq_safe AS pqSafe, n.p_cert_not_after AS notAfter, n.p_cert_count AS certs, n.p_cert_min_not_after AS firstExpiry"
```
Fallback when a provider has no `cert_*` yet (not crawled since): read the
full metadata through the proxy (the graph truncates
`p_SAMLMetadataDocument`):
```bash
tolmo --org $ORG query --account $ACCT -- aws iam get-saml-provider --saml-provider-arn $ARN \
  --query SAMLMetadataDocument --output text > saml-$ACCT.xml
# then: extract <ds:X509Certificate>, base64-decode, openssl x509 -inform DER -noout -text
```
DKIM selectors and DNSSEC:
```bash
tolmo --org $ORG cypher --intent "Find DKIM selectors in DNS records (mail signing keys)" \
  "MATCH (r:GraphNode) WHERE r.resourceType IN ['CloudflareDNSRecord','Route53RecordSet'] AND (r.p_name CONTAINS '_domainkey' OR r.p_Name CONTAINS '_domainkey') RETURN r.resourceType AS t, coalesce(r.p_name, r.p_Name) AS name, coalesce(r.p_type, r.p_Type) AS type"
```
`dig +short TXT <selector>._domainkey.<domain>` → `k=rsa` / `k=ed25519`.
CNAME selectors are vendor-managed keys (inherited).
```bash
tolmo --org $ORG cypher --intent "DNSSEC status and KSK algorithm of every Route53 and Cloudflare zone" \
  "MATCH (z:GraphNode) WHERE z.resourceType IN ['Route53HostedZone','CloudflareZone'] RETURN z.resourceType AS t, coalesce(z.p_Name, z.p_name) AS zone, z.accountId AS acct, z.p_dnssec_status AS dnssec, z.p_dnssec_key_alg AS kskAlg, z.p_dnssec_key_size AS kskBits, z.p_dnssec_sig_alg AS sigAlg"
```
`dnssec` absent = unknown (zone not crawled since, or a private zone):
fall back to
`tolmo --org $ORG query --account $ACCT -- aws route53 get-dnssec --hosted-zone-id $ZONE_ID --query 'Status.ServeSignature' --output text`.

## Cloudflare (graph facts unverified; proxy verified)

Graph first:
```bash
tolmo --org $ORG cypher --intent "Cloudflare zone TLS minimum, TLS 1.3, SSL mode, PQ to origin and DNSSEC" \
  "MATCH (z:GraphNode {resourceType:'CloudflareZone'}) RETURN z.p_name AS zone, z.p_tls_min_version AS minv, z.p_tls_pq_kex AS pqEdge, z.p_tls13_mode AS tls13, z.p_ssl_mode AS ssl, z.p_origin_pq_mode AS originPq, z.p_dnssec_status AS dnssec"
```
`pqEdge` is true when TLS 1.3 is on: Cloudflare's edge then negotiates
hybrid ML-KEM with clients that offer it. If the columns are empty (zone not
crawled since), read the settings through the proxy. It accepts only
`/client/v4/...` paths; zone ids come from the graph:
```bash
tolmo --org $ORG cypher --json --intent "Get Cloudflare zone ids to read TLS and PQ-to-origin settings" \
  "MATCH (z:GraphNode {resourceType:'CloudflareZone'}) RETURN z.p_zoneId AS id, z.p_name AS name"
```
```bash
tolmo --org $ORG query cloudflare /client/v4/zones/$ZID/settings/min_tls_version
tolmo --org $ORG query cloudflare /client/v4/zones/$ZID/settings/ssl
tolmo --org $ORG query cloudflare /client/v4/zones/$ZID/settings/tls_1_3
tolmo --org $ORG query cloudflare /client/v4/zones/$ZID/cache/origin_post_quantum_encryption
tolmo --org $ORG query cloudflare /client/v4/zones/$ZID/dnssec
```
`origin_pqe`: `supported` (default; PQ to origin when the origin offers it),
`preferred`, or `off`. A zone outside the connected account returns "does
not belong to configured account".

## GCP (graph facts unverified; proxy verified)

Graph first: load-balancer TLS and key facts.
```bash
tolmo --org $ORG cypher --intent "GCP load balancer proxies and SSL policies with PQ key exchange and minimum TLS" \
  "MATCH (n:GraphNode) WHERE n.resourceType IN ['GCPTargetProxy','GCPSslPolicy'] RETURN n.resourceType AS t, n.p_name AS name, n.p_proxyKind AS kind, n.p_tls_pq_kex AS pq, n.p_tls_min_version AS minv, n.p_tls_fips AS fips"
```
```bash
tolmo --org $ORG cypher --intent "GCP service-account keys, KMS keys and certificates by algorithm and expiry" \
  "MATCH (n:GraphNode) WHERE n.resourceType IN ['GCPServiceAccountKey','GCPKMSCryptoKey','GCPKMSCryptoKeyVersion','GCPCertificate','GCPSslCertificate'] RETURN n.resourceType AS t, n.p_key_alg AS alg, n.p_key_size AS bits, n.p_key_pq_safe AS pqSafe, n.p_key_not_after AS notAfter, count(*) AS c ORDER BY t"
```
A GCP project with almost no nodes usually has the Cloud Asset API disabled.
The proxy (a 403 "API has not been used ... or it is disabled" means the
API is off; a 403 without that message means the connected service account
lacks the role — the resources may exist, you just cannot read them. Keep
these results unknown and record the API or role needed under "Not covered";
do not treat them as empty):

```bash
tolmo --org $ORG cypher --intent "Get GCP project ids" "MATCH (p:GraphNode {resourceType:'GCPProject'}) RETURN p.p_projectId AS pid"
tolmo --org $ORG query gcp "/iam.googleapis.com/v1/projects/$P/serviceAccounts"
tolmo --org $ORG query gcp "/iam.googleapis.com/v1/projects/$P/serviceAccounts/$EMAIL/keys"   # keyAlgorithm, keyType, validBeforeTime
tolmo --org $ORG query gcp "/cloudkms.googleapis.com/v1/projects/$P/locations/-/keyRings"
tolmo --org $ORG query gcp "/compute.googleapis.com/compute/v1/projects/$P/global/sslPolicies"
```
`USER_MANAGED` keys with `validBeforeTime` 9999-12-31 are long-lived anchors.

## Azure (verified)

The Azure crawler stores every resource as `AzureResource` (`p_type` holds
the ARM type). TLS and key facts are **flattened to top-level `p_tls_*` /
`p_key_*` / `p_cert_*`** on the node; do not open `p_properties` for them.
Before concluding a fact is missing, inventory what Azure resources the org
actually has — "no TLS facts for App Gateway" usually means "no App Gateway
in this subscription", not a transformer bug:

```bash
tolmo --org $ORG cypher --intent "Inventory Azure resources by ARM type" \
  "MATCH (n:GraphNode {resourceType:'AzureResource'}) RETURN toLower(n.p_type) AS type, count(n) AS c ORDER BY c DESC"
```
Then the TLS and key rollups:
```bash
tolmo --org $ORG cypher --intent "Azure TLS facts by resource type: PQ key exchange, minimum TLS, terminator" \
  "MATCH (n:GraphNode {resourceType:'AzureResource'}) WHERE n.p_tls_source IS NOT NULL RETURN toLower(n.p_type) AS type, n.p_tls_terminator AS term, n.p_tls_pq_kex AS pq, n.p_tls_min_version AS minv, count(*) AS c ORDER BY type"
```
```bash
tolmo --org $ORG cypher --intent "Azure Key Vault keys and App Gateway certificates by algorithm" \
  "MATCH (n:GraphNode {resourceType:'AzureResource'}) WHERE n.p_key_source IS NOT NULL OR n.p_cert_source IS NOT NULL RETURN toLower(n.p_type) AS type, coalesce(n.p_key_alg, n.p_cert_key_algs) AS alg, coalesce(n.p_key_pq_safe, n.p_cert_all_pq_safe) AS pqSafe, count(*) AS c"
```
Front Door Standard/Premium custom domains carry `tls_pq_kex` (from the TLS
group policy). App Gateway predefined policies are classical (`false`).
Storage, SQL, Cosmos DB, Redis, Event Hubs and Service Bus carry only
`tls_min_version`: their PQ support is the platform's (background.md).
Key Vault certificate details and Entra ID app credentials need permissions
the integration does not ask for: list them under "Not covered".

## Code and dependencies (verified)

Crypto libraries and runtimes from SBOMs (match the runtime by `p_purl`;
`deb`/`rpm` packages and the Go `stdlib` have no `DEPENDS_ON` edges, so they
cannot be attributed to a repo; npm `node` is `@types/node`, not a runtime):
```bash
tolmo --org $ORG cypher --intent "Find OS OpenSSL and Go stdlib versions that decide whether clients offer ML-KEM" \
  "MATCH (p:GraphNode {resourceType:'SBOMPackage'}) WHERE p.p_name IN ['openssl','openssl-libs','libssl3','libssl3t64','libssl1.1'] OR p.p_purl STARTS WITH 'pkg:golang/stdlib' RETURN p.p_name AS name, p.p_version AS v, p.p_purl AS purl ORDER BY name, v"
```
```bash
tolmo --org $ORG cypher --intent "Attribute JWT and crypto libraries to repos" \
  "MATCH (m:GraphNode {resourceType:'SBOMManifest'})-[:GRAPH_EDGE {type:'DEPENDS_ON'}]->(p:GraphNode {resourceType:'SBOMPackage'}) WHERE p.p_name IN ['jsonwebtoken','jose','node-forge','pyjwt','PyJWT','cryptography','golang.org/x/crypto','github.com/golang-jwt/jwt/v5','github.com/golang-jwt/jwt/v4','bcprov-jdk18on'] RETURN p.p_name AS lib, count(DISTINCT m.p_repoFullName) AS repos, collect(DISTINCT m.p_repoFullName)[0..5] AS sample ORDER BY repos DESC"
```
GitHub code search through the proxy (no clone needed; 100 results max per
page, indexes default branches only):
```bash
tolmo --org $ORG query github '/search/code?q=org:<gh-org>+jsonwebtoken&per_page=100'
tolmo --org $ORG query github '/search/code?q=org:<gh-org>+RS256&per_page=100'
tolmo --org $ORG query github '/search/code?q=org:<gh-org>+filename:Dockerfile+FROM+node&per_page=100'
tolmo --org $ORG query github '/search/code?q=org:<gh-org>+ssl-policy&per_page=100'   # TLS policy in IaC/Helm?
tolmo --org $ORG query github '/repos/<owner>/<repo>/contents/.nvmrc'                     # base64 content
```
Useful terms: `RS256 ES256 PS256 EdDSA HS256 createSign generateKeyPair
crypto/rsa crypto/ecdsa ed25519 CurvePreferences ecdhCurve minVersion
MinVersion GODEBUG tlsmlkem ssl_ecdh_curve ssl_protocols cosign PresharedKey`.
For deeper reading, `tolmo --org $ORG code list --cloneable` then
`tolmo --org $ORG code clone <repo>` and grep locally.

## Vendors and existing findings (verified)

```bash
tolmo --org $ORG cypher --intent "List third-party services the code and infra talk to" \
  "MATCH (n:GraphNode {resourceType:'ExternalService'}) RETURN toLower(n.p_name) AS vendor, count(*) AS c ORDER BY c DESC LIMIT 100"
```
Names are free text ("aws-rds", "AWS RDS", "anthropic api"): normalize by
lowercasing and stripping `api`, `-`, product suffixes before counting.
```bash
tolmo --org $ORG sql "SELECT severity, status, title FROM findings WHERE status <> 'closed' AND title ILIKE ANY (ARRAY['%tls%','%ssl%','%cipher%','%jwt%','%dkim%','%dnssec%','%quantum%','%certificate%','%signing%']) ORDER BY severity LIMIT 100"
```
Re-check each against the live config: findings can be stale.
