# Queries for the PQ posture review

Every command is read-only. `$ORG` is your org slug. One Cypher statement per
call, always with `--intent`. Add `--json` and parse with `jq`/Python when you
script: the table view sorts columns alphabetically, not in `RETURN` order.

Graph conventions: every node is `:GraphNode`; filter on `resourceType`; read
provider fields as `n.p_<Field>`; edges are `:GRAPH_EDGE {type:'...'}`. The
engine rejects `any()`/`all()` (use list comprehensions with `size()`), and
the SQL proxy rejects regex operators (`~*`, `SIMILAR TO`): use `ILIKE ANY`.
Nested AWS fields (`p_Origins`, `p_AliasTarget`, `p_BucketEncryption`, ...)
come back as JSON strings: parse them client-side.
The Cypher proxy appends `LIMIT 1000` to a query that has no `LIMIT`. For an
inventory that can exceed it (hosts, listeners, certificates), count first,
then page with a stable order: `... ORDER BY d.p_fqdn SKIP 0 LIMIT 1000`,
`SKIP 1000`, ... until a page comes back short.

Status: **verified** = run against a live org on 2026-12-04; **unverified** =
documented provider API, not yet run through `tolmo`.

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
tolmo --org $ORG cypher --json --intent "List current resolved hostnames to probe for PQ TLS" \
  "MATCH (d:GraphNode {resourceType:'Domain'}) WHERE d.p_lifecycle_status='current' AND d.p_dns_status='resolved' RETURN d.p_fqdn AS fqdn, d.p_cname AS cname, d.p_web_status AS web, d.p_tls_not_after AS tlsNotAfter, d.p_environment AS env ORDER BY fqdn SKIP 0 LIMIT 1000"
```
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

TLS listeners and their policy (the graph carries `p_SslPolicy`, and
`p_Certificates` as JSON, on HTTPS/TLS listeners):

```bash
tolmo --org $ORG cypher --json --intent "List TLS/HTTPS listeners with their SslPolicy to check for PQ key exchange" \
  "MATCH (l:GraphNode {resourceType:'ELBv2Listener'}) WHERE l.p_SslPolicy IS NOT NULL RETURN l.accountId AS acct, l.region AS region, l.p_LoadBalancerArn AS lb, l.p_Port AS port, l.p_Protocol AS proto, l.p_SslPolicy AS policy"
```
PQ policies contain `-PQ-` (e.g. `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09`,
`...-FIPS-PQ-2025-09`).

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

API Gateway custom domains (**unverified**: the query has not yet run against
an org with API Gateway; `APIGatewayRestAPI` nodes also carry
`p_SecurityPolicy`):

```bash
tolmo --org $ORG cypher --json --intent "List API Gateway custom domains and their TLS security policy" \
  "MATCH (d:GraphNode {resourceType:'APIGatewayDomainName'}) RETURN d.accountId AS acct, d.region AS region, d.p_DomainName AS domain, d.p_SecurityPolicy AS policy, d.p_EndpointConfiguration AS endpoint, d.p_DomainNameStatus AS status"
```
REST PQ policies look like `SecurityPolicy_TLS13_1_2_PQ_2025_09` /
`..._1_3_..._PQ_2025_09` (verify the exact name in the response).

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
tolmo --org $ORG cypher --intent "List ACM certificate key algorithms, type and what uses them" \
  "MATCH (n:GraphNode {resourceType:'ACMCertificate'}) RETURN n.p_DomainName AS name, n.p_KeyAlgorithm AS alg, n.p_Type AS type, n.p_NotAfter AS notAfter, n.p_InUseBy AS inUse"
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
tolmo --org $ORG cypher --intent "List SAML providers, expiry and account" \
  "MATCH (n:GraphNode {resourceType:'SAMLProvider'}) RETURN n.resourceKey AS arn, n.accountId AS acct, n.p_ValidUntil AS validUntil"
```
The graph truncates `p_SAMLMetadataDocument` to 500 chars; read the full
metadata through the proxy and inspect the signing certificate:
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
tolmo --org $ORG cypher --intent "List public Route53 zones to check DNSSEC" \
  "MATCH (z:GraphNode {resourceType:'Route53HostedZone'}) RETURN z.p_Name AS name, z.p_Id AS id, z.accountId AS acct, z.p_Config AS cfg"
tolmo --org $ORG query --account $ACCT -- aws route53 get-dnssec --hosted-zone-id $ZONE_ID --query 'Status.ServeSignature' --output text
```

## Cloudflare (verified)

The proxy accepts only `/client/v4/...` paths. Zone ids come from the graph:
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

## GCP (verified; 403 "API has not been used ... or it is disabled" means nothing is there)

```bash
tolmo --org $ORG cypher --intent "Get GCP project ids" "MATCH (p:GraphNode {resourceType:'GCPProject'}) RETURN p.p_projectId AS pid"
tolmo --org $ORG query gcp "/iam.googleapis.com/v1/projects/$P/serviceAccounts"
tolmo --org $ORG query gcp "/iam.googleapis.com/v1/projects/$P/serviceAccounts/$EMAIL/keys"   # keyAlgorithm, keyType, validBeforeTime
tolmo --org $ORG query gcp "/cloudkms.googleapis.com/v1/projects/$P/locations/-/keyRings"
tolmo --org $ORG query gcp "/compute.googleapis.com/compute/v1/projects/$P/global/sslPolicies"
```
`USER_MANAGED` keys with `validBeforeTime` 9999-12-31 are long-lived anchors.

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
