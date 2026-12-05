---
name: pq-posture
description: |
  Post-quantum cryptography (PQC) posture review of your own Tolmo
  organization, run through the `tolmo` CLI (`tolmo --org <slug>`): graph,
  connected cloud/SaaS accounts, SBOMs and code search, domain inventory,
  plus a few live TLS/SSH handshakes against your own hosts. Answers five
  questions (crypto inventory, recordable surface, inherited crypto, trust
  anchors, time to swap cost) with a scorecard, evidence, customer impact and
  an action list. Use when the user asks for a "PQC review", "post-quantum
  posture", "quantum readiness", "harvest now decrypt later exposure",
  "/pq-posture <org>", or a PQ scorecard. Read-only.
---

# Post-quantum posture review

You produce a scorecard with one headline per question, the evidence behind
each number, the impact on your customers, and a ranked action list. Every
number says how it was computed. Label each fact **[M]** measured
(handshake, API response, query result) or **[I]** inferred (code reading,
vendor docs, assumption).

Reference files (read when you reach the step that needs them):
- [references/queries.md](references/queries.md): every Cypher, SQL and proxy command, verified.
- [references/providers.md](references/providers.md): provider → checks table, verified/unverified.
- [references/background.md](references/background.md): quantum date, sizes, runtime and vendor PQ defaults.

Paths like `scripts/pq-probe.sh` are relative to **this skill's directory**
(the folder holding this SKILL.md, e.g. `~/.claude/skills/pq-posture/`), not
to your working directory. Set `PROBE=<skill dir>/scripts/pq-probe.sh` once
and call the script by that absolute path; keep `hosts.txt` and evidence in
the working directory.

## Prerequisites

| Need | Why | Check |
|---|---|---|
| `tolmo` CLI, signed in | all data access | `tolmo auth login`, `tolmo auth status`, `tolmo org list` |
| AWS CLI v2 (fallbacks only) | `tolmo query -- aws ...` runs it locally; the backend injects read-only creds. TLS policies, certificates, SAML signing certs and DNSSEC come from the graph's crypto facts; the CLI is only for nodes not crawled since and live re-checks | `aws --version` |
| OpenSSL ≥ 3.5 with ML-KEM | live TLS probe | `openssl list -kem-algorithms \| grep -i mlkem`. macOS: `brew install openssl@3`. Linux: Debian 13, Ubuntu 25.10+, current Amazon Linux 2023; or docker (`debian:trixie`) |
| OpenSSH client ≥ 9.9 | SSH key-exchange check (`:ssh` mode) | `ssh -Q kex \| grep mlkem` |
| `dig` | DKIM, MTA-STS, MX | Debian/Ubuntu: `dnsutils` |
| `timeout` | stops a silent host hanging the probe | GNU coreutils (`gtimeout` on macOS via `brew install coreutils`) |
| optional: `jq` or Python, `git`, `gh` | parsing `--json`, deeper code reading | |

## Rules

- **Go through `tolmo` for every data access** (`cypher`, `sql`, `query`,
  `code`, `domains`), not your own cloud or GitHub credentials. That keeps
  the review read-only, scoped to your org, and reproducible by anyone on
  your team with the same commands.
- Pass `--intent "<question this answers>"` on every `tolmo cypher` call.
- **Read-only.** No mutating API calls. No `tolmo findings create` unless the
  user asks.
- **Light live probes only**: hosts your org owns (from the graph) and
  well-known vendor APIs you call. `scripts/pq-probe.sh` makes 3 connections
  per target. Probe one representative host per terminator, not every host.
  No port scans, no sweeps.
- **Never print secret values.** Key IDs, ARNs, public keys, algorithm names
  and counts are fine. `tolmo integration list` prints integration config
  (role ARNs, external IDs): use it to learn what is connected, do not paste
  it into a report you share.
- If a source is missing, say which integration or permission would close the
  gap; do not guess.

## Parameters

- `ORG`: your org slug (`tolmo org list`).
- `Q`: assumed year a quantum computer breaks RSA/ECC. Default **2035**
  (NIST IR 8547: deprecated after 2030, disallowed after 2035). State it.
- `OUT`: output folder. Default the current working directory, or a folder
  the user names.

## 0. Setup

```bash
ORG=<slug>
tolmo --org $ORG integration list       # graph sources (do not paste: contains config)
tolmo --org $ORG query list             # live proxies you can call
mkdir -p pq-evidence                    # save raw outputs here
```
Then run the resource-type count from queries.md → *Discovery* and pick the
rows of providers.md that apply. Skip a row whose provider is in neither
list; note it under "Not covered".

## 1. Crypto inventory: what do your connections, stored data and signing keys actually use?

Start with the crypto graph facts (queries.md → *Crypto graph facts*): run
the inventory query to see which node types carry `tls_*`, `key_*`,
`cert_*` and `dnssec_*` in your org, then the two cross-provider counts.
They answer most of this step without a probe or a proxy call.

**Connections [M]**
1. Build the host list from `Domain` nodes with their measured TLS facts and
   group hosts by **terminator** (queries.md → *Hosts and terminators*).
   Tolmo already handshook every reachable host: `tls_pq_kex` is the answer
   for those.
2. Probe only the gaps (queries.md lists them: hosts with no facts, non-web
   TLS endpoints such as tunnels, minimum TLS version, vendor APIs), one host
   per terminator: `xargs bash "$PROBE" < hosts.txt` (xargs also splits lines
   in zsh). Add `host:22:ssh` for SSH listeners and `mx-host:25:smtp` for
   your inbound mail servers if you run them.
3. Read each terminator's classified policy from the graph: ALB/NLB
   listeners, API Gateway, CloudFront, Cloudflare zones, GCP proxies, Azure
   App Gateway / Front Door / App Service (queries.md). A policy explains the
   probe result and tells you the fix. A non-web endpoint (a TLS tunnel
   behind an NLB) is often visible only through its listener's policy.
4. Probe the vendor APIs your services call (list from step 3).

**Stored data [M]**: KMS keys by spec/usage/state, S3/EBS/RDS encryption
(queries.md → *Stored data*). Symmetric (`SYMMETRIC_DEFAULT`, `HMAC_*`,
SSE-S3/SSE-KMS, AES-256) is PQ-safe; `RSA_*`/`ECC_*` keys used for
`ENCRYPT_DECRYPT` or `KEY_AGREEMENT` are not. Unencrypted stores are a
separate (non-PQ) problem: list them, do not count them as PQ gaps.

**Signing keys [M/I]**: split into two groups, because they have different
owners:
- **TLS server authentication** (ACM, GCP and Azure certificates' `key_*`,
  the served leaf's `cert_*` on `Domain`): vendor/CA gated. No public CA issues ML-DSA certificates yet; report the algorithm
  mix and that it waits on the CA/browser ecosystem.
- **Application signing keys** you control: KMS `SIGN_VERIFY` keys, Azure
  Key Vault and GCP KMS keys (`key_*`), JWT signing (SBOM + code search),
  SAML signing certificates (`cert_*` on `SAMLProvider`), OIDC issuers you
  run, GCP SA keys (`key_*`), EC2/SSH keys, DKIM, DNSSEC (`dnssec_*`), image
  signing. For each: algorithm, and
  whether a **rotation path exists** (multi-key JWKS, KMS key versions,
  overlapping DKIM selectors) or the swap **waits on the ecosystem**
  (verifiers don't accept ML-DSA yet).

**Runtimes [M/I]**: OS OpenSSL and Go stdlib from SBOMs, Node/Java/Python
versions from code search (`.nvmrc`, Dockerfile `FROM`). These decide
whether your *clients* offer ML-KEM (background.md → runtimes).

**Headline**: `Connections: P/T terminators pq_only (H/N hosts) · stored data S% symmetric · signing: R application keys with a rotation path, W waiting on ecosystem`.

- `pq_only` = the server completes TLS 1.3 when the client offers **only**
  X25519MLKEM768. Count by terminator (CNAME target / load balancer / CDN),
  not by hostname, so 40 hosts on one CDN don't outweigh one classical LB;
  report host counts separately.
- Also report how many terminators still accept TLS 1.2 (legacy-only clients
  get classical key exchange there).

## 2. Recordable surface: what can be recorded today, and how long must it stay secret?

- List flows that cross the internet or a third party: users → edge, edge
  → origin (CloudFront `OriginSslProtocols`, Cloudflare `origin_pqe`),
  your services → vendor APIs, cross-cloud links, VPN/tunnels (WireGuard
  without PSK, IPsec without PQ), SSH, email (MX STARTTLS via
  `:smtp` probe, MTA-STS via `dig TXT _mta-sts.<domain>`), backups to other
  providers. VPC-internal and PrivateLink traffic cannot be recorded by an
  outsider: exclude it and say so.
- Per flow: PQ today? [M] where the probe or a config read reaches it, [I]
  otherwise.
- Per flow, how long its data must stay secret: source code and long-lived
  credentials (long), PII/health/financial (long), vulnerability details
  (months), secrets with enforced rotation ≤ 2 years (short), session
  tokens (minutes). **Long-term** = must stay secret past `Q`. Apply Mosca:
  secrecy years + migration years > years to `Q` means exposed now.

**Headline**: `N/M internet flows recordable today (classical); K of them carry long-term data`, listing the K.

## 3. Inherited crypto: what do your vendors choose for you, and what is each vendor's PQ roadmap?

- Vendor list: connected integrations, CNAME targets of your hosts,
  `ExternalService` nodes (normalize names), DKIM CNAME selectors, OIDC
  issuers your clouds trust.
- Per vendor: what crypto they decide (TLS termination, cert keys, token
  algorithm, SSH, at-rest), measured PQ on the endpoints you use (probe),
  published roadmap with source URL and date (primary sources only),
  opt-in vs automatic, and whether it touches your own customers.
- Classify every classical flow from step 2 as **you can fix** or **waits
  on the vendor**.

**Headline**: `X/Y classical flows wait on vendors; A/B of those vendors publish a PQ roadmap`.

## 4. Trust anchors: which long-lived keys and roots are expensive to replace, especially ones others pin?

Look for keys **other parties have configured or pinned**: SAML signing
certs at partner SPs, OIDC issuers that other clouds trust (IAM OIDC
providers, GCP WIF, Azure federated credentials), user-managed cloud
service-account keys with no expiry, private CAs and mTLS roots shipped to
devices or partners, SSH CAs and host keys, code/image signing keys
(cosign, GPG, Apple/Windows), GitHub App keys, DKIM, DNSSEC KSK, WireGuard
static keys. Per anchor: algorithm, lifetime, who trusts it, rotation
mechanism, who must act, effort S/M/L.

**Headline**: `N classical anchors; R without self-service rotation; P pinned or configured by third parties`.

## 5. Time to swap cost: how fast, what breaks, what do your customers adjust, can you roll back?

Per layer (edge TLS policy, runtimes/base images, distro OpenSSL, JWT
algorithms, signing keys, VPN/SSH, mail):
- **Mechanism and speed**: IaC (code search for the policy name; HCP
  Terraform/Pulumi workspaces) → hours; click-ops → days; vendor-controlled
  → their schedule. Image/runtime upgrade cadence (Renovate/Dependabot).
- **What breaks**: larger ClientHello and signatures (background.md → sizes):
  TLS-inspecting middleboxes, old LBs/WAFs, JWTs in cookies, header limits,
  DKIM TXT size. Note anything already constrained (e.g. FIPS-only or TLS
  1.3-only policies that drop old clients).
- **Your customers' actions**: pinned keys to update, SDK/CLI upgrades,
  partner IdP metadata, allowlists.
- **Rollback**: hybrid TLS negotiates down automatically; single pinned keys
  and click-ops settings do not.

**Headline**: `D days to first fix · W weeks for all self-fixable key-exchange gaps · C customer-facing actions · R layers without clean rollback` (speeds are estimates: label them [I]).

## Output

Write `$OUT/pq-posture-<slug>-<YYYY-MM-DD>.md` with:
1. Header: org, date, `Q`, probe vantage point (the probe prints it; use a
   network without TLS inspection).
2. **Scorecard**: `# | Question | Headline | How it is computed`.
3. One section per question with tables and evidence (command + result).
4. **Impact on your customers**, most disruptive first.
5. **Action list**: Now (cheap, high value) / Next / Later (blocked on the
   ecosystem), each with owner (you vs vendor).
6. **Not covered**, and which integration or permission would close each gap.

Offer to publish it as a private page, or to file findings, only if the user
asks.
