# pq-posture

A Claude Code skill that runs a post-quantum cryptography (PQC) posture review of your Tolmo organization through the `tolmo` CLI, answering five questions:

1. **Crypto inventory**: what do your connections, stored data and signing keys actually use?
2. **Recordable surface**: what can be recorded today, and how long must it stay secret?
3. **Inherited crypto**: what do your vendors choose for you, and what is their post-quantum roadmap?
4. **Trust anchors**: which long-lived signing keys and roots would be expensive to replace?
5. **Time to swap cost**: how fast can you change each layer, what breaks, what do your customers need to adjust, and can you roll back?

Most answers come straight from the crypto facts Tolmo writes on your graph: TLS policies classified for post-quantum key exchange on AWS, GCP, Azure and Cloudflare, Tolmo's own TLS handshake with each of your domains, and certificate, key, SAML and DNSSEC algorithms. A few live handshakes fill the gaps.

The output is a scorecard (one headline per question, each with how it was computed), evidence labelled measured or inferred, the impact on your customers, and an action list.

## Install

```bash
git clone https://github.com/tolmohq/pq-posture ~/.claude/skills/pq-posture
```

Then in Claude Code: `/pq-posture <your-org-slug>`. Prerequisites (signed-in `tolmo` CLI, OpenSSL ≥ 3.5, `dig`; the AWS CLI only for fallbacks) are listed in [SKILL.md](SKILL.md).

## Contents

- `SKILL.md`: the procedure.
- `references/queries.md`: Cypher, SQL and proxy commands.
- `references/providers.md`: checks per connected provider.
- `references/background.md`: quantum timeline, sizes, runtime and vendor defaults.
- `scripts/pq-probe.sh`: a light TLS/SMTP/SSH post-quantum probe (3 connections per target).

Read-only: the skill makes no changes to your accounts.
