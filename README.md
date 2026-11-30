# Cloudflare Agent Readiness

**Can you recover, clone or migrate your AI agent without rebuilding it from scratch?**

A free, local, read-only Cloudflare inventory and security readiness assessment from ValueLogicsAI. Start here to identify gaps before investing in recovery or migration.

[Real ROI AI Agent / ValueVault](https://realroiagent.com/) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Synthetic sample](examples/sample_trainer_findings.json)

## Start without a Cloudflare token

Run the new [repository readiness scanner](docs/REPOSITORY_READINESS.md) first (Python 3.11+ on macOS/Linux). Inspect a public GitHub repository by URL, or inspect your own private checkout locally without uploading it or supplying any credentials.

```sh
python3 cf_repo_readiness.py --local /absolute/path/to/your/agent --out "$HOME/repo-readiness.json"
```

For a public repository:

```sh
python3 cf_repo_readiness.py --repo https://github.com/OWNER/REPO --out "$HOME/repo-readiness.json"
```

This is a static inventory, not a live security or recovery certification. Proceed to the account assessment below to inspect the deployed environment.

## Quick start — live Cloudflare account

Requires Python 3.10+; no third-party runtime dependencies.

1. Open your [Cloudflare dashboard](https://dash.cloudflare.com/) and select an account you own or are authorized to assess. Copy its account ID.
2. Create or use an appropriately scoped **read-only** API token. Consult [API token creation](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/) and the [permission reference](https://developers.cloudflare.com/fundamentals/api/reference/permissions/). Grant only the read permissions for the resources you intend to inspect. Never grant write access just to clear an audit error.
3. Clone and enter this repository:

```sh
git clone https://github.com/ValueLogicsAI/cloudflare-agent-readiness.git
cd cloudflare-agent-readiness
python3 cf_security_readiness_v0_2.py --help
```

4. Run the assessment, replacing ACCOUNT_ID with your own 32-character account ID. Use account instead of user for an account-owned token. The output paths must be new files in an existing directory.

```sh
env -u CLOUDFLARE_API_TOKEN python3 cf_security_readiness_v0_2.py \
  --account ACCOUNT_ID --token-type user \
  --out "$HOME/cf-audit.json" \
  --trainer-out "$HOME/cf-findings.json"
```

Enter the token at the hidden interactive prompt. Do not paste it into an issue, chatbot, shell command or report. For automation only, the script also supports a securely injected CLOUDFLARE_API_TOKEN environment variable.

Optional: use --worker NAME to restrict Worker detail checks, and --zone ZONE_ID to inspect zone security. Optional --inspect-token-policy reads current-token metadata and requires separately authorized read access. No zone supplied means DNS, zone WAF, routes and SSL remain unassessed.

## What it checks

Token validity and account identity; Workers, D1, KV, R2, Pages and Access inventory; Worker settings, bindings, secret metadata and deployment records; account rulesets and optional zone checks. It flags selected plaintext credential-name risks, unresolved binding targets, Access bypass policies and token-policy concerns.

The scanner uses GET requests only and refuses redirects. It never deploys or modifies Cloudflare settings. It does not prove least privilege, backup integrity, security effectiveness or recovery, clone or migration success.

## Understand the output

- READ_OK / DISCOVERED: the relevant read or inventory succeeded, not a security certification.
- BLOCKED: authorization prevented a check.
- UNVERIFIED: evidence is missing or incomplete.
- REVIEW: investigate a potential issue; not proof of a vulnerability.
- INCOMPLETE (exit 2): one or more checks were unsuccessful or inventory completeness was not established.
- READ_ONLY_INVENTORY_NOT_CERTIFIED (exit 0): successful inventory reads are not recovery certification.

The internal report contains local resource identifiers and must remain private. The optional trainer export excludes the account and resource mapping; review it before voluntarily sharing with any support provider. There is no automatic upload, telemetry or GPT-Trainer connection. Do not upload live audit reports to public GitHub issues.

## Tests

```sh
python3 -m unittest -v test_cf_security_readiness_v0_2
```

11 synthetic offline tests cover GET-only requests, redirects, wrong account and inactive tokens, pagination, HTTP 403 diagnostics, policy review, redaction and output overwrite protection. No live credentials are used. The original scanner was also exercised in an authorized internal account; some reads were blocked or unsuccessful. This is a preview, not a comprehensive security audit.

## Beyond the free assessment

ValueVault is our separate recovery product. The free scanner does not include backup or restore engines, automated cloning/migration, DAAG remediation, proprietary KV metadata or WebROI financial calculations. Explore [Real ROI AI Agent](https://realroiagent.com/) for value assurance and recovery services.

Official Cloudflare documentation: [API](https://developers.cloudflare.com/api/) · [Workers](https://developers.cloudflare.com/workers/) · [Cloudflare One](https://developers.cloudflare.com/cloudflare-one/) · [D1](https://developers.cloudflare.com/d1/) · [R2](https://developers.cloudflare.com/r2/) · [KV](https://developers.cloudflare.com/kv/).

Independent project; not affiliated with or endorsed by Cloudflare. License terms have not yet been selected; public availability does not grant an open-source license.
