# Repository readiness v0.1 — local-first assessment

Run this before the live Cloudflare account assessment. It uses Python 3.11+ and the standard library on macOS/Linux. Choose exactly one input. Use a fresh output filename.

```sh
python3 cf_repo_readiness.py --local /absolute/path/to/your/agent --out "$HOME/repo-readiness.json"
python3 cf_repo_readiness.py --repo https://github.com/OWNER/REPO --out "$HOME/public-repo-readiness.json"
```

Local mode works on a customer-controlled private checkout and performs no network requests. Public mode reads the GitHub API without authentication, pins the default branch to a commit, reads its tree, and verifies selected blob hashes. It refuses redirects and non-public repositories. No repository code, install scripts, build commands or Git hooks are executed. No source or report is uploaded by this scanner.

The scanner reads only standard Wrangler TOML/JSON/JSONC files and package.json, with bounded discovery and file sizes. It counts selected declared bindings separately for root and named environments (not effective inherited configuration), counts package dependencies, flags credential-like variable names without displaying them or their values, and looks for lockfile, migration SQL, backup or recovery filename hints. Those hints are not proof of coverage. It does not inspect arbitrary application source, vulnerability databases, external dependencies, effective secrets, runtime policies or actual backup content. Custom configuration paths, skipped directories, large trees and unsupported or malformed configs can leave gaps. Local mode assumes a stable, trusted checkout; it is not a filesystem sandbox.

Reports use aliases and counts instead of resource names or file paths. Public scans include the commit SHA. Review the report before sharing. Output files are created with restrictive permissions and cannot overwrite an existing file. Exit 0 means STATIC_INVENTORY_NOT_CERTIFIED; exit 2 means INCOMPLETE or output refusal.

## Diagnostics

- INVALID_GITHUB_URL: enter an HTTPS github.com owner/repository URL without query, fragment or credentials.
- GITHUB_HTTP_403 or GITHUB_HTTP_429: access or rate limit; use local mode or retry later. Do not supply credentials to bypass the public-only boundary.
- GITHUB_HTTP_404: confirm the repository is public, accessible and correctly named.
- SCAN-LIMIT: limits or truncated inventory; inspect smaller local directories. No completeness claim.
- CONFIG-NOT-LOCATED: locate the actual Wrangler configuration; a missing standard filename is not proof of missing configuration.
- FILE-UNVERIFIED: check configuration syntax and supported format locally. The file aliases reflect the sorted configuration paths followed by sorted package paths.
- PLAINTEXT-VAR-REVIEW: check whether sensitive variables belong in managed secrets.
- STATE-PORTABILITY: establish a separate state recovery and destination compatibility plan.
- RECOVERY-EVIDENCE-NOT-LOCATED: locate approved recovery procedures and independently verify restore.

## Help

[Wrangler configuration](https://developers.cloudflare.com/workers/wrangler/configuration/) · [Workers secrets](https://developers.cloudflare.com/workers/configuration/secrets/) · [GitHub trees API](https://docs.github.com/en/rest/git/trees) · [GitHub blobs API](https://docs.github.com/en/rest/git/blobs) · [GitHub commits API](https://docs.github.com/en/rest/commits/commits).

Use the existing cf_security_readiness_v0_2.py for authorized deployed-resource reads. Recover, Clone and Migrate certification requires isolated execution evidence; no static scan can provide it. See [Real ROI AI Agent](https://realroiagent.com/) for ValueVault. GPT-Trainer and Substack integration remain planned, not live.

## Tests

```sh
python3 -m unittest -v test_cf_repo_readiness
```

12 offline tests passed in the development environment. The actual public GitHub network path has not yet been live-tested.
