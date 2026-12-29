# AgentProof

**Local-first delivery verification evidence and bounded rollback guard for AI-assisted coding.**

AI coding agents make generating edits cheap, while verifying outcomes, protecting untracked files, and proving what actually ran remains expensive. AgentProof captures a bounded local baseline before an agent edits your project, verifies explicit commands, artifacts, and sensitive-path invariants afterward, renders a self-contained JSON + HTML evidence bundle, and provides preview-first rollback without ever touching newly added files.

- **Zero runtime dependencies** — Python `>=3.10` standard library only.
- **100% local-first** — never uploads source files, manifests, or logs.
- **Metadata-only secret guard** — `.env*`, `*.env`, private keys, keystores, OAuth credentials, and service-account files are never read, hashed, or copied.
- **Fail-closed verification** — rejects unknown config keys, empty check suites (unless `--allow-empty-checks`), scrubbed subprocess secrets by default, and any sensitive-path change.
- **Share-safe evidence** — `--redact-paths` strips host absolute paths from `manifest.json`, `report.json`, and `report.html`.

## Installation

```bash
# Install as a CLI command (zero external dependencies)
pip install .
agentproof --version

# Or run directly without installation
python3 agentproof.py --version
```

## Quick Start (Self-Runnable on This Repo)

```bash
# 1. Capture a portable baseline snapshot before an agent runs
python3 -B agentproof.py snapshot \
  --project . \
  --output /tmp/agentproof-baseline \
  --redact-paths

# 2. Verify explicit checks and generate JSON + HTML evidence
python3 -B agentproof.py verify \
  --project . \
  --baseline /tmp/agentproof-baseline \
  --config examples/self-check.json \
  --output-dir /tmp/agentproof-report \
  --redact-paths

# 3. Preview rollback (safe by default; writes nothing without --yes)
python3 -B agentproof.py restore \
  --project . \
  --baseline /tmp/agentproof-baseline \
  --path agentproof.py \
  --redact-paths

# 4. Apply single-file rollback explicitly
python3 -B agentproof.py restore \
  --project . \
  --baseline /tmp/agentproof-baseline \
  --path agentproof.py \
  --yes
```

## Commands & Flags

| Subcommand | Purpose | Key Flags |
| --- | --- | --- |
| `snapshot` | Records file metadata, single-pass SHA-256 digests, and bounded backups into an atomically staged directory. Sensitive paths are metadata-only. | `--project`, `--output`, `--max-hash-mb` (default `20`), `--max-copy-mb` (default `5`), `--sensitive-pattern`, `--exclude`, `--redact-paths` |
| `verify` | Runs explicit commands in a scrubbed environment, validates artifact sizes/hashes/image dimensions, diffs against baseline, and writes `report.json` + `report.html`. | `--project`, `--baseline`, `--config`, `--output-dir`, `--sensitive-pattern`, `--exclude`, `--pass-env VAR`, `--allow-empty-checks`, `--redact-paths` |
| `restore` | Preflights backup type, size, and SHA-256 across all selected files, prints the restore plan, and atomically replaces targets only when `--yes` is passed. | `--project`, `--baseline`, `--path` (repeatable), `--yes`, `--redact-paths` |

**Exit codes**: `0` = success (`verify` verdict `PASS`), `1` = input/config/runtime error (JSON error on stderr), `2` = `verify` completed with verdict `FAIL`.

## Verification Config Schema

Commands are never inferred or executed through a shell. Every check must be explicitly declared in JSON, and unknown keys fail closed. See [examples/self-check.json](examples/self-check.json).

```json
{
  "commands": [
    {
      "name": "Python unit test suite",
      "argv": ["python3", "-B", "-m", "unittest", "discover", "-s", "tests", "-v"],
      "cwd": ".",
      "timeout": 120
    }
  ],
  "artifacts": [
    {
      "name": "Cover banner",
      "path": "out/cover.webp",
      "min_bytes": 10000,
      "image": { "min_width": 1200, "min_height": 630 }
    },
    {
      "name": "Release checklist",
      "path": "README.md",
      "min_bytes": 500
    }
  ],
  "sensitive_patterns": ["config/private/**"]
}
```

- `commands[]`: `argv` (non-empty string list executed directly without shell), optional `name`, relative `cwd` (default `"."`), `timeout` (`1..1800`s, default `120`).
- `artifacts[]`: relative `path`, optional `name`, `min_bytes` (default `1`), lowercase 64-hex `sha256`, and `image` (`min_width`, `min_height`) supporting **PNG, JPEG, GIF, and WebP (`VP8`, `VP8L`, `VP8X`)**.
- `sensitive_patterns[]`: extends built-in sensitive rules without ever disabling them.

## Security & Rollback Guarantees

- **Expanded sensitive-file guard**: Built-in case-insensitive protection covers `.env*`, `*.env`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `auth.json`, `oauth_creds.json`, `mcp_oauth_tokens.json`, `*service-account*.json`, `.netrc`, `.pypirc`, `.npmrc`, `.ssh/**`, `.aws/credentials`, and credential/secret files such as `gcp-credentials.json` or `app_secrets.json` (while still tracking prose docs like `docs/secrets-guide.md`).
- **Subprocess env scrubbing**: Strips `*KEY*`, `*SECRET*`, `*TOKEN*`, `*PASS*`, `*AUTH*`, `*CRED*`, `AWS_*`, `ANTHROPIC_*`, `OPENAI_*`, `GEMINI_*`, `GITHUB_*`, `STRIPE_*`, and `WAFFO_*` by default. Use `--pass-env VAR` when a specific variable is required.
- **Token redaction**: Redacts OpenAI/Stripe/Webhook keys, GitHub `gh*`/`github_pat_*`, Google `AIza*`, AWS `AKIA*`, Bearer tokens, JWTs, PEM private key blocks, and URL-embedded credentials across command arguments, errors, and output tails.
- **Single-pass TOCTOU-free backups & atomic staging**: Snapshots hash and stream-copy in one pass into a sibling staging directory and commit via `os.replace()`, leaving zero orphan directories on error.
- **Safe restore boundaries**: Refuses symlinks in backup or target paths, verifies SHA-256 before writing and after copying to a temp file, replaces via `os.replace()` to avoid hardlink clobbering, and never deletes files created after a snapshot.

Read the full threat model in [SECURITY.md](SECURITY.md).

## Editions: MIT Core CLI vs. Pro Kit

| Capability | MIT Core CLI (`$0`) | AgentProof Pro Kit (`$29` one-time) |
| --- | --- | --- |
| Full local CLI (`snapshot`, `verify`, `restore`) | Included (MIT License) | Included (MIT License) |
| Sensitive-path guard, env scrubbing & redaction | Included | Included |
| Responsive JSON + HTML verification reports | Included | Included |
| Ready-to-drop verification configs (Python, Node, Docker, Release) | Build your own | Pre-built templates |
| GitHub Actions PR-evidence & artifact upload workflows | Basic CI included | Drop-in workflow packs |
| Team handoff checklists & incident rollback playbooks | — | Pure-digital kit |

- **Core CLI**: Free and open source forever under the [MIT License](LICENSE).
- **Pure-Digital Pro Kit (`$29`)**: One-time digital download via Waffo at [zturnsgo.com/pricing?pack=agentproof-pro](https://zturnsgo.com/pricing?pack=agentproof-pro&utm_source=agentproof).

## Interactive Docs & Verification

- Open [`docs/index.html`](docs/index.html) locally for the interactive documentation and live verification-report inspector (zero external CDNs, works offline).
- Run the automated test suite:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```

## Contact & License

- Website: [https://zturnsgo.com](https://zturnsgo.com)
- Security & Support: `tony@zturnsgo.com`
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- License: [MIT License](LICENSE)
