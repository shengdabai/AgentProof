# Changelog

All notable changes to AgentProof are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-29

### Added
- Installable Python packaging via `pyproject.toml` (`agentproof` CLI console script, Python `>=3.10`, zero runtime dependencies) and reproducible `uv.lock`.
- `--redact-paths` flag on `snapshot`, `verify`, and `restore` to export portable labels without leaking host absolute paths in `manifest.json`, `report.json`, or `report.html`.
- `--pass-env VAR` opt-in allowlist on `verify` paired with automatic scrubbing of secret-like environment variables before running verification commands.
- `--sensitive-pattern`, `--exclude`, and `--allow-empty-checks` CLI flags.
- WebP (`VP8 `, `VP8L`, `VP8X`) image dimension parsing for artifact verification.
- Self-runnable repository verification config at `examples/self-check.json`.
- GitHub Actions CI matrix across Python 3.10–3.13 (`.github/workflows/ci.yml`), `SECURITY.md`, and `CHANGELOG.md`.
- Zero-CDN interactive documentation and live evidence inspector under `docs/` (`index.html`, `styles.css`, `app.js`, `llms.txt`, `robots.txt`, `sitemap.xml`).

### Changed
- **Sensitive-file matcher**: Expanded `DEFAULT_SENSITIVE_PATTERNS` (`*.env`, `id_ed25519*`, `id_ecdsa*`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `oauth_creds.json`, `mcp_oauth_tokens.json`, `.netrc`, `.pypirc`, `*service-account*.json`) and switched `NAMED_CREDENTIAL_RE` to `.search()` so prefix/suffix names like `gcp-credentials.json` and `app_secrets.json` are protected.
- **Secret redactor**: Expanded `SECRET_RE` to redact GitHub (`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_`), Google (`AIza*`), AWS (`AKIA*`), Bearer tokens, JWTs (`eyJ*`), Stripe (`sk_live_`/`sk_test_`/`whsec_`), PEM private key blocks, and URL-embedded credentials.
- **Fail-closed config validation**: Unknown keys (such as `{"command": ...}` typos) and empty check configs now fail closed unless `--allow-empty-checks` is passed.
- **Single-pass stream copy-and-hash**: `sha256_file(..., copy_to=...)` hashes and writes backups in one streaming pass to eliminate TOCTOU digest/backup mismatches.
- **Atomic snapshot staging**: Snapshots now build inside a sibling temporary directory and swap into place via `os.replace()`, leaving zero orphan directories on scan failures.
- **Graceful Git detection**: `git_context()` now enforces `timeout=10` and catches `OSError` / `TimeoutExpired` instead of crashing when `git` is unavailable.
- **Hardened JPEG parser**: Correctly skips standalone markers (`0x00`, `0x01`, `0xD0`–`0xD8`), terminates on `EOI`/`SOS`, and rejects malformed segment lengths (`< 2`).
- **Collision-free snapshot naming**: `default_snapshot_dir()` now appends UTC microseconds and a random hex suffix.
- **Upgraded HTML report**: Consistent English-first responsive/a11y layout with expandable `<details>` diagnostics (redacted exit code, error, stdout/stderr tail) for every command, full capped/expandable sensitive-change and diff listings, native `<table>` semantics inside scrollable `<div class="table-wrap" role="region" tabindex="0">`, `overflow-wrap: anywhere`, `:focus-visible`, `prefers-reduced-motion`, and `@media print`.

### Removed
- Removed internal research note and non-runnable external project example.

## [0.1.0] - 2026-11-10

### Added
- Initial Python standard-library MVP supporting `snapshot`, `verify`, and `restore`.
- Metadata-only tracking for default sensitive paths and bounded file backups.
- JSON and HTML verification report generation and preview-first restore with SHA-256 preflight validation.
