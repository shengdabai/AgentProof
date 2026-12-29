# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.2.x | Yes |
| < 0.2.0 | No |

## Security Model & Boundaries

AgentProof is designed as a **local-first** verification and bounded rollback guard:

- **Zero network exfiltration**: AgentProof never uploads source code, manifests, diffs, or reports.
- **Metadata-only sensitive paths**: Built-in patterns (`.env*`, `*.env`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `auth.json`, `oauth_creds.json`, `mcp_oauth_tokens.json`, `*service-account*.json`, `.netrc`, `.pypirc`, `.npmrc`, `.ssh/**`, `.aws/credentials`, and credential/secret filenames) are tracked by file metadata only. Their bytes are never read, hashed, copied into backups, or read during artifact checks (including via symlink aliases).
- **Subprocess environment scrubbing**: Verification commands receive a scrubbed environment with secret-like variables (`*KEY*`, `*SECRET*`, `*TOKEN*`, `*PASS*`, `*AUTH*`, `*CRED*`, `AWS_*`, `ANTHROPIC_*`, `OPENAI_*`, `GEMINI_*`, `GITHUB_*`, `STRIPE_*`, `WAFFO_*`) stripped by default. Callers must opt in explicitly via `--pass-env VAR`.
- **Best-effort output redaction**: Common token formats (GitHub tokens/PATs, Google API keys, AWS `AKIA*`, Bearer tokens, JWTs, Stripe `sk_live_`/`sk_test_`, `whsec_`, PEM private key blocks, URL-embedded credentials, and key/secret assignments) are redacted from command arguments, errors, and stdout/stderr tails. Regex redaction is defense-in-depth; verification commands should still avoid printing secrets.
- **Portable path redaction**: Use `--redact-paths` when sharing `manifest.json`, `report.json`, or `report.html` outside your workstation to strip host absolute paths.
- **Atomic writes and link hardening**: Snapshots stage into a sibling temp directory and swap atomically via `os.replace()`. Restores preflight every selected backup's type, size, and SHA-256 before writing, reject symlinks in source or destination paths, write through temp files, and replace directory entries atomically to avoid hardlink clobbering.
- **Threat model assumption**: Snapshots and manifests are assumed to come from trusted local storage. SHA-256 verifies backup integrity against a manifest, not cryptographic provenance if an attacker modifies both files simultaneously.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Send a private report to **tony@zturnsgo.com** with:

1. Affected AgentProof version and Python version
2. Clear reproduction steps or proof-of-concept input
3. Expected vs. observed security impact

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
