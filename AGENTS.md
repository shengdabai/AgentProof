# AgentProof Project Rules

- Keep runtime dependencies strictly zero (Python `>=3.10` standard library only).
- Keep all checks 100% local-first; never upload project contents or embed external CDNs in reports or docs.
- Sensitive paths are metadata-only by default: never read, hash, copy, or inspect their contents (including via symlinks).
- Verification commands must be explicitly configured in JSON; fail closed on unknown keys or empty check sets unless `--allow-empty-checks` is passed.
- Scrub secret-like environment variables before running verification subprocesses unless explicitly forwarded via `--pass-env`.
- Stage snapshots atomically in a sibling temp directory and replace via `os.replace()`; stream-hash and copy in a single pass.
- Restore is preview-only unless `--yes` is explicitly passed; never auto-delete files created after a snapshot.
- A `PASS` verdict requires all command checks, artifact checks, and sensitive-path change checks to pass.
