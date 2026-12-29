#!/usr/bin/env python3
"""AgentProof: local evidence and rollback guard for AI-assisted delivery."""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import html
import json
import os
import re
import secrets
import shutil
import stat as stat_module
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable, Mapping


VERSION = "0.2.0"
DEFAULT_EXCLUDES = {
    ".git",
    ".agentproof",
    ".next",
    ".pytest_cache",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
}
DEFAULT_SENSITIVE_PATTERNS = [
    "*.env",
    ".env*",
    "*.key",
    "*.pem",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    "auth.json",
    "oauth_creds.json",
    "mcp_oauth_tokens.json",
    "*service-account*.json",
    "*service_account*.json",
    "credentials",
    "credentials.*",
    "secrets",
    "secrets.*",
    ".ssh/**",
    ".aws/credentials",
    ".npmrc",
    ".netrc",
    ".pypirc",
]
NAMED_CREDENTIAL_RE = re.compile(r"(^|[-_./])(credentials?|secrets?)([-_.]|$)", re.IGNORECASE)
DOC_SUFFIXES = (".md", ".mdx", ".rst", ".adoc")
SECRET_RE = re.compile(
    r"(?:"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[\s\S]*)|"
    r"(?i:Bearer\s+[A-Za-z0-9._\-+/=]{12,})|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"ghp_[A-Za-z0-9_]{12,}|"
    r"gh[ousr]_[A-Za-z0-9_]{16,}|"
    r"AIza[0-9A-Za-z\-_]{20,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"sk_(?:live|test)_[A-Za-z0-9_-]{16,}|"
    r"whsec_[A-Za-z0-9_-]{16,}|"
    r"(?i:sk-[A-Za-z0-9_-]{12,})|"
    r"(?i:https?://[^/\s:@]+:[^/\s@]+@)|"
    r"(?i:(?:access[_ -]?token|api[_ -]?key|app[_ -]?secret)\s*[:=]\s*\S+)"
    r")"
)
SCRUBBED_ENV_PATTERNS = (
    "*KEY*",
    "*SECRET*",
    "*TOKEN*",
    "*PASS*",
    "*AUTH*",
    "*CRED*",
    "AWS_*",
    "ANTHROPIC_*",
    "OPENAI_*",
    "GEMINI_*",
    "GITHUB_*",
    "STRIPE_*",
    "WAFFO_*",
)
ALLOWED_CONFIG_KEYS = {"commands", "artifacts", "sensitive_patterns"}
ALLOWED_COMMAND_KEYS = {"name", "argv", "cwd", "timeout"}
ALLOWED_ARTIFACT_KEYS = {"name", "path", "min_bytes", "sha256", "image"}
ALLOWED_IMAGE_KEYS = {"min_width", "min_height"}
STANDALONE_JPEG_MARKERS = {0x00, 0x01, 0xD8} | set(range(0xD0, 0xD8))
SOF_JPEG_MARKERS = (
    set(range(0xC0, 0xC4))
    | set(range(0xC5, 0xC8))
    | set(range(0xC9, 0xCC))
    | set(range(0xCD, 0xD0))
)


class AgentProofError(RuntimeError):
    pass


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256_file(path: Path, *, copy_to: Path | None = None) -> str:
    """Hash a regular file, optionally streaming a verified backup copy in the same pass."""
    digest = hashlib.sha256()
    if copy_to is None:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    copy_to.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with path.open("rb") as src, tempfile.NamedTemporaryFile(
            mode="wb", dir=copy_to.parent, prefix=".agentproof-copy-", delete=False
        ) as dst:
            temporary = Path(dst.name)
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                digest.update(chunk)
                dst.write(chunk)
        shutil.copystat(path, temporary)
        os.replace(temporary, copy_to)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return digest.hexdigest()


def redact(text: str | bytes, limit: int = 4000) -> str:
    # TimeoutExpired preserves captured output as bytes even with text=True.
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    cleaned = SECRET_RE.sub("[REDACTED]", text or "")
    return cleaned[-limit:]


def redact_host_paths(text: str, *, project: Path, baseline_dir: Path | None = None) -> str:
    if not text:
        return text
    result = text
    replacements: dict[str, str] = {}
    for candidate in (str(project), str(project.resolve())):
        if candidate and candidate != "/":
            replacements[candidate] = "<project>"
    if baseline_dir is not None:
        for candidate in (str(baseline_dir), str(baseline_dir.resolve())):
            if candidate and candidate != "/":
                replacements[candidate] = "<baseline>"
    try:
        home_path = Path.home()
        for candidate in (str(home_path), str(home_path.resolve())):
            if candidate and candidate != "/":
                replacements.setdefault(candidate, "~")
    except OSError:
        pass
    # Replace longest prefixes first so nested paths redact cleanly.
    for prefix, label in sorted(replacements.items(), key=lambda pair: len(pair[0]), reverse=True):
        result = result.replace(prefix, label)
    return result


def path_is_sensitive(rel: str, patterns: Iterable[str]) -> bool:
    # Match case-insensitively on every platform so case aliases on macOS do
    # not bypass credential protection.
    normalized = rel.replace(os.sep, "/").casefold()
    parts = normalized.split("/")
    # Check nested credential directories and sensitive directory ancestors too.
    candidates = parts + ["/".join(parts[i:]) for i in range(len(parts))]
    # Prefix/suffix credential names (e.g. gcp-credentials.json, app_secrets.json) are protected;
    # prose documentation about credentials (.md/.rst/.adoc) remains trackable.
    if any(NAMED_CREDENTIAL_RE.search(part) and not part.endswith(DOC_SUFFIXES) for part in parts):
        return True
    for pattern in patterns:
        pat = pattern.replace(os.sep, "/").casefold()
        if any(fnmatch.fnmatch(value, pat) for value in candidates):
            return True
        if pat.endswith("/**") and pat[:-3] in candidates:
            return True
    return False


def merge_sensitive_patterns(*groups: Any) -> list[str]:
    patterns = list(DEFAULT_SENSITIVE_PATTERNS)
    for group in groups:
        if not isinstance(group, list) or not all(isinstance(x, str) and x for x in group):
            raise AgentProofError("sensitive_patterns must be an array of non-empty strings")
        patterns.extend(group)
    return list(dict.fromkeys(patterns))


def merge_excludes(*groups: Any) -> set[str]:
    excludes = set(DEFAULT_EXCLUDES)
    for group in groups:
        if not isinstance(group, (list, set, tuple)):
            raise AgentProofError("excludes must be an array of directory names")
        for item in group:
            if (
                not isinstance(item, str)
                or not item
                or item in {".", ".."}
                or "/" in item
                or "\\" in item
                or "\x00" in item
            ):
                raise AgentProofError(f"invalid exclude directory name: {item!r}")
            excludes.add(item)
    return excludes


def build_subprocess_env(
    base_env: Mapping[str, str] | None = None,
    *,
    pass_env: Iterable[str] = (),
) -> dict[str, str]:
    allowed: set[str] = set()
    for name in pass_env:
        if not isinstance(name, str) or not name or "=" in name or "\x00" in name:
            raise AgentProofError(f"invalid --pass-env variable name: {name!r}")
        allowed.add(name)
    source = os.environ if base_env is None else base_env
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        if key in allowed:
            cleaned[key] = value
            continue
        upper_key = key.upper()
        if any(fnmatch.fnmatch(upper_key, pattern) for pattern in SCRUBBED_ENV_PATTERNS):
            continue
        cleaned[key] = value
    cleaned["NO_COLOR"] = "1"
    return cleaned


def iter_project_entries(project: Path, excludes: set[str]) -> Iterable[Path]:
    def scan_failed(exc: OSError) -> None:
        raise AgentProofError(f"cannot scan project directory: {exc}") from exc

    for root, dirs, files in os.walk(project, topdown=True, followlinks=False, onerror=scan_failed):
        dirs[:] = sorted(d for d in dirs if d not in excludes)
        root_path = Path(root)
        for name in sorted(files):
            yield root_path / name
        for name in sorted(dirs):
            candidate = root_path / name
            if candidate.is_symlink():
                yield candidate


def scan_project(
    project: Path,
    *,
    sensitive_patterns: list[str],
    excludes: set[str],
    max_hash_bytes: int,
    backup_dir: Path | None = None,
    max_copy_bytes: int = 0,
    redact_paths: bool = False,
) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    for path in iter_project_entries(project, excludes):
        try:
            rel = path.relative_to(project).as_posix()
            stat = path.lstat()
        except OSError as exc:
            raise AgentProofError(f"cannot inspect project entry: {path}") from exc
        sensitive = path_is_sensitive(rel, sensitive_patterns)
        item: dict[str, Any] = {
            "type": "symlink" if path.is_symlink() else "file",
            "size": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
            "mode": stat.st_mode & 0o777,
            "sensitive": sensitive,
            "sha256": None,
            "backup": None,
        }
        if path.is_symlink():
            link_target = os.readlink(path)
            item["link_target"] = (
                redact_host_paths(link_target, project=project) if redact_paths else link_target
            )
        elif not stat_module.S_ISREG(stat.st_mode):
            item["type"] = "special"
            item["note"] = "metadata only; not a regular file"
        elif sensitive:
            item["note"] = "metadata only; sensitive content was not read"
        elif stat.st_size <= max_hash_bytes:
            try:
                if backup_dir is not None and stat.st_size <= max_copy_bytes:
                    destination = backup_dir / rel
                    item["sha256"] = sha256_file(path, copy_to=destination)
                    if destination.exists():
                        item["size"] = destination.stat().st_size
                    item["backup"] = f"files/{rel}"
                else:
                    item["sha256"] = sha256_file(path)
            except OSError as exc:
                raise AgentProofError(f"cannot read or back up project entry: {rel}") from exc
        else:
            item["note"] = f"metadata only; file exceeds {max_hash_bytes} bytes"
        entries[rel] = item
    return entries


def git_context(project: Path) -> dict[str, Any]:
    try:
        probe = subprocess.run(
            ["git", "-C", str(project), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if probe.returncode != 0 or probe.stdout.strip() != "true":
            return {"is_git": False}
        head = subprocess.run(
            ["git", "-C", str(project), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        status = subprocess.run(
            ["git", "-C", str(project), "status", "--porcelain=v1", "-z"],
            capture_output=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"is_git": False, "error": type(exc).__name__}
    return {
        "is_git": True,
        "head": head.stdout.strip() if head.returncode == 0 else None,
        "dirty_entries": len([x for x in status.stdout.split(b"\0") if x]),
    }


def snapshot_project(
    project: Path,
    output: Path,
    *,
    max_hash_bytes: int = 20 * 1024 * 1024,
    max_copy_bytes: int = 5 * 1024 * 1024,
    sensitive_patterns: list[str] | None = None,
    excludes: Iterable[str] | None = None,
    redact_paths: bool = False,
) -> Path:
    if max_hash_bytes < 0:
        raise AgentProofError("max_hash_bytes must be non-negative")
    if max_copy_bytes < 0:
        raise AgentProofError("max_copy_bytes must be non-negative")
    project = project.resolve()
    output = output.resolve()
    if not project.is_dir():
        raise AgentProofError(f"project directory does not exist: {project}")
    if output.exists():
        raise AgentProofError(f"snapshot output already exists: {output}")
    effective_excludes = merge_excludes(list(excludes or []))
    # An output directory visited by the scan would recursively copy itself.
    try:
        output_relative = output.relative_to(project)
    except ValueError:
        output_relative = None
    if output_relative is not None and not any(
        part in effective_excludes for part in output_relative.parts
    ):
        raise AgentProofError(
            "snapshot output inside project must be under an excluded directory (e.g. .agentproof)"
        )
    # Custom rules may extend, but must never disable the built-in protection.
    patterns = merge_sensitive_patterns(sensitive_patterns or [])
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{output.name}.staging-", dir=output.parent))
    try:
        entries = scan_project(
            project,
            sensitive_patterns=patterns,
            excludes=effective_excludes,
            max_hash_bytes=max_hash_bytes,
            backup_dir=staging / "files",
            max_copy_bytes=max_copy_bytes,
            redact_paths=redact_paths,
        )
        manifest = {
            "schema_version": 1,
            "agentproof_version": VERSION,
            "created_at": utc_now(),
            "project": project.name if redact_paths else str(project),
            "project_label": project.name,
            "paths_redacted": redact_paths,
            "limits": {
                "max_hash_bytes": max_hash_bytes,
                "max_copy_bytes": max_copy_bytes,
            },
            "excludes": sorted(effective_excludes),
            "sensitive_patterns": patterns,
            "git": git_context(project),
            "entries": entries,
            "summary": {
                "entry_count": len(entries),
                "content_backups": sum(bool(x.get("backup")) for x in entries.values()),
                "sensitive_metadata_only": sum(bool(x.get("sensitive")) for x in entries.values()),
            },
        }
        (staging / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        if output.exists():
            raise AgentProofError(f"snapshot output already exists: {output}")
        os.replace(staging, output)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return output / "manifest.json"


def load_manifest(path: Path) -> tuple[Path, dict[str, Any]]:
    path = path.resolve()
    manifest_path = path / "manifest.json" if path.is_dir() else path
    if not manifest_path.is_file():
        raise AgentProofError(f"snapshot manifest not found: {manifest_path}")
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AgentProofError(f"invalid snapshot manifest: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != 1 or not isinstance(data.get("entries"), dict):
        raise AgentProofError("unsupported snapshot schema")
    for rel, entry in data["entries"].items():
        if (
            not rel
            or Path(rel).is_absolute()
            or any(part in {"", ".", ".."} for part in rel.split("/"))
            or "\x00" in rel
            or not isinstance(entry, dict)
        ):
            raise AgentProofError("invalid snapshot entry or relative path")
    merge_sensitive_patterns(data.get("sensitive_patterns", []))
    if "excludes" in data:
        merge_excludes(data["excludes"])
    return manifest_path, data


def compare_entries(
    baseline: dict[str, dict[str, Any]], current: dict[str, dict[str, Any]]
) -> dict[str, list[str]]:
    before = set(baseline)
    after = set(current)
    added = sorted(after - before)
    deleted = sorted(before - after)
    modified: list[str] = []
    for rel in sorted(before & after):
        left, right = baseline[rel], current[rel]
        if left.get("type") != right.get("type") or left.get("mode") != right.get("mode"):
            modified.append(rel)
        elif left.get("type") == "symlink":
            if left.get("link_target") != right.get("link_target"):
                modified.append(rel)
        elif left.get("sha256") is not None and right.get("sha256") is not None:
            if left["sha256"] != right["sha256"]:
                modified.append(rel)
        elif (left.get("size"), left.get("mtime_ns")) != (
            right.get("size"),
            right.get("mtime_ns"),
        ):
            modified.append(rel)
    return {"added": added, "modified": modified, "deleted": deleted}


def safe_project_path(project: Path, relative: str) -> Path:
    if Path(relative).is_absolute():
        raise AgentProofError(f"path must be relative to the project: {relative}")
    try:
        target = (project / relative).resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise AgentProofError(f"path cannot be resolved: {relative}") from exc
    try:
        target.relative_to(project.resolve())
    except ValueError as exc:
        raise AgentProofError(f"path escapes project: {relative}") from exc
    return target


def _parse_webp_dimensions(head: bytes) -> tuple[int, int] | None:
    if len(head) < 20 or head[:4] != b"RIFF" or head[8:12] != b"WEBP":
        return None
    chunk = head[12:16]
    if chunk == b"VP8 ":
        if len(head) < 30 or head[23:26] != b"\x9d\x01\x2a":
            return None
        raw_w, raw_h = struct.unpack("<HH", head[26:30])
        width, height = raw_w & 0x3FFF, raw_h & 0x3FFF
        return (width, height) if width > 0 and height > 0 else None
    if chunk == b"VP8L":
        if len(head) < 25 or head[20] != 0x2F:
            return None
        bits = struct.unpack("<I", head[21:25])[0]
        width = (bits & 0x3FFF) + 1
        height = ((bits >> 14) & 0x3FFF) + 1
        return (width, height)
    if chunk == b"VP8X":
        if len(head) < 30:
            return None
        width = int.from_bytes(head[24:27], "little") + 1
        height = int.from_bytes(head[27:30], "little") + 1
        return (width, height)
    return None


def image_dimensions(path: Path) -> tuple[int, int] | None:
    try:
        file_size = path.stat().st_size
        with path.open("rb") as handle:
            head = handle.read(32)
            if len(head) >= 24 and head[:8] == b"\x89PNG\r\n\x1a\n" and head[12:16] == b"IHDR":
                width, height = struct.unpack(">II", head[16:24])
                return (width, height) if width > 0 and height > 0 else None
            if len(head) >= 10 and head[:6] in {b"GIF87a", b"GIF89a"}:
                width, height = struct.unpack("<HH", head[6:10])
                return (width, height) if width > 0 and height > 0 else None
            if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
                return _parse_webp_dimensions(head)
            if len(head) < 2 or head[:2] != b"\xff\xd8":
                return None
            handle.seek(2)
            while handle.tell() < file_size:
                marker_start = handle.read(1)
                if not marker_start:
                    return None
                if marker_start != b"\xff":
                    continue
                marker_byte = handle.read(1)
                while marker_byte == b"\xff":
                    marker_byte = handle.read(1)
                if not marker_byte:
                    return None
                code = marker_byte[0]
                if code in STANDALONE_JPEG_MARKERS:
                    continue
                if code in {0xD9, 0xDA}:
                    return None
                length_raw = handle.read(2)
                if len(length_raw) != 2:
                    return None
                length = struct.unpack(">H", length_raw)[0]
                if length < 2:
                    return None
                if code in SOF_JPEG_MARKERS:
                    if length < 7:
                        return None
                    body = handle.read(5)
                    if len(body) != 5:
                        return None
                    height, width = struct.unpack(">HH", body[1:5])
                    return (width, height) if width > 0 and height > 0 else None
                skip = length - 2
                if handle.tell() + skip > file_size:
                    return None
                handle.seek(skip, os.SEEK_CUR)
            return None
    except (OSError, struct.error):
        return None


def run_command_check(
    project: Path,
    check: dict[str, Any],
    *,
    pass_env: Iterable[str] = (),
) -> dict[str, Any]:
    project = project.resolve()
    name = redact(str(check.get("name") or "unnamed command"))
    argv = check.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
        return {"name": name, "passed": False, "error": "argv must be a non-empty string list"}
    public_argv = [redact(arg) for arg in argv]
    cwd = safe_project_path(project, str(check.get("cwd") or "."))
    timeout = max(1, min(int(check.get("timeout", 120)), 1800))
    env = build_subprocess_env(pass_env=pass_env)
    started = time.monotonic()
    try:
        result = subprocess.run(
            argv,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
        return {
            "name": name,
            "argv": public_argv,
            "cwd": str(cwd.relative_to(project)),
            "passed": result.returncode == 0,
            "exit_code": result.returncode,
            "duration_seconds": round(time.monotonic() - started, 3),
            "stdout_tail": redact(result.stdout),
            "stderr_tail": redact(result.stderr),
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "name": name,
            "argv": public_argv,
            "cwd": str(cwd.relative_to(project)),
            "passed": False,
            "exit_code": None,
            "error": f"timed out after {timeout}s",
            "duration_seconds": round(time.monotonic() - started, 3),
            "stdout_tail": redact(exc.stdout or ""),
            "stderr_tail": redact(exc.stderr or ""),
        }
    except OSError as exc:
        return {
            "name": name,
            "argv": public_argv,
            "cwd": str(cwd.relative_to(project)),
            "passed": False,
            "exit_code": None,
            "error": redact(str(exc)),
            "duration_seconds": round(time.monotonic() - started, 3),
            "stdout_tail": "",
            "stderr_tail": "",
        }


def check_artifact(
    project: Path, check: dict[str, Any], *, patterns: list[str] | None = None
) -> dict[str, Any]:
    name = str(check.get("name") or check.get("path") or "unnamed artifact")
    relative = str(check.get("path") or "")
    result: dict[str, Any] = {"name": name, "path": relative, "passed": False, "problems": []}
    if not relative:
        result["problems"].append("path is required")
        return result
    protected = merge_sensitive_patterns(patterns or [])
    if path_is_sensitive(relative, protected):
        result["problems"].append("sensitive artifact content must not be read")
        return result
    try:
        path = safe_project_path(project, relative)
    except AgentProofError as exc:
        result["problems"].append(str(exc))
        return result
    if path_is_sensitive(path.relative_to(project.resolve()).as_posix(), protected):
        result["problems"].append("sensitive artifact content must not be read")
        return result
    if not path.is_file():
        result["problems"].append("file does not exist")
        return result
    stat = path.stat()
    result["bytes"] = stat.st_size
    min_bytes = int(check.get("min_bytes", 1))
    if stat.st_size < min_bytes:
        result["problems"].append(f"file is smaller than {min_bytes} bytes")
    expected_sha = check.get("sha256")
    if expected_sha:
        actual_sha = sha256_file(path)
        result["sha256"] = actual_sha
        if actual_sha != expected_sha:
            result["problems"].append("SHA-256 mismatch")
    image_rules = check.get("image")
    if isinstance(image_rules, dict):
        dims = image_dimensions(path)
        result["image_dimensions"] = list(dims) if dims else None
        if not dims:
            result["problems"].append("unsupported or invalid image header")
        else:
            width, height = dims
            if width < int(image_rules.get("min_width", 1)):
                result["problems"].append("image width below minimum")
            if height < int(image_rules.get("min_height", 1)):
                result["problems"].append("image height below minimum")
    result["passed"] = not result["problems"]
    return result


def load_config(path: Path, *, allow_empty_checks: bool = False) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AgentProofError(f"invalid config: {exc}") from exc
    if not isinstance(data, dict):
        raise AgentProofError("config must be a JSON object")
    unknown_top = sorted(set(data.keys()) - ALLOWED_CONFIG_KEYS)
    if unknown_top:
        raise AgentProofError(f"unknown top-level config keys: {', '.join(unknown_top)}")
    if not isinstance(data.get("commands", []), list) or not isinstance(data.get("artifacts", []), list):
        raise AgentProofError("commands and artifacts must be arrays")
    for field in ("commands", "artifacts"):
        if not all(isinstance(check, dict) for check in data.get(field, [])):
            raise AgentProofError(f"{field} entries must be JSON objects")
    for check in data.get("commands", []):
        unknown_cmd = sorted(set(check.keys()) - ALLOWED_COMMAND_KEYS)
        if unknown_cmd:
            raise AgentProofError(f"unknown command check keys: {', '.join(unknown_cmd)}")
        argv = check.get("argv")
        if (
            not isinstance(argv, list)
            or not argv
            or not all(isinstance(x, str) and "\x00" not in x for x in argv)
            or not argv[0]
        ):
            raise AgentProofError("command argv must be a non-empty string list without NUL bytes")
        cwd = check.get("cwd", ".")
        if not isinstance(cwd, str) or not cwd or "\x00" in cwd:
            raise AgentProofError("command cwd must be a non-empty path string without NUL bytes")
        timeout = check.get("timeout", 120)
        if type(timeout) is not int or timeout < 1:
            raise AgentProofError("command timeout must be a positive integer")
    for check in data.get("artifacts", []):
        unknown_art = sorted(set(check.keys()) - ALLOWED_ARTIFACT_KEYS)
        if unknown_art:
            raise AgentProofError(f"unknown artifact check keys: {', '.join(unknown_art)}")
        relative = check.get("path")
        if not isinstance(relative, str) or not relative or "\x00" in relative:
            raise AgentProofError("artifact path must be a non-empty path string without NUL bytes")
        minimum = check.get("min_bytes", 1)
        if type(minimum) is not int or minimum < 0:
            raise AgentProofError("artifact min_bytes must be a non-negative integer")
        expected_sha = check.get("sha256")
        if expected_sha is not None and (
            not isinstance(expected_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha)
        ):
            raise AgentProofError("artifact sha256 must be a lowercase SHA-256 digest")
        if "image" in check:
            image = check["image"]
            if not isinstance(image, dict):
                raise AgentProofError("artifact image rules must be an object")
            unknown_img = sorted(set(image.keys()) - ALLOWED_IMAGE_KEYS)
            if unknown_img:
                raise AgentProofError(f"unknown artifact image keys: {', '.join(unknown_img)}")
            for field in ("min_width", "min_height"):
                value = image.get(field, 1)
                if type(value) is not int or value < 1:
                    raise AgentProofError(f"artifact {field} must be a positive integer")
    merge_sensitive_patterns(data.get("sensitive_patterns", []))
    if not allow_empty_checks and not data.get("commands") and not data.get("artifacts"):
        raise AgentProofError(
            "config must define at least one command or artifact check (or pass --allow-empty-checks)"
        )
    return data


def _render_capped_path_list(items: list[str], *, label: str, cap: int = 20) -> str:
    if not items:
        return f'<p class="muted">None</p>'
    visible = "".join(f"<li><code>{html.escape(item)}</code></li>" for item in items[:cap])
    body = f'<ul class="path-list">{visible}</ul>'
    if len(items) > cap:
        rest = "".join(f"<li><code>{html.escape(item)}</code></li>" for item in items[cap:])
        body += (
            f'<details class="expandable"><summary>Show {len(items) - cap} more {html.escape(label)} '
            f'({len(items)} total)</summary><ul class="path-list">{rest}</ul></details>'
        )
    return body


def render_html_report(report: dict[str, Any]) -> str:
    def badge(passed: bool) -> str:
        label = "PASS" if passed else "FAIL"
        return f'<span class="badge {label.lower()}">{label}</span>'

    diff = report["changes"]
    project_label = report.get("project_label") or Path(str(report.get("project", "project"))).name
    baseline_raw = str(report.get("baseline", ""))
    baseline_label = (
        f"{Path(baseline_raw).parent.name}/{Path(baseline_raw).name}"
        if baseline_raw and Path(baseline_raw).parent.name
        else (Path(baseline_raw).name or "baseline")
    )

    command_rows_list: list[str] = []
    for cmd in report["commands"]:
        cmd_name = html.escape(redact(str(cmd.get("name", "unnamed command"))))
        cmd_argv = html.escape(redact(" ".join(cmd.get("argv", []))))
        duration = html.escape(str(cmd.get("duration_seconds", "")))
        exit_code = cmd.get("exit_code")
        exit_label = "n/a" if exit_code is None else str(exit_code)
        err_text = redact(str(cmd.get("error") or ""))
        stdout_text = redact(str(cmd.get("stdout_tail") or ""))
        stderr_text = redact(str(cmd.get("stderr_tail") or ""))
        open_attr = "" if cmd.get("passed") else " open"

        detail_parts = [
            f"<div class=\"diag-meta\"><strong>Exit code:</strong> <code>{html.escape(exit_label)}</code>"
            + (
                f" · <strong>Error:</strong> <code class=\"err-text\">{html.escape(err_text)}</code>"
                if err_text
                else ""
            )
            + "</div>"
        ]
        if stdout_text:
            detail_parts.append(
                f"<div class=\"diag-block\"><div class=\"diag-label\">stdout (redacted tail)</div>"
                f"<pre>{html.escape(stdout_text)}</pre></div>"
            )
        if stderr_text:
            detail_parts.append(
                f"<div class=\"diag-block\"><div class=\"diag-label\">stderr (redacted tail)</div>"
                f"<pre class=\"stderr-pre\">{html.escape(stderr_text)}</pre></div>"
            )
        if not stdout_text and not stderr_text and not err_text:
            detail_parts.append('<p class="muted diag-empty">No stdout/stderr output captured.</p>')

        diag_html = (
            f'<details class="cmd-details"{open_attr}>'
            f"<summary>Diagnostics (exit {html.escape(exit_label)})</summary>"
            f"{''.join(detail_parts)}</details>"
        )
        command_rows_list.append(
            f"<tr>"
            f"<td><strong>{cmd_name}</strong>{diag_html}</td>"
            f"<td>{badge(bool(cmd.get('passed')))}</td>"
            f"<td><code class=\"cmd-argv\">{cmd_argv}</code></td>"
            f"<td class=\"num\">{duration}s</td>"
            f"</tr>"
        )
    command_rows = (
        "".join(command_rows_list)
        or '<tr><td colspan="4" class="muted">No command checks configured.</td></tr>'
    )

    artifact_rows = (
        "".join(
            f"<tr>"
            f"<td><strong>{html.escape(str(item.get('name', '')))}</strong></td>"
            f"<td>{badge(bool(item.get('passed')))}</td>"
            f"<td><code>{html.escape(str(item.get('path', '')))}</code></td>"
            f"<td>{html.escape('; '.join(item.get('problems', [])) or 'OK')}</td>"
            f"</tr>"
            for item in report["artifacts"]
        )
        or '<tr><td colspan="4" class="muted">No artifact checks configured.</td></tr>'
    )

    sensitive_changes: list[str] = list(report.get("sensitive_changes", []))
    if sensitive_changes:
        sensitive_section = (
            f'<div class="alert-box" role="alert">'
            f"<p><strong>{len(sensitive_changes)} sensitive path change(s) detected</strong> "
            f"(verification fails closed whenever sensitive metadata changes):</p>"
            f"{_render_capped_path_list(sensitive_changes, label='sensitive paths', cap=20)}"
            f"</div>"
        )
    else:
        sensitive_section = (
            '<p class="ok-note"><strong>0</strong> sensitive path changes detected. '
            "Sensitive files remain metadata-only.</p>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" href="data:,">
<title>AgentProof Report · {html.escape(report['verdict'])}</title>
<style>
:root{{
  --bg:#090e17;--panel:#111a2b;--panel-alt:#162238;--line:#263854;
  --text:#e6edf7;--muted:#9bb0c9;--ok:#34d399;--ok-bg:#12382c;
  --bad:#fb7185;--bad-bg:#471d29;--accent:#38bdf8;--code-bg:#0a1220;
}}
*{{box-sizing:border-box}}
html{{overflow-x:clip}}
body{{
  margin:0;background:var(--bg);color:var(--text);
  font:15px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  overflow-wrap:anywhere;
}}
main{{max-width:1080px;margin:0 auto;padding:36px 20px 56px}}
.eyebrow{{font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:var(--accent);margin:0 0 8px;font-weight:700}}
h1{{font-size:clamp(24px,4vw,38px);line-height:1.35;margin:0 0 10px;display:flex;flex-wrap:wrap;align-items:center;gap:12px}}
h2{{font-size:20px;line-height:1.4;margin:32px 0 12px}}
h3{{font-size:15px;line-height:1.45;margin:0 0 8px;color:var(--muted)}}
p{{margin:0 0 10px}}
.muted{{color:var(--muted)}}
.meta-line{{color:var(--muted);font-size:13px;display:flex;flex-wrap:wrap;gap:8px 16px;margin-bottom:24px}}
.grid{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;min-width:0}}
.metric{{font-size:28px;line-height:1.35;font-weight:800;font-variant-numeric:tabular-nums}}
.badge{{display:inline-flex;align-items:center;font-size:12px;letter-spacing:.06em;font-weight:800;border-radius:999px;padding:4px 10px;line-height:1.4;white-space:nowrap}}
.badge.pass{{background:var(--ok-bg);color:var(--ok);border:1px solid #1f604b}}
.badge.fail{{background:var(--bad-bg);color:var(--bad);border:1px solid #7f2b40}}
.table-wrap{{width:100%;max-width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch;background:var(--panel);border:1px solid var(--line);border-radius:12px}}
table{{width:100%;border-collapse:collapse;min-width:680px}}
th,td{{text-align:left;padding:12px 14px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:break-word}}
tbody tr:last-child td{{border-bottom:none}}
th{{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em;background:var(--panel-alt);white-space:nowrap;overflow-wrap:normal}}
td.num,th.num{{white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums}}
code{{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:13px;color:var(--accent);background:var(--code-bg);padding:2px 6px;border-radius:6px;overflow-wrap:anywhere}}
.cmd-argv{{display:inline-block;max-width:100%}}
.cmd-details,.expandable{{margin-top:8px}}
.cmd-details summary,.expandable summary{{cursor:pointer;color:var(--muted);font-size:13px;padding:4px 0;user-select:none}}
.cmd-details summary:hover,.expandable summary:hover{{color:var(--text)}}
.diag-meta{{font-size:13px;margin:8px 0;color:var(--muted)}}
.err-text{{color:var(--bad)}}
.diag-block{{margin-top:8px}}
.diag-label{{font-size:12px;color:var(--muted);margin-bottom:4px;font-weight:600}}
pre{{margin:0;padding:10px 12px;background:var(--code-bg);border:1px solid var(--line);border-radius:8px;font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;overflow-x:auto;white-space:pre-wrap;overflow-wrap:anywhere;max-height:280px}}
.stderr-pre{{border-color:#7f2b40}}
.diag-empty{{font-size:13px;margin:6px 0 0}}
.alert-box{{background:var(--bad-bg);border:1px solid #7f2b40;border-radius:10px;padding:14px;margin-bottom:16px}}
.ok-note{{background:var(--ok-bg);border:1px solid #1f604b;border-radius:10px;padding:12px 14px;margin-bottom:16px;color:var(--ok)}}
.diff-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr));gap:12px}}
.path-list{{margin:6px 0 0;padding-left:18px;display:flex;flex-direction:column;gap:4px}}
.footer{{margin-top:32px;padding-top:16px;border-top:1px solid var(--line);font-size:13px;color:var(--muted)}}
:focus-visible{{outline:2px solid var(--accent);outline-offset:2px;border-radius:4px}}
@media (max-width:720px){{
  main{{padding:24px 14px 40px}}
  .grid{{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}}
  .card{{padding:12px}}
  .metric{{font-size:24px}}
  table{{min-width:680px;font-size:13px}}
  th,td{{padding:10px}}
}}
@media (prefers-reduced-motion: reduce){{
  *,*::before,*::after{{animation-duration:.01ms !important;animation-iteration-count:1 !important;transition-duration:.01ms !important;scroll-behavior:auto !important}}
}}
@media print{{
  :root{{--bg:#ffffff;--panel:#ffffff;--panel-alt:#f3f4f6;--line:#cbd5e1;--text:#0f172a;--muted:#475569;--ok:#065f46;--ok-bg:#ecfdf5;--bad:#991b1b;--bad-bg:#fef2f2;--accent:#0369a1;--code-bg:#f8fafc}}
  body{{background:#ffffff;color:#0f172a}}
  main{{padding:0;max-width:none}}
  .table-wrap{{overflow:visible;border:1px solid #cbd5e1}}
  table{{min-width:0}}
  pre{{max-height:none;border:1px solid #cbd5e1}}
}}
</style>
</head>
<body>
<main>
  <p class="eyebrow">AgentProof · Local Delivery Verification Evidence</p>
  <h1>{badge(bool(report['passed']))} <span>Verification Report</span></h1>
  <div class="meta-line">
    <span><strong>Project:</strong> {html.escape(project_label)}</span>
    <span><strong>Baseline:</strong> {html.escape(baseline_label)}</span>
    <span><strong>Generated:</strong> {html.escape(str(report['generated_at']))}</span>
    <span><strong>Version:</strong> {html.escape(str(report.get('agentproof_version', VERSION)))}</span>
  </div>

  <section aria-label="Summary metrics" class="grid">
    <div class="card"><div class="metric">{len(diff['added'])}</div><div class="muted">Added files</div></div>
    <div class="card"><div class="metric">{len(diff['modified'])}</div><div class="muted">Modified files</div></div>
    <div class="card"><div class="metric">{len(diff['deleted'])}</div><div class="muted">Deleted files</div></div>
    <div class="card"><div class="metric">{int(report['rollback']['restorable_files'])}</div><div class="muted">Restorable backups</div></div>
  </section>

  <section aria-labelledby="commands-heading">
    <h2 id="commands-heading">Command Checks</h2>
    <div class="table-wrap" role="region" aria-label="Command checks" tabindex="0">
      <table>
        <thead>
          <tr><th>Check &amp; Diagnostics</th><th>Status</th><th>Command</th><th class="num">Duration</th></tr>
        </thead>
        <tbody>{command_rows}</tbody>
      </table>
    </div>
  </section>

  <section aria-labelledby="artifacts-heading">
    <h2 id="artifacts-heading">Artifact Checks</h2>
    <div class="table-wrap" role="region" aria-label="Artifact checks" tabindex="0">
      <table>
        <thead>
          <tr><th>Artifact</th><th>Status</th><th>Path</th><th>Notes</th></tr>
        </thead>
        <tbody>{artifact_rows}</tbody>
      </table>
    </div>
  </section>

  <section aria-labelledby="changes-heading">
    <h2 id="changes-heading">Changes &amp; Sensitive Path Guard</h2>
    {sensitive_section}
    <div class="diff-grid">
      <div class="card">
        <h3>Added ({len(diff['added'])})</h3>
        {_render_capped_path_list(diff['added'], label='added files')}
      </div>
      <div class="card">
        <h3>Modified ({len(diff['modified'])})</h3>
        {_render_capped_path_list(diff['modified'], label='modified files')}
      </div>
      <div class="card">
        <h3>Deleted ({len(diff['deleted'])})</h3>
        {_render_capped_path_list(diff['deleted'], label='deleted files')}
      </div>
    </div>
  </section>

  <footer class="footer">
    AgentProof runs 100% locally and never uploads project contents. Sensitive paths are tracked as metadata-only;
    rollback requires explicit <code>--yes</code> and never deletes newly added files.
  </footer>
</main>
</body>
</html>"""


def verify_project(
    project: Path,
    baseline_path: Path,
    config_path: Path,
    output_dir: Path,
    *,
    sensitive_patterns: list[str] | None = None,
    excludes: Iterable[str] | None = None,
    pass_env: Iterable[str] = (),
    allow_empty_checks: bool = False,
    redact_paths: bool = False,
) -> dict[str, Any]:
    project = project.resolve()
    if not project.is_dir():
        raise AgentProofError(f"project directory does not exist: {project}")
    manifest_path, manifest = load_manifest(baseline_path)
    config = load_config(config_path, allow_empty_checks=allow_empty_checks)
    patterns = merge_sensitive_patterns(
        manifest.get("sensitive_patterns", []),
        config.get("sensitive_patterns", []),
        sensitive_patterns or [],
    )
    effective_excludes = merge_excludes(manifest.get("excludes", []), list(excludes or []))
    limits = manifest.get("limits") or {}
    command_results = [
        run_command_check(project, x, pass_env=pass_env) for x in config.get("commands", [])
    ]
    artifact_results = [
        check_artifact(project, x, patterns=patterns) for x in config.get("artifacts", [])
    ]
    # Commands may create, modify or delete sensitive files. Inspect their final state.
    current = scan_project(
        project,
        sensitive_patterns=patterns,
        excludes=effective_excludes,
        max_hash_bytes=int(limits.get("max_hash_bytes", 20 * 1024 * 1024)),
        redact_paths=bool(manifest.get("paths_redacted")),
    )
    changes = compare_entries(manifest["entries"], current)
    sensitive_changes = sorted(
        rel
        for rel in changes["added"] + changes["modified"] + changes["deleted"]
        if path_is_sensitive(rel, patterns)
    )
    commands_pass = all(x["passed"] for x in command_results)
    artifacts_pass = all(x["passed"] for x in artifact_results)
    passed = commands_pass and artifacts_pass and not sensitive_changes

    if redact_paths:
        baseline_dir = manifest_path.parent
        for cmd in command_results:
            cmd["name"] = redact_host_paths(str(cmd.get("name", "")), project=project, baseline_dir=baseline_dir)
            cmd["argv"] = [
                redact_host_paths(str(arg), project=project, baseline_dir=baseline_dir)
                for arg in cmd.get("argv", [])
            ]
            for field in ("error", "stdout_tail", "stderr_tail"):
                if field in cmd and isinstance(cmd[field], str):
                    cmd[field] = redact_host_paths(cmd[field], project=project, baseline_dir=baseline_dir)
        for art in artifact_results:
            raw_path = str(art.get("path", ""))
            redacted_path = redact_host_paths(raw_path, project=project, baseline_dir=baseline_dir)
            if redacted_path and Path(redacted_path).is_absolute():
                leaf = Path(redacted_path).name or "path"
                redacted_path = f"<redacted-path>/{leaf}"
            art["path"] = redacted_path
            raw_name = str(art.get("name", ""))
            redacted_name = redact_host_paths(raw_name, project=project, baseline_dir=baseline_dir)
            if raw_path and raw_path != redacted_path and Path(raw_path).is_absolute():
                redacted_name = redacted_name.replace(raw_path, redacted_path)
            art["name"] = redacted_name
            redacted_problems: list[str] = []
            for problem in art.get("problems", []):
                redacted_prob = redact_host_paths(str(problem), project=project, baseline_dir=baseline_dir)
                if raw_path and raw_path != redacted_path and Path(raw_path).is_absolute():
                    redacted_prob = redacted_prob.replace(raw_path, redacted_path)
                redacted_problems.append(redacted_prob)
            art["problems"] = redacted_problems

    report = {
        "schema_version": 1,
        "agentproof_version": VERSION,
        "generated_at": utc_now(),
        "project": project.name if redact_paths else str(project),
        "project_label": project.name,
        "baseline": (
            f"{manifest_path.parent.name}/{manifest_path.name}" if redact_paths else str(manifest_path)
        ),
        "paths_redacted": redact_paths,
        "passed": passed,
        "verdict": "PASS" if passed else "FAIL",
        "changes": changes,
        "sensitive_changes": sensitive_changes,
        "commands": command_results,
        "artifacts": artifact_results,
        "rollback": {
            "restorable_files": sum(bool(x.get("backup")) for x in manifest["entries"].values()),
            "added_files_are_never_auto_deleted": True,
            "sensitive_files_are_not_copied": True,
        },
    }
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    write_report_file(output_dir / "report.json", json.dumps(report, ensure_ascii=False, indent=2))
    write_report_file(output_dir / "report.html", render_html_report(report))
    return report


def write_report_file(target: Path, content: str) -> None:
    """Replace the report entry without following pre-existing symlinks/hardlinks."""
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=".agentproof-report-",
            delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(content)
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def restore_file_path(root: Path, relative: str) -> Path:
    """Reject symlinks rather than silently restoring their resolved targets."""
    current = root
    for part in Path(relative).parts:
        current = current / part
        if current.is_symlink():
            raise AgentProofError(f"restore path contains a symlink: {relative}")
    target = safe_project_path(root, relative)
    if target.exists() and not target.is_file():
        raise AgentProofError(f"restore path is not a regular file: {relative}")
    return target


def restore_snapshot(
    project: Path,
    baseline_path: Path,
    *,
    selected: list[str] | None = None,
    yes: bool = False,
    redact_paths: bool = False,
) -> dict[str, Any]:
    project = project.resolve()
    manifest_path, manifest = load_manifest(baseline_path)
    snapshot_dir = manifest_path.parent
    patterns = merge_sensitive_patterns(manifest.get("sensitive_patterns", []))
    wanted = set(manifest["entries"] if selected is None else selected)
    if wanted - manifest["entries"].keys():
        raise AgentProofError("selected path is not present in the snapshot")
    plan: list[dict[str, Any]] = []
    validated: list[tuple[Path, Path, str]] = []
    for rel, entry in sorted(manifest["entries"].items()):
        if rel not in wanted:
            continue
        if entry.get("sensitive") or path_is_sensitive(rel, patterns):
            plan.append({"path": rel, "action": "skip", "reason": "sensitive content was not copied"})
            continue
        backup = entry.get("backup")
        if not backup:
            plan.append({"path": rel, "action": "skip", "reason": "no content backup"})
            continue
        if entry.get("type") != "file" or backup != f"files/{rel}":
            raise AgentProofError(f"invalid backup path or type: {rel}")
        expected_sha = entry.get("sha256")
        if not isinstance(expected_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            raise AgentProofError(f"missing or invalid backup SHA-256: {rel}")
        source = restore_file_path(snapshot_dir, backup)
        target = restore_file_path(project, rel)
        try:
            if not source.is_file() or source.stat().st_size != entry.get("size"):
                raise AgentProofError(f"backup missing or size mismatch: {rel}")
            if sha256_file(source) != expected_sha:
                raise AgentProofError(f"backup SHA-256 mismatch: {rel}")
        except OSError as exc:
            raise AgentProofError(f"cannot validate backup: {rel}") from exc
        action = "restore" if target.exists() else "recreate"
        plan.append({"path": rel, "action": action})
        validated.append((source, target, expected_sha))
    # Validate the whole selection before the first write, including preview.
    if yes:
        for source, target, expected_sha in validated:
            temporary: Path | None = None
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                with tempfile.NamedTemporaryFile(
                    prefix=".agentproof-", dir=target.parent, delete=False
                ) as handle:
                    temporary = Path(handle.name)
                shutil.copy2(source, temporary)
                if sha256_file(temporary) != expected_sha:
                    raise AgentProofError("backup changed during restore")
                # Replace the directory entry, never write through a hardlink.
                os.replace(temporary, target)
            except OSError as exc:
                raise AgentProofError(f"cannot restore file: {target.relative_to(project)}") from exc
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
    return {
        "mode": "applied" if yes else "preview",
        "project": project.name if redact_paths else str(project),
        "baseline": (
            f"{manifest_path.parent.name}/{manifest_path.name}" if redact_paths else str(manifest_path)
        ),
        "plan": plan,
        "note": "Files added after the snapshot are never deleted automatically.",
    }


def default_snapshot_dir(project: Path) -> Path:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    suffix = secrets.token_hex(3)
    return project / ".agentproof" / "snapshots" / f"{stamp}-{suffix}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Local evidence and rollback guard for AI-assisted delivery"
    )
    parser.add_argument("--version", action="version", version=f"AgentProof {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    snapshot = sub.add_parser("snapshot", help="capture a metadata baseline and bounded rollback copy")
    snapshot.add_argument("--project", type=Path, default=Path.cwd())
    snapshot.add_argument("--output", type=Path)
    snapshot.add_argument("--max-hash-mb", type=int, default=20)
    snapshot.add_argument("--max-copy-mb", type=int, default=5)
    snapshot.add_argument(
        "--sensitive-pattern",
        action="append",
        dest="sensitive_patterns",
        default=[],
        help="extra glob pattern treated as metadata-only sensitive path (repeatable)",
    )
    snapshot.add_argument(
        "--exclude",
        action="append",
        dest="excludes",
        default=[],
        help="extra directory name to exclude while scanning (repeatable)",
    )
    snapshot.add_argument(
        "--redact-paths",
        action="store_true",
        help="store portable project labels instead of host absolute paths in manifest.json",
    )

    verify = sub.add_parser("verify", help="compare a baseline, run checks, and render evidence")
    verify.add_argument("--project", type=Path, default=Path.cwd())
    verify.add_argument("--baseline", type=Path, required=True)
    verify.add_argument("--config", type=Path, required=True)
    verify.add_argument("--output-dir", type=Path, required=True)
    verify.add_argument(
        "--sensitive-pattern",
        action="append",
        dest="sensitive_patterns",
        default=[],
        help="extra glob pattern treated as metadata-only sensitive path (repeatable)",
    )
    verify.add_argument(
        "--exclude",
        action="append",
        dest="excludes",
        default=[],
        help="extra directory name to exclude while scanning (repeatable)",
    )
    verify.add_argument(
        "--pass-env",
        action="append",
        dest="pass_env",
        default=[],
        help="explicitly forward a scrubbed environment variable to verification commands (repeatable)",
    )
    verify.add_argument(
        "--allow-empty-checks",
        action="store_true",
        help="allow verification configs with zero command and zero artifact checks",
    )
    verify.add_argument(
        "--redact-paths",
        action="store_true",
        help="redact host absolute paths in report.json and report.html for safe sharing",
    )

    restore = sub.add_parser("restore", help="preview or apply bounded restoration from a snapshot")
    restore.add_argument("--project", type=Path, default=Path.cwd())
    restore.add_argument("--baseline", type=Path, required=True)
    restore.add_argument("--path", action="append", dest="paths")
    restore.add_argument(
        "--yes",
        action="store_true",
        help="apply the restore plan; omission is preview-only",
    )
    restore.add_argument(
        "--redact-paths",
        action="store_true",
        help="emit portable project/baseline labels instead of host absolute paths",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "snapshot":
            if args.max_hash_mb < 0 or args.max_copy_mb < 0:
                raise AgentProofError("--max-hash-mb and --max-copy-mb must be non-negative")
            output = args.output or default_snapshot_dir(args.project.resolve())
            manifest = snapshot_project(
                args.project,
                output,
                max_hash_bytes=args.max_hash_mb * 1024 * 1024,
                max_copy_bytes=args.max_copy_mb * 1024 * 1024,
                sensitive_patterns=args.sensitive_patterns,
                excludes=args.excludes,
                redact_paths=args.redact_paths,
            )
            data = json.loads(manifest.read_text(encoding="utf-8"))
            manifest_label = (
                f"{manifest.parent.name}/{manifest.name}" if args.redact_paths else str(manifest)
            )
            print(
                json.dumps(
                    {"ok": True, "manifest": manifest_label, "summary": data["summary"]},
                    ensure_ascii=False,
                )
            )
            return 0
        if args.command == "verify":
            report = verify_project(
                args.project,
                args.baseline,
                args.config,
                args.output_dir,
                sensitive_patterns=args.sensitive_patterns,
                excludes=args.excludes,
                pass_env=args.pass_env,
                allow_empty_checks=args.allow_empty_checks,
                redact_paths=args.redact_paths,
            )
            report_dir_label = (
                args.output_dir.resolve().name
                if args.redact_paths
                else str(args.output_dir.resolve())
            )
            print(
                json.dumps(
                    {
                        "ok": report["passed"],
                        "verdict": report["verdict"],
                        "report_dir": report_dir_label,
                    },
                    ensure_ascii=False,
                )
            )
            return 0 if report["passed"] else 2
        result = restore_snapshot(
            args.project,
            args.baseline,
            selected=args.paths,
            yes=args.yes,
            redact_paths=args.redact_paths,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except AgentProofError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
