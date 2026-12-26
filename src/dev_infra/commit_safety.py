"""Config-driven commit and repository safety scanner (secrets, emails, binaries, paths)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from typing import Any, Optional, Sequence

from dev_infra.config import ProjectConfig, load_project_config

HOOK_MARKER = "# devkit-commit-safety-hook"

SYNTHETIC_EMAIL_SUFFIXES = (".invalid", ".example", ".local")
SYNTHETIC_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
ALLOWED_LOCAL_USERS = frozenset({"example", "synthetic", "testuser", "user"})
ALLOWED_GITHUB_BOT_EMAILS = frozenset({"41898282+github-actions[bot]@users.noreply.github.com"})
ALLOWED_ENV_FILENAMES = frozenset({".env.example", ".env.sample", ".env.template"})

PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----")
CLOUD_TOKEN_RE = re.compile(
    "|".join(
        (
            r"ghp_[A-Za-z0-9]{20,256}",
            r"github_pat_[A-Za-z0-9_]{20,256}",
            r"sk-proj-[A-Za-z0-9_-]{20,256}",
            r"sk-ant-[A-Za-z0-9_-]{20,256}",
            r"AIza[0-9A-Za-z_-]{20,256}",
            r"ya29\.[0-9A-Za-z_-]{20,256}",
            r"xox[baprs]-[0-9A-Za-z-]{10,256}",
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            r"\b\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])",
            r"\bsk-(?:live|test)-[A-Za-z0-9]{16,}\b",
        )
    )
)
TUNNEL_HOST_RE = re.compile(r"\b([a-z0-9][a-z0-9-]{2,62}\.trycloudflare\.com)\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")


@dataclass(frozen=True)
class Finding:
    path: str
    rule: str
    detail: str


def _run_git(repo: Path, args: Sequence[str], *, text: bool = False) -> bytes | str:
    result = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=text,
    )
    return result.stdout


def _git_null_list(repo: Path, args: Sequence[str]) -> list[str]:
    raw = _run_git(repo, args, text=False)
    assert isinstance(raw, bytes)
    return [item for item in raw.decode("utf-8", errors="surrogateescape").split("\0") if item]


def _normalize_relpath(repo: Path, candidate: str) -> str:
    p = PurePosixPath(candidate.replace("\\", "/"))
    if not p.parts or p.is_absolute() or any(part in ("", ".", "..") for part in p.parts):
        resolved_repo = repo.resolve()
        raw_path = Path(candidate)
        full = raw_path.resolve() if raw_path.is_absolute() else (resolved_repo / raw_path).resolve()
        return full.relative_to(resolved_repo).as_posix()
    return p.as_posix()


def _is_synthetic_email(email: str) -> bool:
    low = email.lower()
    if low in ALLOWED_GITHUB_BOT_EMAILS:
        return True
    if low.endswith("@users.noreply.github.com"):
        return True
    _, _, domain = low.partition("@")
    if domain in SYNTHETIC_EMAIL_DOMAINS:
        return True
    return any(domain.endswith(suffix) for suffix in SYNTHETIC_EMAIL_SUFFIXES)


def _path_allowed(relpath: str, cfg: ProjectConfig) -> bool:
    cs = cfg.commit_safety
    if cs.allowed_top_level_paths is None and cs.allowed_root_files is None:
        return True
    parts = PurePosixPath(relpath).parts
    if not parts:
        return False
    if len(parts) == 1:
        if cs.allowed_root_files is not None:
            return parts[0] in cs.allowed_root_files
        return True
    if cs.allowed_top_level_paths is not None:
        return parts[0] in cs.allowed_top_level_paths
    return True


def _private_path_regexes(cfg: ProjectConfig) -> list[re.Pattern[str]]:
    if not cfg.commit_safety.private_path_markers:
        return []
    patterns: list[re.Pattern[str]] = []
    markers = set(cfg.commit_safety.private_path_markers)
    if cfg.project:
        markers.add(cfg.project)
    for marker in sorted(markers):
        if not marker:
            continue
        escaped = re.escape(marker)
        patterns.append(re.compile(rf"/Users/([A-Za-z0-9._-]{{1,64}})/Projects/{escaped}(?:/|\b)"))
        patterns.append(re.compile(rf"/Users/([A-Za-z0-9._-]{{1,64}})/Data/{escaped}(?:/|\b)"))
        patterns.append(re.compile(rf"/Users/([A-Za-z0-9._-]{{1,64}})/Worktrees/{escaped}(?:/|\b)"))
        patterns.append(re.compile(rf"/Users/([A-Za-z0-9._-]{{1,64}})/Services/{escaped}(?:/|\b)"))

    # Derive an explicit regex directly from paths.data_root (supports custom split layouts).
    data_root_parts = cfg.paths.data_root.parts
    if len(data_root_parts) >= 4 and data_root_parts[0] == "/" and data_root_parts[1] == "Users":
        rel_after_user = "/".join(data_root_parts[3:])
        if rel_after_user:
            escaped_rel = re.escape(rel_after_user)
            patterns.append(re.compile(rf"/Users/([A-Za-z0-9._-]{{1,64}})/{escaped_rel}(?:/|\b)"))
    return patterns


def scan_content(
    relpath: str,
    data: bytes,
    *,
    cfg: Optional[ProjectConfig] = None,
    check_path_allowlist: bool = True,
) -> list[Finding]:
    """Scan a single file's bytes or text payload for privacy/security violations."""
    findings: list[Finding] = []
    max_bytes = cfg.commit_safety.max_file_bytes if cfg else 512 * 1024
    allowed_binaries = set(cfg.commit_safety.allowed_binary_paths) if cfg else set()

    if check_path_allowlist and cfg is not None and relpath != "<content>":
        if not _path_allowed(relpath, cfg):
            findings.append(Finding(relpath, "path_allowlist", "Path is outside configured top-level allowlist"))

    if relpath != "<content>":
        filename = PurePosixPath(relpath).name
        filename_low = filename.lower()
        if (filename_low == ".env" or filename_low.startswith(".env.")) and filename_low not in ALLOWED_ENV_FILENAMES:
            findings.append(Finding(relpath, "env_file", f"Detected environment file ({filename})"))

    if len(data) > max_bytes and relpath not in allowed_binaries:
        findings.append(
            Finding(relpath, "max_file_size", f"File size {len(data)} exceeds limit {max_bytes} bytes")
        )

    if b"\x00" in data[:8192]:
        if relpath not in allowed_binaries:
            findings.append(Finding(relpath, "binary_file", "Binary content is not in allowed_binary_paths"))
        return findings

    text = data.decode("utf-8", errors="replace")

    if PRIVATE_KEY_RE.search(text):
        findings.append(Finding(relpath, "private_key", "Detected PEM private key header"))

    if CLOUD_TOKEN_RE.search(text):
        findings.append(Finding(relpath, "cloud_token", "Detected cloud/API access token pattern"))

    for match in TUNNEL_HOST_RE.finditer(text):
        host = match.group(1).lower()
        if not host.startswith(("example-", "synthetic-", "test-")):
            findings.append(Finding(relpath, "tunnel_host", f"Detected active tunnel hostname ({host})"))

    for match in EMAIL_RE.finditer(text):
        email = match.group(0)
        if not _is_synthetic_email(email):
            findings.append(Finding(relpath, "real_email", "Detected non-synthetic email address"))
            break

    if cfg is not None:
        for pat in _private_path_regexes(cfg):
            for match in pat.finditer(text):
                user = match.group(1).lower()
                if user not in ALLOWED_LOCAL_USERS:
                    findings.append(
                        Finding(relpath, "private_data_path", "Detected host-specific private data directory path")
                    )
                    break

    return findings


def collect_targets(
    repo: Path,
    mode: str,
    explicit_paths: Optional[Sequence[str]] = None,
) -> tuple[list[tuple[str, bytes]], list[Finding]]:
    """Collect (relpath, bytes) pairs and immediate symlink/mode findings for a scan mode."""
    targets: list[tuple[str, bytes]] = []
    early_findings: list[Finding] = []
    resolved_repo = repo.resolve()

    if mode == "staged":
        staged = _git_null_list(resolved_repo, ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"])
        for rel in staged:
            ls = subprocess.run(
                ["git", "ls-files", "--stage", "--", rel],
                cwd=resolved_repo,
                check=False,
                capture_output=True,
                text=True,
            ).stdout.strip()
            if ls.startswith("120000 "):
                early_findings.append(Finding(rel, "symlink", "Staged symlinks are disallowed"))
                continue
            blob = _run_git(resolved_repo, ["show", f":{rel}"], text=False)
            assert isinstance(blob, bytes)
            targets.append((rel, blob))
    elif mode == "tracked":
        tracked = _git_null_list(resolved_repo, ["ls-files", "-z"])
        for rel in tracked:
            full = resolved_repo / rel
            if full.is_symlink():
                early_findings.append(Finding(rel, "symlink", "Tracked symlinks are disallowed"))
                continue
            if full.is_file():
                targets.append((rel, full.read_bytes()))
    elif mode == "worktree":
        paths = set(_git_null_list(resolved_repo, ["ls-files", "-z"]))
        paths.update(_git_null_list(resolved_repo, ["ls-files", "--others", "--exclude-standard", "-z"]))
        for rel in sorted(paths):
            full = resolved_repo / rel
            if full.is_symlink():
                early_findings.append(Finding(rel, "symlink", "Symlinks in worktree are disallowed"))
                continue
            if full.is_file():
                targets.append((rel, full.read_bytes()))
    elif mode == "paths":
        for raw_path in explicit_paths or ():
            rel = _normalize_relpath(resolved_repo, raw_path)
            full = resolved_repo / rel
            if full.is_symlink():
                early_findings.append(Finding(rel, "symlink", "Symlinks are disallowed"))
                continue
            if full.is_file():
                targets.append((rel, full.read_bytes()))
    else:
        raise ValueError(f"Unsupported mode: {mode}")

    return targets, early_findings


def scan_repository(
    repo: Path,
    *,
    mode: str = "staged",
    explicit_paths: Optional[Sequence[str]] = None,
    cfg: Optional[ProjectConfig] = None,
) -> list[Finding]:
    """Run commit safety checks against the requested file set in repo."""
    resolved_cfg = cfg if cfg is not None else load_project_config(repo)
    targets, findings = collect_targets(repo, mode, explicit_paths)
    for rel, data in targets:
        findings.extend(scan_content(rel, data, cfg=resolved_cfg))
    return findings


def scan_git_range(repo: Path, commit_range: str, *, cfg: Optional[ProjectConfig] = None) -> list[Finding]:
    """Scan all added/modified files in a git commit range (e.g. origin/main..HEAD)."""
    resolved_repo = repo.resolve()
    resolved_cfg = cfg if cfg is not None else load_project_config(resolved_repo)
    raw_commits = _run_git(resolved_repo, ["rev-list", commit_range], text=True)
    assert isinstance(raw_commits, str)
    commits = [line.strip() for line in raw_commits.splitlines() if line.strip()]
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for commit in commits:
        changed = _git_null_list(
            resolved_repo,
            ["diff-tree", "--no-commit-id", "--name-only", "-r", "--diff-filter=ACMR", "-z", commit],
        )
        for rel in changed:
            if (commit, rel) in seen:
                continue
            seen.add((commit, rel))
            ls_tree = _run_git(resolved_repo, ["ls-tree", commit, "--", rel], text=True)
            assert isinstance(ls_tree, str)
            if ls_tree.startswith("120000 "):
                findings.append(Finding(rel, "symlink", f"Commit {commit[:8]} introduces a symlink"))
                continue
            blob = _run_git(resolved_repo, ["show", f"{commit}:{rel}"], text=False)
            assert isinstance(blob, bytes)
            findings.extend(scan_content(rel, blob, cfg=resolved_cfg))
    return findings


def install_pre_commit_hook(repo: Path, *, devkit_cmd: str = "devkit") -> Path:
    """Install an opt-in .git/hooks/pre-commit hook invoking commit-safety."""
    git_dir_out = _run_git(repo, ["rev-parse", "--git-dir"], text=True)
    assert isinstance(git_dir_out, str)
    git_dir = Path(git_dir_out.strip())
    if not git_dir.is_absolute():
        git_dir = (repo / git_dir).resolve()
    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"
    body = f"#!/bin/sh\n{HOOK_MARKER}\nset -e\nexec {devkit_cmd} commit-safety --staged\n"
    if hook_path.exists():
        existing = hook_path.read_text(encoding="utf-8", errors="replace")
        if HOOK_MARKER not in existing:
            raise ValueError(f"Refusing to overwrite existing unmanaged pre-commit hook: {hook_path}")
    hook_path.write_text(body, encoding="utf-8")
    os.chmod(hook_path, 0o755)
    return hook_path


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Scan repository changes for secrets, private paths, and policy violations.")
    parser.add_argument("--repo", default=".", help="Repository path (default: current directory)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--staged", action="store_true", help="Scan staged files (default)")
    group.add_argument("--tracked", action="store_true", help="Scan all tracked files")
    group.add_argument("--worktree", action="store_true", help="Scan tracked and untracked files")
    group.add_argument("--paths", nargs="+", help="Scan explicit repo-relative paths")
    group.add_argument("--range", dest="commit_range", help="Scan commits in a git range (e.g. main..HEAD)")
    group.add_argument("--install-hook", action="store_true", help="Install opt-in git pre-commit hook")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if args.install_hook:
        hook_path = install_pre_commit_hook(repo)
        print(f"Installed pre-commit hook: {hook_path}")
        return 0

    if args.commit_range:
        findings = scan_git_range(repo, args.commit_range)
        mode = f"range:{args.commit_range}"
    elif args.tracked:
        findings = scan_repository(repo, mode="tracked")
        mode = "tracked"
    elif args.worktree:
        findings = scan_repository(repo, mode="worktree")
        mode = "worktree"
    elif args.paths:
        findings = scan_repository(repo, mode="paths", explicit_paths=args.paths)
        mode = "paths"
    else:
        findings = scan_repository(repo, mode="staged")
        mode = "staged"

    if args.json:
        print(
            json.dumps(
                {
                    "ok": not findings,
                    "mode": mode,
                    "findings": [f.__dict__ for f in findings],
                },
                indent=2,
            )
        )
    else:
        if not findings:
            print(f"commit-safety ({mode}): OK (0 findings)")
        else:
            for item in findings:
                print(f"FAIL [{item.rule}] {item.path}: {item.detail}", file=sys.stderr)
            print(f"commit-safety ({mode}): FAILED ({len(findings)} finding(s))", file=sys.stderr)
    return 0 if not findings else 1
