"""Fleet-wide managed workflow and GitHub label fan-out sync engine."""

from __future__ import annotations

import difflib
import json
from pathlib import Path
import re
import shlex
import subprocess
from typing import Any, Callable, Optional, Sequence

from dev_infra import auto_heal, commit_safety, init_project, land_branch, ship_pr
from dev_infra.config import ConfigError, ProjectConfig, load_project_config
from dev_infra.fs import read_private
from dev_infra.ship_pr import resolve_gh_bin

_VERIFY_CMD_RE = re.compile(r"^\s*verify_command\s*:\s*(.+?)\s*$", re.MULTILINE)
_ERROR_STATES = frozenset({"error", "commit_safety_failed", "verify_failed", "worktree_dirty"})


def extract_existing_verify_command(text: str) -> Optional[str]:
    """Extract an existing verify_command value from a tier0-ci.yml caller workflow."""
    match = _VERIFY_CMD_RE.search(text or "")
    if not match:
        return None
    raw = match.group(1).strip()
    if not raw:
        return None
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, str) and parsed.strip():
                return parsed.strip()
        except ValueError:
            return raw[1:-1].strip() or None
    if len(raw) >= 2 and raw[0] == "'" and raw[-1] == "'":
        return raw[1:-1].replace("''", "'").strip() or None
    return raw


def desired_managed_files(
    cfg: ProjectConfig,
    *,
    infra_ref: Optional[str] = None,
) -> dict[str, str]:
    """Compute desired managed workflow and PR template files for a repository."""
    eff_ref = (infra_ref or cfg.sync.infra_ref or "Rui5/dev-infra@v1").strip()
    infra_repo = eff_ref.partition("@")[0]
    self_infra = bool(cfg.repo and cfg.repo.lower() == infra_repo.lower())
    owner = cfg.allowed_authors[0] if cfg.allowed_authors else "Rui5"
    with_roadmap = (
        (cfg.repo_root / cfg.roadmap.path).is_file()
        or (cfg.repo_root / ".github/workflows/sync-roadmap-issues.yml").is_file()
    )

    verify_cmd = shlex.join(cfg.verify.tier0)
    tier0_path = cfg.repo_root / ".github/workflows/tier0-ci.yml"
    if tier0_path.is_file():
        try:
            existing_cmd = extract_existing_verify_command(tier0_path.read_text(encoding="utf-8"))
            if existing_cmd:
                verify_cmd = existing_cmd
        except OSError:
            pass

    files = init_project.render_managed_workflows(
        owner=owner,
        infra_ref=eff_ref,
        default_branch=cfg.default_branch,
        verify_command=verify_cmd,
        high_risk_paths=cfg.high_risk_paths,
        never_auto_ship_paths=cfg.never_auto_ship_paths,
        test_path_prefixes=cfg.autofix.test_path_prefixes,
        enable_tier1_safe_auto_ship=cfg.autofix.tier1_safe_auto_ship,
        enable_tier2_auto_ship=cfg.autofix.tier2_auto_ship,
        enable_tier3_auto_ship=cfg.autofix.tier3_auto_ship,
        tier1_waiver_max_non_test_loc=cfg.autofix.tier1_waiver_max_non_test_loc,
        tier2_max_non_test_loc=cfg.autofix.max_non_test_loc,
        tier3_max_non_test_loc=cfg.autofix.tier3_max_non_test_loc,
        with_roadmap_sync=with_roadmap,
        roadmap_path=cfg.roadmap.path,
        auto_create_issues=cfg.autofix.auto_promote_roadmap,
        self_infra_repo=self_infra,
    )

    pr_template_rel = ".github/PULL_REQUEST_TEMPLATE.md"
    if not (cfg.repo_root / pr_template_rel).is_file():
        files[pr_template_rel] = init_project.PR_TEMPLATE_CONTENT

    def _norm_rel(path: str) -> str:
        clean = path.replace("\\", "/")
        while clean.startswith("./"):
            clean = clean[2:]
        return clean.lstrip("/")

    skip = {_norm_rel(p) for p in cfg.sync.skip_files}
    return {k: v for k, v in files.items() if _norm_rel(k) not in skip}


def compute_repo_drift(
    repo_root: Path,
    *,
    infra_ref: Optional[str] = None,
    host_defaults_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Compare a repository's managed workflow files against current dev-infra templates."""
    cfg = load_project_config(
        Path(repo_root).expanduser().resolve(),
        require_file=True,
        host_defaults_path=host_defaults_path,
    )
    if not cfg.sync.enabled:
        return {
            "project": cfg.project,
            "repo_root": str(cfg.repo_root),
            "repo": cfg.repo,
            "state": "opted_out",
            "drifted_files": [],
            "diffs": {},
        }

    desired = desired_managed_files(cfg, infra_ref=infra_ref)
    drifted_files: list[dict[str, str]] = []
    diffs: dict[str, str] = {}
    for rel in sorted(desired):
        dest = cfg.repo_root / rel
        expected = desired[rel]
        if not dest.is_file():
            drifted_files.append({"path": rel, "status": "missing"})
            diffs[rel] = "".join(
                difflib.unified_diff(
                    [],
                    expected.splitlines(keepends=True),
                    fromfile="/dev/null",
                    tofile=f"b/{rel}",
                )
            )
            continue
        actual = dest.read_text(encoding="utf-8")
        if actual != expected:
            drifted_files.append({"path": rel, "status": "modified"})
            diffs[rel] = "".join(
                difflib.unified_diff(
                    actual.splitlines(keepends=True),
                    expected.splitlines(keepends=True),
                    fromfile=f"a/{rel}",
                    tofile=f"b/{rel}",
                )
            )

    return {
        "project": cfg.project,
        "repo_root": str(cfg.repo_root),
        "repo": cfg.repo,
        "infra_ref": (infra_ref or cfg.sync.infra_ref or "Rui5/dev-infra@v1").strip(),
        "state": "drifted" if drifted_files else "up_to_date",
        "drifted_files": drifted_files,
        "diffs": diffs,
    }


def sync_repo_labels(
    cfg: ProjectConfig,
    *,
    dry_run: bool = False,
    gh_bin: Optional[str] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Ensure all standard dev-infra GitHub labels exist on cfg.repo."""
    if not cfg.repo:
        return {"state": "skipped", "reason": "no_repo_slug"}
    if dry_run:
        return {"state": "dry_run", "labels": [name for name, _, _ in init_project.STANDARD_LABELS]}
    gh = resolve_gh_bin(gh_bin)
    synced: list[str] = []
    failed: list[str] = []
    for name, color, desc in init_project.STANDARD_LABELS:
        proc = runner(
            [gh, "label", "create", name, "--repo", cfg.repo, "--color", color, "--description", desc, "--force"],
            cwd=cfg.repo_root,
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            synced.append(name)
        else:
            failed.append(name)
    return {
        "state": "ok" if not failed else "partial_failure",
        "synced": synced,
        "failed": failed,
    }


def _run_git(
    cmd: Sequence[str],
    *,
    cwd: Path,
    check: bool = True,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> subprocess.CompletedProcess:
    return runner(list(cmd), cwd=cwd, check=check, capture_output=True, text=True)


def _write_files(root: Path, desired: dict[str, str]) -> list[str]:
    written: list[str] = []
    for rel, content in sorted(desired.items()):
        dest = root / rel
        if dest.is_file() and dest.read_text(encoding="utf-8") == content:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        written.append(rel)
    return written


def _files_match(root: Path, desired: dict[str, str]) -> bool:
    for rel, content in desired.items():
        dest = root / rel
        if not dest.is_file() or dest.read_text(encoding="utf-8") != content:
            return False
    return True


def _build_sync_pr_body(eff_ref: str, changed_files: Sequence[str], verify_msg: str) -> str:
    file_list = ", ".join(f"`{p}`" for p in changed_files)
    return (
        "## 5-Line Review Packet\n\n"
        f"1. **What changed & why:** Sync managed `dev-infra` workflows with `{eff_ref}` ({file_list}).\n"
        "2. **Risk tier & security impact:** `Tier 1 — High Risk` (touches `.github/workflows/`; requires explicit owner review/approval — `/ship` is never posted automatically).\n"
        f"3. **Checks run & exact results:** {verify_msg}; `commit-safety` passed (0 findings).\n"
        "4. **Remaining manual owner gates:** Review diff and approve / comment `/ship` to merge.\n"
        "5. **Rollback procedure:** `git revert <merge-commit>`\n"
    )


def sync_repo(
    repo_root: Path,
    *,
    apply: bool = False,
    open_pr: bool = False,
    sync_labels: bool = False,
    dry_run: bool = False,
    branch: str = "ops/dev-infra-sync",
    infra_ref: Optional[str] = None,
    skip_verify: bool = False,
    offline: bool = False,
    host_defaults_path: Optional[Path] = None,
    gh_bin: Optional[str] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Check drift and optionally sync labels / write managed workflow PR in a linked worktree."""
    root = Path(repo_root).expanduser().resolve()
    cfg = load_project_config(root, require_file=True, host_defaults_path=host_defaults_path)
    drift = compute_repo_drift(root, infra_ref=infra_ref, host_defaults_path=host_defaults_path)
    result: dict[str, Any] = dict(drift)

    effective_dry_run = dry_run or (not apply and not sync_labels)
    if effective_dry_run:
        if sync_labels:
            result["labels"] = sync_repo_labels(cfg, dry_run=True, gh_bin=gh_bin, runner=runner)
        return result

    if sync_labels:
        result["labels"] = sync_repo_labels(cfg, dry_run=False, gh_bin=gh_bin, runner=runner)

    if not apply:
        return result

    if drift["state"] != "drifted":
        return result

    eff_ref = str(drift.get("infra_ref") or cfg.sync.infra_ref or "Rui5/dev-infra@v1")
    desired = desired_managed_files(cfg, infra_ref=eff_ref)

    if not offline:
        _run_git(["git", "fetch", cfg.ops.remote, cfg.default_branch], cwd=cfg.repo_root, check=False, runner=runner)
    remote_base = f"{cfg.ops.remote}/{cfg.default_branch}"
    chk = _run_git(["git", "rev-parse", "--verify", "--quiet", remote_base], cwd=cfg.repo_root, check=False, runner=runner)
    base_ref = remote_base if chk.returncode == 0 else cfg.default_branch

    wt_path = cfg.paths.worktree_root / branch.replace("/", "-")
    created_wt = False
    if wt_path.exists():
        status_proc = _run_git(["git", "status", "--porcelain"], cwd=wt_path, check=False, runner=runner)
        if status_proc.returncode != 0 or status_proc.stdout.strip():
            result["state"] = "worktree_dirty"
            result["worktree"] = str(wt_path)
            return result
        ahead_proc = _run_git(["git", "rev-list", "--count", f"{base_ref}..HEAD"], cwd=wt_path, check=False, runner=runner)
        ahead_count = int(ahead_proc.stdout.strip()) if ahead_proc.returncode == 0 and ahead_proc.stdout.strip().isdigit() else 0
        if _files_match(wt_path, desired) and ahead_count > 0:
            result["state"] = "already_synced"
            result["worktree"] = str(wt_path)
            result["branch"] = branch
            if open_pr:
                pr_res = ship_pr.ship_pr(
                    wt_path,
                    ship=False,
                    no_fetch=offline,
                    verify_tier="none" if skip_verify else "0",
                    title=f"ops(dev-infra): sync managed workflows ({eff_ref})",
                    body=_build_sync_pr_body(eff_ref, sorted(desired), "skipped" if skip_verify else "tier0 passed"),
                    gh_bin=gh_bin,
                    runner=runner,
                )
                result["pr_number"] = pr_res.get("pr_number")
                result["pr_url"] = pr_res.get("pr_url")
            return result
    else:
        cfg.paths.worktree_root.mkdir(parents=True, exist_ok=True)
        _run_git(
            ["git", "worktree", "add", "-B", branch, str(wt_path), base_ref],
            cwd=cfg.repo_root,
            check=True,
            runner=runner,
        )
        created_wt = True

    result["worktree"] = str(wt_path)
    result["branch"] = branch
    written = _write_files(wt_path, desired)

    findings = commit_safety.scan_repository(wt_path, mode="worktree", cfg=cfg)
    if findings:
        if created_wt:
            _run_git(["git", "worktree", "remove", "--force", str(wt_path)], cwd=cfg.repo_root, check=False, runner=runner)
        else:
            _run_git(["git", "checkout", "--", "."], cwd=wt_path, check=False, runner=runner)
        result["state"] = "commit_safety_failed"
        result["findings"] = [f"{f.path} [{f.rule}]" for f in findings[:10]]
        return result

    dirty_after = _run_git(["git", "status", "--porcelain"], cwd=wt_path, check=True, runner=runner).stdout.strip()
    if dirty_after:
        _run_git(["git", "add", "--", *sorted(desired)], cwd=wt_path, check=True, runner=runner)
        _run_git(
            ["git", "commit", "-m", f"ops(dev-infra): sync managed workflows with {eff_ref}"],
            cwd=wt_path,
            check=True,
            runner=runner,
        )

    verify_msg = "skipped"
    if not skip_verify:
        ok, verify_msg = land_branch.run_verify(
            wt_path, cfg, tier="0", env=auto_heal.hermetic_ci_env(), runner=runner
        )
        if not ok:
            result["state"] = "verify_failed"
            result["verify_error"] = verify_msg
            return result
    result["verify"] = verify_msg
    result["written_files"] = written

    if open_pr:
        pr_res = ship_pr.ship_pr(
            wt_path,
            ship=False,
            no_fetch=offline,
            verify_tier="none" if skip_verify else "0",
            title=f"ops(dev-infra): sync managed workflows ({eff_ref})",
            body=_build_sync_pr_body(eff_ref, written or sorted(desired), verify_msg),
            gh_bin=gh_bin,
            runner=runner,
        )
        result["pr_number"] = pr_res.get("pr_number")
        result["pr_url"] = pr_res.get("pr_url")
        result["state"] = "pr_opened"
    else:
        result["state"] = "synced_worktree"
    return result


def sync_fleet(
    *,
    registry_path: Optional[Path] = None,
    project_filter: Optional[str] = None,
    apply: bool = False,
    open_pr: bool = False,
    sync_labels: bool = False,
    dry_run: bool = False,
    branch: str = "ops/dev-infra-sync",
    infra_ref: Optional[str] = None,
    skip_verify: bool = False,
    offline: bool = False,
    host_defaults_path: Optional[Path] = None,
    gh_bin: Optional[str] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Run fault-isolated managed workflow and label sync across registered fleet repos."""
    from dev_infra import fleet

    reg_path = fleet.resolve_registry_path(registry_path)
    reg: dict[str, dict[str, Any]] = {}
    if reg_path.exists():
        raw = json.loads(read_private(reg_path))
        if isinstance(raw, dict):
            reg = {str(k): dict(v) for k, v in raw.items() if isinstance(v, dict)}

    effective_dry_run = dry_run or (not apply and not sync_labels)
    results: list[dict[str, Any]] = []
    drifted_count = 0

    for name in sorted(reg):
        if project_filter and name != project_filter:
            continue
        repo_root = Path(reg[name].get("repo_root") or "")
        try:
            res = sync_repo(
                repo_root,
                apply=apply,
                open_pr=open_pr,
                sync_labels=sync_labels,
                dry_run=effective_dry_run,
                branch=branch,
                infra_ref=infra_ref,
                skip_verify=skip_verify,
                offline=offline,
                host_defaults_path=host_defaults_path,
                gh_bin=gh_bin,
                runner=runner,
            )
        except (ConfigError, OSError, ValueError, FileNotFoundError, subprocess.CalledProcessError) as exc:
            res = {
                "project": name,
                "repo_root": str(repo_root),
                "state": "error",
                "error": str(exc)[:300],
                "drifted_files": [],
                "diffs": {},
            }
        if res.get("drifted_files"):
            drifted_count += 1
        results.append(res)

    return {
        "dry_run": effective_dry_run,
        "projects_checked": len(results),
        "drifted_count": drifted_count,
        "results": results,
    }


def has_errors(report: dict[str, Any]) -> bool:
    """Return True if any repo sync result ended in an error state."""
    return any(r.get("state") in _ERROR_STATES for r in (report.get("results") or []))


def format_sync_report(report: dict[str, Any]) -> str:
    """Format a concise tabular report for devkit fleet sync."""
    results = report.get("results") or []
    if not results:
        return "No projects registered in fleet registry."
    header = f"{'PROJECT':<22} {'STATE':<18} {'DRIFT':<6} {'LABELS':<10} {'PR/WORKTREE'}"
    lines = [header, "-" * len(header)]
    detail_lines: list[str] = []
    for r in results:
        drifted = r.get("drifted_files") or []
        labels = r.get("labels") or {}
        label_str = str(labels.get("state") or "-")
        target = str(r.get("pr_url") or r.get("worktree") or r.get("error") or "-")
        lines.append(
            f"{str(r.get('project') or '-'):<22} "
            f"{str(r.get('state') or '-'):<18} "
            f"{len(drifted):<6} "
            f"{label_str:<10} "
            f"{target}"
        )
        if drifted:
            items = ", ".join(f"{d['path']} ({d['status']})" for d in drifted)
            detail_lines.append(f"  {r.get('project')}: {items}")
    if detail_lines:
        lines.append("")
        lines.append("Drifted files:")
        lines.extend(detail_lines)
    return "\n".join(lines)
