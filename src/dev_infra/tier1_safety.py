"""Multi-layer Tier 1 safety analysis, adversarial audit, and 5-gate waiver adjudicator."""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
from typing import Any, Callable, Optional, Sequence

from dev_infra import commit_safety
from dev_infra.autofix_worker import _invoke_phase, validate_diff_guardrails
from dev_infra.config import CONFIG_FILENAME, ProjectConfig, matches_any_path

SENSITIVE_CODE_TOKENS = frozenset(
    {
        "auth",
        "oauth",
        "login",
        "keychain",
        "keyring",
        "secret",
        "secrets",
        "credential",
        "credentials",
        "token",
        "crypto",
        "cipher",
        "billing",
        "payment",
        "payments",
    }
)
SENSITIVE_CODE_STEMS = frozenset(
    {
        "commit_safety",
        "command_guard",
        "main_checkout_guard",
        "tier1_safety",
    }
)
SENSITIVE_CODE_FILENAMES = frozenset({"fs.py"})
SENSITIVE_CODE_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])("
    r"auth|oauth|login|keychain|keyring|secret|secrets|credential|credentials|token|"
    r"crypto|cipher|billing|payment|payments|"
    r"commit_safety|command_guard|main_checkout_guard|tier1_safety"
    r")(?:[^a-z0-9]|$)|(?:^|/)fs\.py$",
    re.IGNORECASE,
)

_CI_ESCALATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("write_all", re.compile(r"\bpermissions\s*:\s*write-all\b", re.IGNORECASE)),
    ("pull_request_target", re.compile(r"\bpull_request_target\b")),
    ("id_token_write", re.compile(r"\bid-token\s*:\s*write\b", re.IGNORECASE)),
    ("packages_write", re.compile(r"\bpackages\s*:\s*write\b", re.IGNORECASE)),
    ("security_events_write", re.compile(r"\bsecurity-events\s*:\s*write\b", re.IGNORECASE)),
    ("non_github_token_secret", re.compile(r"\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)[A-Za-z0-9_]+")),
)
_CI_RUN_EVENT_RE = re.compile(r"\$\{\{\s*github\.event\.")
_RUN_KEY_RE = re.compile(r"^(\s*)(?:-\s*)?run\s*:\s*(.*)$")

_CONFIG_WEAKEN_RE = re.compile(
    r'"(protect_main_checkout|enable_command_guard|use_global_plugin|'
    r'enable_pre_ship_gate|enable_tier1_safety_check)"\s*:\s*false\b'
)
_SELF_ENABLE_WAIVER_RE = re.compile(r'"tier1_safe_auto_ship"\s*:\s*true\b')
_SELF_ENABLE_SECONDARY_AUDIT_RE = re.compile(r'"tier1_fallback_secondary_audit"\s*:\s*true\b')
_SELF_ENABLE_HANDOFF_RE = re.compile(r'"allow_for_review_handoff"\s*:\s*true\b')
_PROTECTED_LIST_KEYS_RE = re.compile(r'"(high_risk_paths|never_auto_ship_paths)"\s*:')

_DESTRUCTIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("drop_sql", re.compile(r"\bDROP\s+(?:TABLE|DATABASE)\b", re.IGNORECASE)),
    ("truncate_sql", re.compile(r"\bTRUNCATE\s+TABLE\b", re.IGNORECASE)),
    ("unbounded_delete_sql", re.compile(r"\bDELETE\s+FROM\s+[A-Za-z0-9_.\"]+\s*(?:;|$)", re.IGNORECASE)),
    ("rm_rf", re.compile(r"\brm\s+-rf\b")),
    ("chmod_world_writable_py", re.compile(r"chmod\s*\([^)]*0o?(?:777|666)\b")),
    ("chmod_world_writable_sh", re.compile(r"\bchmod\s+(?:777|666)\b")),
)
_MKDTEMP_ASSIGN_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*(?:(?:pathlib\.)?Path\s*\(\s*)?(?:tempfile\.)?mkdtemp\s*\("
)
_SHUTIL_RMTREE_CALL_RE = re.compile(r"\bshutil\.rmtree\s*\(\s*([^,)]+)")
_SIMPLE_VAR_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)$")
_STR_VAR_RE = re.compile(r"^str\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)$")
_TEST_SKIP_RE = re.compile(r"@unittest\.skip|@pytest\.mark\.skip|self\.skipTest\(")

_DOC_EXTS = (".md", ".txt", ".rst")
_VALID_AUDIT_VERDICTS = frozenset({"safe_reversible", "needs_human_review", "unsafe_block"})
_VALID_REVERSIBILITY = frozenset({"trivial_revert", "requires_rollback_steps", "irreversible"})


def _norm_rel(path: str) -> str:
    clean = path.replace("\\", "/")
    while clean.startswith("./"):
        clean = clean[2:]
    return clean.lstrip("/")


def is_sensitive_code_path(path: str, test_path_prefixes: Sequence[str] = ("tests/",)) -> bool:
    """Return True if a non-test path names auth, secrets, financial, backup, migration, or guard code."""
    clean = _norm_rel(path)
    if not clean:
        return False
    if matches_any_path(clean, test_path_prefixes):
        return False
    p = Path(clean)
    name_low = p.name.lower()
    stem_low = p.stem.lower()
    if name_low in SENSITIVE_CODE_FILENAMES or stem_low in SENSITIVE_CODE_STEMS:
        return True
    for part in p.parts:
        if part.lower() in SENSITIVE_CODE_STEMS:
            return True
        if part.lower() in SENSITIVE_CODE_TOKENS:
            return True
    for tok in re.split(r"[^a-z0-9]+", stem_low):
        if tok in SENSITIVE_CODE_TOKENS:
            return True
    return False


def _parse_diff_by_file(pr_diff: str) -> tuple[dict[str, dict[str, list[str]]], list[str]]:
    """Parse unified git diff into per-file added/removed lines and deleted file paths."""
    files: dict[str, dict[str, list[str]]] = {}
    deleted: list[str] = []
    cur_file: Optional[str] = None
    prev_minus_file: Optional[str] = None

    for raw_line in (pr_diff or "").splitlines():
        if raw_line.startswith("diff --git "):
            parts = raw_line.split()
            cur_file = parts[3][2:] if len(parts) >= 4 and parts[3].startswith("b/") else None
            if cur_file:
                files.setdefault(cur_file, {"added": [], "removed": [], "context": []})
            prev_minus_file = None
            continue
        if raw_line.startswith("--- "):
            minus_path = raw_line[4:].strip()
            prev_minus_file = minus_path[2:] if minus_path.startswith("a/") else minus_path
            continue
        if raw_line.startswith("+++ "):
            plus_path = raw_line[4:].strip()
            if plus_path == "/dev/null" and prev_minus_file and prev_minus_file != "/dev/null":
                deleted.append(prev_minus_file)
                cur_file = prev_minus_file
            elif plus_path.startswith("b/"):
                cur_file = plus_path[2:]
            else:
                cur_file = plus_path
            if cur_file and cur_file != "/dev/null":
                files.setdefault(cur_file, {"added": [], "removed": [], "context": []})
            continue
        if raw_line.startswith("@@"):
            continue
        if cur_file is None:
            continue
        entry = files.setdefault(cur_file, {"added": [], "removed": [], "context": []})
        if raw_line.startswith("+"):
            entry["added"].append(raw_line[1:])
        elif raw_line.startswith("-"):
            entry["removed"].append(raw_line[1:])
        elif raw_line.startswith(" "):
            entry["context"].append(raw_line[1:])
    return files, deleted


def _extract_mkdtemp_vars(lines: Sequence[str]) -> set[str]:
    """Return variable names assigned directly from tempfile.mkdtemp(...)."""
    found: set[str] = set()
    for line in lines:
        m = _MKDTEMP_ASSIGN_RE.match(line)
        if m:
            found.add(m.group(1))
    return found


def _unscoped_shutil_rmtree_lines(added: Sequence[str], all_file_lines: Sequence[str]) -> list[str]:
    """Return added shutil.rmtree(...) lines whose first argument is not a known mkdtemp var."""
    mkdtemp_vars = _extract_mkdtemp_vars(all_file_lines)
    flagged: list[str] = []
    for line in added:
        m = _SHUTIL_RMTREE_CALL_RE.search(line)
        if not m:
            continue
        arg = m.group(1).strip()
        vm = _SIMPLE_VAR_RE.fullmatch(arg) or _STR_VAR_RE.fullmatch(arg)
        if vm and vm.group(1) in mkdtemp_vars:
            continue
        flagged.append(line)
    return flagged


def _workflow_has_run_event_interpolation(diff_lines: list[str]) -> bool:
    """Detect added lines inside GitHub Actions run: blocks referencing github.event.*."""
    in_run = False
    run_indent = 0
    for raw_line in diff_lines:
        if raw_line.startswith(("diff --git ", "--- ", "+++ ", "@@")):
            in_run = False
            continue
        prefix = raw_line[0] if raw_line[:1] in ("+", "-", " ") else " "
        content = raw_line[1:] if raw_line[:1] in ("+", "-", " ") else raw_line
        stripped = content.lstrip(" ")
        indent = len(content) - len(stripped)
        if not stripped:
            continue
        m = _RUN_KEY_RE.match(content)
        if m:
            in_run = True
            run_indent = len(m.group(1))
            rhs = m.group(2)
            if prefix == "+" and _CI_RUN_EVENT_RE.search(rhs):
                return True
            if rhs.strip() and rhs.strip() not in ("|", "|-", "|+", ">", ">-", ">+"):
                in_run = False
            continue
        if in_run:
            if indent <= run_indent and prefix != "-":
                in_run = False
                continue
            if prefix == "+" and _CI_RUN_EVENT_RE.search(content):
                return True
    return False


def _dev_infra_json_removes_protected_entries(pr_diff: str) -> bool:
    """Detect removals inside high_risk_paths or never_auto_ship_paths in .dev-infra.json."""
    in_cfg = False
    in_protected_list = False
    removed_items: list[str] = []
    added_items: list[str] = []

    for raw_line in (pr_diff or "").splitlines():
        if raw_line.startswith("diff --git "):
            in_cfg = f" b/{CONFIG_FILENAME}" in raw_line
            in_protected_list = False
            continue
        if not in_cfg or raw_line.startswith(("--- ", "+++ ", "@@")):
            continue
        prefix = raw_line[0] if raw_line[:1] in ("+", "-", " ") else " "
        content = raw_line[1:] if raw_line[:1] in ("+", "-", " ") else raw_line
        if _PROTECTED_LIST_KEYS_RE.search(content):
            if "[" in content and "]" in content:
                inner = content.split("[", 1)[1].rsplit("]", 1)[0]
                items = re.findall(r'"([^"]+)"', inner)
                if prefix == "-":
                    removed_items.extend(items)
                elif prefix == "+":
                    added_items.extend(items)
                in_protected_list = False
            else:
                in_protected_list = True
            continue
        if in_protected_list:
            items = re.findall(r'"([^"]+)"', content)
            if prefix == "-":
                removed_items.extend(items)
            elif prefix == "+":
                added_items.extend(items)
            if "]" in content:
                in_protected_list = False

    if not removed_items:
        return False
    return any(item not in added_items for item in removed_items)


def _is_workflow_file(path: str) -> bool:
    clean = _norm_rel(path)
    return clean.startswith(".github/workflows/") and clean.endswith((".yml", ".yaml"))


def _is_doc_file(path: str) -> bool:
    clean = _norm_rel(path).lower()
    return clean.startswith("docs/") or clean.endswith(_DOC_EXTS)


def _is_config_or_workflow_file(path: str) -> bool:
    clean = _norm_rel(path)
    return clean.startswith((".github/", "configs/")) or clean == CONFIG_FILENAME


def _workflow_diff_lines_for_file(pr_diff: str, target_path: str) -> list[str]:
    collecting = False
    collected: list[str] = []
    for raw_line in (pr_diff or "").splitlines():
        if raw_line.startswith("diff --git "):
            parts = raw_line.split()
            b_path = parts[3][2:] if len(parts) >= 4 and parts[3].startswith("b/") else ""
            collecting = b_path == target_path
            continue
        if collecting:
            collected.append(raw_line)
    return collected


def scan_tier1_hazards(
    changed_files: Sequence[str],
    pr_diff: str,
    labels: Sequence[str],
    non_test_loc: int,
    cfg: ProjectConfig,
    *,
    semantic_gate: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Deterministically analyze a Tier 1 PR for hard blocks and fixable safety hazards."""
    label_set = set(labels)
    triggers: list[str] = []
    hard_blocks: list[str] = []
    block_and_fix_hazards: list[dict[str, str]] = []

    if "risk:high" in label_set:
        triggers.append("risk:high")
        hard_blocks.append("risk_high_label")

    for p in changed_files:
        if matches_any_path(p, cfg.high_risk_paths):
            triggers.append(f"high_risk_path:{p}")

    if non_test_loc > cfg.autofix.max_non_test_loc:
        triggers.append(f"non_test_loc:{non_test_loc}>{cfg.autofix.max_non_test_loc}")

    if semantic_gate and semantic_gate.get("upgrade_to_tier1"):
        reasons = ", ".join(str(r) for r in (semantic_gate.get("reasons") or []))
        triggers.append(f"semantic_escalation:{reasons}" if reasons else "semantic_escalation")
        hard_blocks.append("semantic_escalation")

    for p in changed_files:
        if matches_any_path(p, cfg.never_auto_ship_paths) or is_sensitive_code_path(
            p, cfg.autofix.test_path_prefixes
        ):
            hard_blocks.append(f"never_auto_ship_path:{p}")

    waiver_cap = cfg.autofix.tier1_waiver_max_non_test_loc
    if non_test_loc > waiver_cap:
        hard_blocks.append(f"loc_over_waiver_cap:{non_test_loc}>{waiver_cap}")

    parsed_files, deleted_files = _parse_diff_by_file(pr_diff)
    all_added_lines: list[str] = []

    def _add_hazard(code: str, path: str, detail: str) -> None:
        if code not in hard_blocks:
            hard_blocks.append(code)
        block_and_fix_hazards.append({"code": code, "path": path, "detail": detail})

    for rel, hunk in parsed_files.items():
        added = hunk["added"]
        all_added_lines.extend(added)
        is_test = matches_any_path(rel, cfg.autofix.test_path_prefixes)

        if _is_workflow_file(rel):
            for line in added:
                for name, pat in _CI_ESCALATION_PATTERNS:
                    if pat.search(line):
                        _add_hazard("ci_privilege_escalation", rel, f"{name}: {line.strip()[:120]}")
                        break
            wf_lines = _workflow_diff_lines_for_file(pr_diff, rel)
            if _workflow_has_run_event_interpolation(wf_lines):
                _add_hazard(
                    "ci_privilege_escalation",
                    rel,
                    "raw github.event.* interpolation inside run: block",
                )

        if _norm_rel(rel) == CONFIG_FILENAME:
            for line in added:
                if _CONFIG_WEAKEN_RE.search(line):
                    _add_hazard("guard_or_config_weakening", rel, f"disabled guard: {line.strip()[:120]}")
                if _SELF_ENABLE_WAIVER_RE.search(line):
                    _add_hazard(
                        "guard_or_config_weakening",
                        rel,
                        "self-enabling tier1_safe_auto_ship is blocked",
                    )
                if _SELF_ENABLE_SECONDARY_AUDIT_RE.search(line):
                    _add_hazard(
                        "guard_or_config_weakening",
                        rel,
                        "self-enabling tier1_fallback_secondary_audit is blocked",
                    )
                if _SELF_ENABLE_HANDOFF_RE.search(line):
                    _add_hazard(
                        "guard_or_config_weakening",
                        rel,
                        "self-enabling allow_for_review_handoff is blocked",
                    )

        if not is_test:
            for line in added:
                for name, pat in _DESTRUCTIVE_PATTERNS:
                    if pat.search(line):
                        _add_hazard("destructive_operation", rel, f"{name}: {line.strip()[:120]}")
                        break
            all_file_lines = list(hunk.get("context") or []) + list(added)
            if _unscoped_shutil_rmtree_lines(added, all_file_lines):
                code = f"unscoped_shutil_rmtree:{rel}"
                if code not in hard_blocks:
                    hard_blocks.append(code)
        else:
            for line in added:
                if _TEST_SKIP_RE.search(line):
                    _add_hazard("test_weakening", rel, f"test skip added: {line.strip()[:120]}")

    if _dev_infra_json_removes_protected_entries(pr_diff):
        _add_hazard(
            "guard_or_config_weakening",
            CONFIG_FILENAME,
            "removed entries from high_risk_paths or never_auto_ship_paths",
        )

    for del_path in deleted_files:
        if matches_any_path(del_path, cfg.autofix.test_path_prefixes):
            _add_hazard("test_weakening", del_path, "test file deleted")

    if all_added_lines:
        findings = commit_safety.scan_content(
            "<diff>", "\n".join(all_added_lines).encode("utf-8"), cfg=cfg, check_path_allowlist=False
        )
        if findings:
            rules = ", ".join(sorted({f.rule for f in findings[:5]}))
            _add_hazard("commit_safety_finding", "<diff>", f"commit-safety rules triggered: {rules}")

    critical_codes = {
        "ci_privilege_escalation",
        "guard_or_config_weakening",
        "destructive_operation",
        "commit_safety_finding",
        "semantic_escalation",
    }
    if any(b in critical_codes or b.startswith("never_auto_ship_path:") for b in hard_blocks):
        blast_radius = "security_or_data_critical"
    elif changed_files and all(_is_doc_file(p) for p in changed_files):
        blast_radius = "docs_only"
    elif changed_files and all(_is_doc_file(p) or _is_config_or_workflow_file(p) for p in changed_files):
        blast_radius = "config_or_workflow"
    else:
        blast_radius = "code_additive_bounded"

    return {
        "triggers": triggers,
        "hard_blocks": hard_blocks,
        "block_and_fix_hazards": block_and_fix_hazards,
        "blast_radius": blast_radius,
        "waiver_eligible": not hard_blocks,
        "non_test_loc": non_test_loc,
        "waiver_max_loc": waiver_cap,
    }


def select_secondary_audit_model(cfg: ProjectConfig) -> str:
    """Choose a distinct cross-family model for Stage 5 secondary Tier 1 adversarial audit."""
    if cfg.autofix.tier1_secondary_audit_model:
        return cfg.autofix.tier1_secondary_audit_model
    primary = (
        cfg.autofix.arbiter_model
        or cfg.autofix.reviewer_model
        or cfg.autofix.phase_models.get("review")
        or ""
    ).lower()
    if "claude" in primary:
        return "gemini-4-neon-high"
    return "claude-opus-5-5-high"


def run_tier1_safety_audit(
    worktree: Path,
    cfg: ProjectConfig,
    *,
    pr_num: int,
    pr_title: str,
    changed_files: Sequence[str],
    non_test_loc: int,
    det_analysis: dict[str, Any],
    pr_diff: str,
    base_ref: Optional[str] = None,
    phase: str = "tier1_safe_audit",
    model_override: Optional[str] = None,
    agy_bin: str = "agy",
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Run a strictly read-only adversarial safety audit on a Tier 1 PR."""
    prompt = (
        f"[PR #{pr_num} | {phase}]\n"
        "You are a strictly read-only security auditor evaluating a Tier 1 PR BEFORE human review.\n"
        "Do NOT edit any files. Decide from the provided diff first; if inspecting files, stay strictly "
        "within this worktree and never call read_file on .git or external paths. Return JSON with keys:\n"
        "{safety_verdict: 'safe_reversible'|'needs_human_review'|'unsafe_block', "
        "reversibility: 'trivial_revert'|'requires_rollback_steps'|'irreversible', "
        "risk_summary: str, specific_checks_verified: [str], "
        "human_focus_questions: [str] (max 3 concrete items), "
        "blocking_security_issues: [{summary, file, category}]}.\n\n"
        f"PR Title: {pr_title}\n"
        f"Changed files ({len(changed_files)}, {non_test_loc} non-test LOC): {list(changed_files)}\n"
        f"Deterministic triggers: {det_analysis.get('triggers')}\n"
        f"Deterministic hard blocks: {det_analysis.get('hard_blocks')}\n"
        f"Blast radius: {det_analysis.get('blast_radius')}\n\n"
        f"Diff (truncated):\n{pr_diff[:18000]}"
    )
    try:
        raw = _invoke_phase(
            worktree,
            cfg,
            phase,
            prompt,
            model_override=model_override,
            agy_bin=agy_bin,
            runner=runner,
        )
        if base_ref is not None:
            validate_diff_guardrails(worktree, cfg, base_ref=base_ref, phase="design", runner=runner)
    except Exception as exc:
        return {
            "safety_verdict": "needs_human_review",
            "reversibility": "requires_rollback_steps",
            "risk_summary": "Audit unavailable; defaulting to human review.",
            "specific_checks_verified": [],
            "human_focus_questions": [],
            "blocking_security_issues": [],
            "error": str(exc)[:240],
        }

    verdict = str(raw.get("safety_verdict") or "").strip().lower()
    if verdict not in _VALID_AUDIT_VERDICTS:
        verdict = "needs_human_review"
    reversibility = str(raw.get("reversibility") or "").strip().lower()
    if reversibility not in _VALID_REVERSIBILITY:
        reversibility = "requires_rollback_steps"

    checks = [str(x).strip() for x in (raw.get("specific_checks_verified") or []) if str(x).strip()][:8]
    questions = [str(x).strip() for x in (raw.get("human_focus_questions") or []) if str(x).strip()][:3]
    issues = [item for item in (raw.get("blocking_security_issues") or []) if isinstance(item, dict)]

    return {
        "safety_verdict": verdict,
        "reversibility": reversibility,
        "risk_summary": str(raw.get("risk_summary") or "").strip(),
        "specific_checks_verified": checks,
        "human_focus_questions": questions,
        "blocking_security_issues": issues,
    }


def evaluate_tier1_pr(
    worktree: Optional[Path],
    cfg: ProjectConfig,
    *,
    pr_num: int,
    pr_title: str,
    changed_files: Sequence[str],
    non_test_loc: int,
    labels: Sequence[str],
    pr_diff: str,
    prd_text: str = "",
    semantic_gate: Optional[dict[str, Any]] = None,
    base_ref: Optional[str] = None,
    agy_bin: str = "agy",
    audit_fn: Optional[Callable[..., dict[str, Any]]] = None,
    secondary_audit_fn: Optional[Callable[..., dict[str, Any]]] = None,
    decisions_fn: Optional[Callable[..., Optional[dict[str, Any]]]] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Run all Tier 1 pre-human analysis layers and adjudicate fail-closed."""
    det = scan_tier1_hazards(
        changed_files,
        pr_diff,
        labels,
        non_test_loc,
        cfg,
        semantic_gate=semantic_gate,
    )

    if audit_fn is not None:
        audit = audit_fn(
            worktree,
            cfg,
            pr_num=pr_num,
            pr_title=pr_title,
            changed_files=changed_files,
            non_test_loc=non_test_loc,
            det_analysis=det,
            pr_diff=pr_diff,
            base_ref=base_ref,
            agy_bin=agy_bin,
            runner=runner,
        )
    elif worktree is not None:
        audit = run_tier1_safety_audit(
            worktree,
            cfg,
            pr_num=pr_num,
            pr_title=pr_title,
            changed_files=changed_files,
            non_test_loc=non_test_loc,
            det_analysis=det,
            pr_diff=pr_diff,
            base_ref=base_ref,
            agy_bin=agy_bin,
            runner=runner,
        )
    else:
        audit = {
            "safety_verdict": "needs_human_review",
            "reversibility": "requires_rollback_steps",
            "risk_summary": "Audit skipped (no worktree); defaulting to human review.",
            "specific_checks_verified": [],
            "human_focus_questions": [],
            "blocking_security_issues": [],
        }

    from dev_infra import decisions

    dec_impl = decisions_fn or decisions.evaluate_tier1_safety_check
    dec_unconfigured = decisions_fn is None and decisions.load_api_key()[0] is None
    dec = dec_impl(
        cfg,
        pr_title=pr_title,
        pr_diff=pr_diff,
        changed_files=changed_files,
        det_triggers=det["triggers"],
        det_hard_blocks=det["hard_blocks"],
        prd_text=prd_text,
    )

    secondary_audit: Optional[dict[str, Any]] = None
    secondary_audit_model: Optional[str] = None
    can_run_secondary = (
        dec is None
        and cfg.autofix.tier1_safe_auto_ship
        and det["waiver_eligible"]
        and not det["block_and_fix_hazards"]
        and audit.get("safety_verdict") == "safe_reversible"
        and audit.get("reversibility") == "trivial_revert"
        and not audit.get("blocking_security_issues")
        and (
            secondary_audit_fn is not None
            or (dec_unconfigured and cfg.autofix.tier1_fallback_secondary_audit and worktree is not None)
        )
    )
    if can_run_secondary:
        secondary_audit_model = select_secondary_audit_model(cfg)
        if secondary_audit_fn is not None:
            secondary_audit = secondary_audit_fn(
                worktree,
                cfg,
                pr_num=pr_num,
                pr_title=pr_title,
                changed_files=changed_files,
                non_test_loc=non_test_loc,
                det_analysis=det,
                pr_diff=pr_diff,
                base_ref=base_ref,
                phase="tier1_safe_audit_secondary",
                model_override=secondary_audit_model,
                agy_bin=agy_bin,
                runner=runner,
            )
        elif worktree is not None:
            secondary_audit = run_tier1_safety_audit(
                worktree,
                cfg,
                pr_num=pr_num,
                pr_title=pr_title,
                changed_files=changed_files,
                non_test_loc=non_test_loc,
                det_analysis=det,
                pr_diff=pr_diff,
                base_ref=base_ref,
                phase="tier1_safe_audit_secondary",
                model_override=secondary_audit_model,
                agy_bin=agy_bin,
                runner=runner,
            )

    blocking_findings: list[dict[str, str]] = []
    for h in det["block_and_fix_hazards"]:
        blocking_findings.append(
            {
                "category": "security_privacy",
                "file": h["path"],
                "summary": f"{h['code']}: {h['detail']}",
            }
        )
    for item in audit.get("blocking_security_issues") or []:
        blocking_findings.append(
            {
                "category": str(item.get("category") or "security_privacy"),
                "file": str(item.get("file") or ""),
                "summary": str(item.get("summary") or "Blocking security finding"),
            }
        )
    if secondary_audit is not None:
        sec_issues = secondary_audit.get("blocking_security_issues") or []
        for item in sec_issues:
            blocking_findings.append(
                {
                    "category": str(item.get("category") or "security_privacy"),
                    "file": str(item.get("file") or ""),
                    "summary": str(item.get("summary") or "Blocking security finding (secondary audit)"),
                }
            )
        if secondary_audit.get("safety_verdict") == "unsafe_block" and not sec_issues:
            blocking_findings.append(
                {
                    "category": "security_privacy",
                    "file": "",
                    "summary": str(
                        secondary_audit.get("risk_summary") or "Secondary cross-family audit flagged unsafe diff"
                    ),
                }
            )
    if dec is not None and dec.get("block_and_fix"):
        for reason in dec.get("block_reasons") or ["gemini-decision-2 flagged unsafe Tier 1 diff"]:
            blocking_findings.append(
                {
                    "category": "security_privacy",
                    "file": "",
                    "summary": f"decisions_gate: {reason}",
                }
            )

    if (
        det["block_and_fix_hazards"]
        or audit.get("safety_verdict") == "unsafe_block"
        or bool(audit.get("blocking_security_issues"))
        or (
            secondary_audit is not None
            and (
                secondary_audit.get("safety_verdict") == "unsafe_block"
                or bool(secondary_audit.get("blocking_security_issues"))
            )
        )
        or (dec is not None and bool(dec.get("block_and_fix")))
    ):
        return {
            "decision": "block_and_fix",
            "deterministic": det,
            "audit": audit,
            "secondary_audit": secondary_audit,
            "secondary_audit_model": secondary_audit_model,
            "decisions": dec,
            "blocking_findings": blocking_findings,
            "require_human_reasons": [],
        }

    human_reasons: list[str] = []
    if not cfg.autofix.tier1_safe_auto_ship:
        human_reasons.append("tier1_safe_auto_ship_disabled")
    if not det["waiver_eligible"]:
        human_reasons.extend(det["hard_blocks"])
    if audit.get("safety_verdict") != "safe_reversible":
        human_reasons.append(f"audit_verdict:{audit.get('safety_verdict')}")
    if audit.get("reversibility") != "trivial_revert":
        human_reasons.append(f"audit_reversibility:{audit.get('reversibility')}")
    if dec is None:
        if secondary_audit is not None:
            if secondary_audit.get("safety_verdict") != "safe_reversible":
                human_reasons.append(f"secondary_audit_verdict:{secondary_audit.get('safety_verdict')}")
            if secondary_audit.get("reversibility") != "trivial_revert":
                human_reasons.append(f"secondary_audit_reversibility:{secondary_audit.get('reversibility')}")
        else:
            human_reasons.append("decisions_unavailable")
    elif not dec.get("safe_to_waive"):
        human_reasons.extend(dec.get("fail_reasons") or ["decisions_below_threshold"])

    if not human_reasons:
        return {
            "decision": "auto_waive_safe",
            "deterministic": det,
            "audit": audit,
            "secondary_audit": secondary_audit,
            "secondary_audit_model": secondary_audit_model,
            "decisions": dec,
            "blocking_findings": [],
            "require_human_reasons": [],
        }

    return {
        "decision": "require_human",
        "deterministic": det,
        "audit": audit,
        "secondary_audit": secondary_audit,
        "secondary_audit_model": secondary_audit_model,
        "decisions": dec,
        "blocking_findings": [],
        "require_human_reasons": human_reasons,
    }


def format_tier1_brief(analysis: dict[str, Any]) -> str:
    """Format a concise, actionable Tier 1 safety analysis brief for PR comments."""
    det = analysis.get("deterministic") or {}
    audit = analysis.get("audit") or {}
    dec = analysis.get("decisions")
    decision = str(analysis.get("decision") or "require_human")

    lines = [
        "### Tier 1 Safety Analysis",
        f"- **Decision:** `{decision}`",
        f"- **Triggers:** {', '.join(f'`{t}`' for t in (det.get('triggers') or ['none']))}",
        f"- **Blast radius / Reversibility:** `{det.get('blast_radius') or 'unknown'}` / `{audit.get('reversibility') or 'unknown'}`",
    ]
    hard_blocks = det.get("hard_blocks") or []
    lines.append(
        "- **Deterministic hard blocks:** "
        + (", ".join(f"`{b}`" for b in hard_blocks) if hard_blocks else "none")
    )

    secondary_audit = analysis.get("secondary_audit")
    secondary_model = analysis.get("secondary_audit_model") or "cross-family"
    if dec is None:
        if isinstance(secondary_audit, dict):
            sec_summary = str(secondary_audit.get("risk_summary") or "").strip()
            sec_line = (
                f"- **Stage 5 cross-family secondary audit (`{secondary_model}`):** "
                f"`{secondary_audit.get('safety_verdict')}` / `{secondary_audit.get('reversibility')}`"
                + (f" — {sec_summary}" if sec_summary else "")
            )
            lines.append(sec_line)
        else:
            lines.append("- **gemini-decision-2:** unavailable (fail-closed -> human review)")
    else:
        hazards = dec.get("hazard_probs") or {}
        hz_text = ", ".join(f"{k}={float(v):.2f}" for k, v in sorted(hazards.items()))
        score = dec.get("safety_score")
        score_str = f"{float(score):.2f}/5" if isinstance(score, (int, float)) else "n/a"
        lines.append(
            f"- **gemini-decision-2:** score `{score_str}`, choice `{dec.get('decision_choice') or 'n/a'}` "
            f"(conf {float(dec.get('decision_confidence') or 0.0):.2f})"
            + (f"; hazards: {hz_text}" if hz_text else "")
        )

    summary = str(audit.get("risk_summary") or "").strip()
    if summary:
        lines.append(f"- **Adversarial audit:** `{audit.get('safety_verdict')}` — {summary}")
    else:
        lines.append(f"- **Adversarial audit:** `{audit.get('safety_verdict') or 'unknown'}`")

    verified = audit.get("specific_checks_verified") or []
    if verified:
        lines.append("- **Verified checks:** " + "; ".join(str(c) for c in verified))

    reasons = analysis.get("require_human_reasons") or []
    if decision == "require_human" and reasons:
        lines.append("- **Why human gate stayed active:** " + ", ".join(f"`{r}`" for r in reasons[:6]))

    focus = audit.get("human_focus_questions") or []
    if focus:
        lines.append("")
        lines.append("**Human Focus Checklist:**")
        for idx, q in enumerate(focus[:3], start=1):
            lines.append(f"{idx}. {q}")

    return "\n".join(lines)


def format_tier1_notify_summary(analysis: dict[str, Any]) -> str:
    """Build a short single-line safety summary for owner action notifications."""
    dec = analysis.get("decisions")
    audit = analysis.get("audit") or {}
    det = analysis.get("deterministic") or {}
    parts: list[str] = [f"blast={det.get('blast_radius') or 'unknown'}"]
    if isinstance(dec, dict) and isinstance(dec.get("safety_score"), (int, float)):
        parts.append(f"score={float(dec['safety_score']):.1f}/5")
    else:
        parts.append("decisions=n/a")
    hard_blocks = det.get("hard_blocks") or []
    if hard_blocks:
        parts.append(f"hard_block={hard_blocks[0]}")
    focus = audit.get("human_focus_questions") or []
    if focus:
        parts.append(f"focus={str(focus[0])[:100]}")
    return "; ".join(parts)
