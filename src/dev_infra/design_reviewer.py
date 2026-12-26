"""Read-only Design Reviewer (Tier 2/3 auto-promotion) and 1-Pass Technical Arbiter."""

from __future__ import annotations

from pathlib import Path
import subprocess
from typing import Any, Callable, Optional

from dev_infra.autofix_worker import _invoke_phase, validate_diff_guardrails
from dev_infra.config import load_project_config


def _read_optional_doc(repo: Path, relpath: str, *, max_chars: int = 4000) -> str:
    full = repo / relpath
    if not full.is_file():
        return ""
    try:
        return full.read_text(encoding="utf-8", errors="replace")[:max_chars]
    except OSError:
        return ""


def review_design(
    repo: Path,
    issue: dict[str, Any],
    design_markdown: str,
    *,
    agy_bin: str = "agy",
    decisions_fn: Optional[Callable[..., Optional[dict[str, Any]]]] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Validate an auto:design proposal against docs/PRD.md and docs/DECISIONS.md (strictly read-only)."""
    cfg = load_project_config(repo)
    raw_labels = issue.get("labels") or []
    labels = {lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in raw_labels}
    if "risk:high" in labels:
        return {
            "verdict": "needs_human",
            "reason": "risk_high_requires_owner",
            "summary": "High-risk design requires explicit owner /approve-design.",
            "child_slices": [],
        }

    prd = _read_optional_doc(cfg.repo_root, "docs/PRD.md")
    decisions_doc = _read_optional_doc(cfg.repo_root, "docs/DECISIONS.md")
    if decisions_fn is not None or (cfg.decisions.enabled and cfg.decisions.enable_design_fast_path):
        from dev_infra import decisions

        fp_fn = decisions_fn or decisions.evaluate_design_fast_path
        fast = fp_fn(
            cfg,
            issue=issue,
            design_markdown=design_markdown,
            prd_text=prd,
            decisions_text=decisions_doc,
        )
        if isinstance(fast, dict) and fast.get("verdict") in ("promote", "needs_human"):
            return fast

    prompt = (
        f"[Issue #{issue.get('number', 0)} | design_review] {issue.get('title', '')}\n\n"
        "Read-only check against PRD and Architecture Decisions. Do NOT edit files. "
        "Escalate to 'needs_human' if the design touches auth/secrets/migrations/paid APIs/high-risk paths. "
        "Return JSON {verdict:'promote'|'needs_human',summary,reason,child_slices:[{title,body}]}.\n\n"
        f"PRD:\n{prd}\n\nDecisions:\n{decisions_doc}\n\nProposal:\n{design_markdown}"
    )
    out = _invoke_phase(cfg.repo_root, cfg, "design_review", prompt, agy_bin=agy_bin, runner=runner)
    validate_diff_guardrails(cfg.repo_root, cfg, base_ref="HEAD", phase="design", runner=runner)
    verdict = "promote" if str(out.get("verdict") or "").strip().lower() == "promote" else "needs_human"
    return {
        "verdict": verdict,
        "reason": str(out.get("reason") or ("aligned_with_prd" if verdict == "promote" else "needs_owner_review")),
        "summary": str(out.get("summary") or ""),
        "child_slices": list(out.get("child_slices") or []) if isinstance(out.get("child_slices"), list) else [],
    }


def run_arbiter(
    repo: Path,
    *,
    pr_number: int,
    finding: dict[str, Any],
    coder_dispute: str,
    diff_summary: str = "",
    agy_bin: str = "agy",
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Single read-only tie-breaker pass resolving technical disputes before escalating spec ambiguity."""
    cfg = load_project_config(repo)
    prd = _read_optional_doc(cfg.repo_root, "docs/PRD.md")
    prompt = (
        f"[PR #{pr_number} | arbiter]\n\n"
        "Strictly read-only 1-pass technical arbitration. Do NOT edit files. "
        "Choose 'coder_fix' if clearly a technical defect, 'reviewer_waive' if clearly out-of-scope/incorrect critique, "
        "or 'needs_human' if genuinely ambiguous in product spec. "
        "Return JSON {resolution:'coder_fix'|'reviewer_waive'|'needs_human',directive,owner_question,options:[str]}.\n\n"
        f"PRD:\n{prd}\n\nFinding:\n{finding}\n\nCoder dispute:\n{coder_dispute}\n\nDiff summary:\n{diff_summary}"
    )
    out = _invoke_phase(cfg.repo_root, cfg, "arbiter", prompt, agy_bin=agy_bin, runner=runner)
    validate_diff_guardrails(cfg.repo_root, cfg, base_ref="HEAD", phase="design", runner=runner)
    resolution = str(out.get("resolution") or "needs_human").strip().lower()
    if resolution not in ("coder_fix", "reviewer_waive", "needs_human"):
        resolution = "needs_human"
    options = [str(x) for x in (out.get("options") or []) if isinstance(x, str) and x.strip()]
    return {
        "resolution": resolution,
        "directive": str(out.get("directive") or ""),
        "owner_question": str(out.get("owner_question") or ""),
        "options": options[:3],
    }
