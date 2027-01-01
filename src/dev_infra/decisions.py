"""Zero-dependency Gemini Decisions API (gemini-decision-2) client and workflow evaluators."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any, Callable, Optional, Sequence
import urllib.error
import urllib.request

from dev_infra.commit_safety import scan_content
from dev_infra.config import DecisionsConfig, ProjectConfig, load_project_config
from dev_infra.fs import StorageError, read_private

DEFAULT_CONFIG_PATH = Path.home() / ".config/dev-infra/gemini-decisions.json"

TransportFn = Callable[[str, dict[str, str], dict[str, Any], float], dict[str, Any]]


def _resolve_config_path(explicit: Optional[Path] = None) -> Path:
    if explicit is not None:
        return Path(explicit).expanduser()
    env_path = os.environ.get("DEV_INFRA_DECISIONS_CONFIG", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    return DEFAULT_CONFIG_PATH


def load_api_key(config_path: Optional[Path] = None) -> tuple[Optional[str], str]:
    """Load Gemini API key from env or owner-only 0600 JSON file; never log or leak key."""
    if os.environ.get("DEV_INFRA_DISABLE_DECISIONS_API") == "1":
        return None, "disabled_by_env"
    env_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if env_key:
        return env_key, "env"
    path = _resolve_config_path(config_path)
    try:
        present = path.exists() or path.is_symlink()
    except PermissionError:
        return None, "permission_denied"
    except OSError:
        return None, "invalid_config"
    if not present:
        return None, "unconfigured"
    try:
        raw = json.loads(read_private(path))
    except (OSError, ValueError, TypeError, StorageError) as exc:
        if isinstance(exc, PermissionError) or isinstance(exc.__cause__, PermissionError):
            return None, "permission_denied"
        return None, "invalid_config"
    if not isinstance(raw, dict):
        return None, "invalid_config"
    if raw.get("enabled") is False:
        return None, "disabled_by_config"
    key = raw.get("api_key")
    if isinstance(key, str) and key.strip():
        return key.strip(), "config_file"
    return None, "invalid_config"


def _http_post_json(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout: float,
) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("Expected JSON object response from Decisions API")
    return parsed


def create_decisions(
    input_text: str,
    questions: dict[str, dict[str, Any]],
    *,
    cfg: Optional[ProjectConfig] = None,
    model: Optional[str] = None,
    endpoint: Optional[str] = None,
    timeout_seconds: Optional[float] = None,
    api_key: Optional[str] = None,
    config_path: Optional[Path] = None,
    transport: Optional[TransportFn] = None,
) -> dict[str, Any]:
    """Call POST /v1beta/decisions with fail-closed commit-safety scrubbing and zero key leakage."""
    dec_cfg = cfg.decisions if cfg is not None else DecisionsConfig()
    eff_model = (model or dec_cfg.model).strip()
    eff_endpoint = (endpoint or dec_cfg.endpoint).strip()
    if not eff_endpoint.startswith("https://"):
        return {"ok": False, "error": "invalid_endpoint"}
    eff_timeout = float(timeout_seconds if timeout_seconds is not None else dec_cfg.timeout_seconds)
    max_chars = int(dec_cfg.max_input_chars)
    truncated = str(input_text or "")[:max_chars]

    findings = scan_content("<content>", truncated.encode("utf-8"), cfg=cfg, check_path_allowlist=False)
    if findings:
        return {
            "ok": False,
            "error": "outgoing_input_unsafe",
            "findings": [f.rule for f in findings[:5]],
        }

    if api_key is not None and api_key.strip():
        eff_key = api_key.strip()
    else:
        loaded_key, source = load_api_key(config_path)
        if not loaded_key:
            return {"ok": False, "error": "unconfigured" if source == "unconfigured" else source}
        eff_key = loaded_key

    payload = {
        "model": eff_model,
        "input": truncated,
        "questions": questions,
    }
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": eff_key,
    }
    send_fn = transport or _http_post_json
    try:
        resp = send_fn(eff_endpoint, headers, payload, eff_timeout)
    except Exception as exc:
        return {"ok": False, "error": f"request_failed: {type(exc).__name__}"}

    if not isinstance(resp, dict):
        return {"ok": False, "error": "invalid_response"}
    answers = resp.get("answers")
    if not isinstance(answers, dict):
        return {"ok": False, "error": "missing_answers"}
    return {"ok": True, "model": eff_model, "answers": dict(answers)}


def _answer_float(ans: Any, key: str, default: float = 0.0) -> float:
    if not isinstance(ans, dict):
        return default
    raw = ans.get(key)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return default
    return float(raw)


def _answer_str(ans: Any, key: str) -> str:
    if not isinstance(ans, dict):
        return ""
    raw = ans.get(key)
    return str(raw).strip() if raw is not None else ""


def _answer_prob(ans: Any, option: str) -> float:
    if not isinstance(ans, dict):
        return 0.0
    probs = ans.get("probabilities")
    if not isinstance(probs, dict):
        return 0.0
    raw = probs.get(option)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return 0.0
    return float(raw)


def evaluate_issue_triage(
    cfg: ProjectConfig,
    issue: dict[str, Any],
    *,
    prd_text: str = "",
    api_key: Optional[str] = None,
    config_path: Optional[Path] = None,
    transport: Optional[TransportFn] = None,
) -> Optional[dict[str, Any]]:
    """Stage 1: Semantically route untriaged owner issue and detect hidden Tier 1 risk."""
    if not (cfg.decisions.enabled and cfg.decisions.enable_triage):
        return None
    raw_labels = [lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in (issue.get("labels") or [])]
    input_text = (
        f"Project: {cfg.project}\n"
        f"PRD:\n{prd_text[:4000]}\n\n"
        f"Issue #{issue.get('number', 0)}: {issue.get('title', '')}\n"
        f"Labels: {', '.join(raw_labels) or 'none'}\n"
        f"Body:\n{issue.get('body', '')}"
    )
    questions = {
        "route": {
            "type": "choice",
            "instructions": "Which autonomous queue should handle this issue?",
            "criteria": {
                "auto_ready": "Clear, bounded bug fix or feature with verifiable acceptance criteria and low/medium risk.",
                "auto_design": "Needs design scoping, slicing, or touches ambiguous product behavior.",
                "needs_human": "Touches auth, secrets, destructive migrations, paid APIs, or requires owner judgment.",
            },
        },
        "risk_tier": {
            "type": "choice",
            "instructions": "What is the risk tier of this issue?",
            "criteria": {
                "high": "Auth, credentials, permissions, security boundaries, destructive DB migrations, billing/paid APIs, or infra config.",
                "medium": "Standard feature or multi-file logic change with reversible behavior.",
                "low": "Small isolated bug fix, test, or doc change with minimal blast radius.",
            },
        },
        "work_kind": {
            "type": "choice",
            "instructions": "What kind of engineering work is this?",
            "criteria": {
                "bug": "Fixes incorrect existing behavior or regression.",
                "feature": "Adds new user-facing or CLI capability.",
                "chore": "Refactoring, tooling, tests, or documentation.",
            },
        },
        "has_verifiable_spec": {
            "type": "noul",
            "instructions": "Does the issue provide enough concrete, verifiable specification to write acceptance tests directly?",
        },
    }
    res = create_decisions(
        input_text,
        questions,
        cfg=cfg,
        api_key=api_key,
        config_path=config_path,
        transport=transport,
    )
    if not res.get("ok"):
        return None

    answers = res["answers"]
    min_conf = cfg.decisions.min_confidence
    risk_thr = cfg.decisions.risk_threshold
    route = answers.get("route")
    risk = answers.get("risk_tier")
    kind = answers.get("work_kind")
    spec = answers.get("has_verifiable_spec")

    is_high_risk = (
        (_answer_str(risk, "choice") == "high" and _answer_float(risk, "confidence") >= min_conf)
        or _answer_prob(risk, "high") >= risk_thr
    )
    extra_labels: list[str] = []
    if is_high_risk:
        target_label = "auto:design"
        extra_labels.append("risk:high")
    elif (
        _answer_str(route, "choice") == "auto_ready"
        and _answer_float(route, "confidence") >= min_conf
        and _answer_float(spec, "noul") >= 0.5
        and _answer_float(spec, "confidence") >= min_conf
    ):
        target_label = "auto:ready"
    else:
        target_label = "auto:design"

    if _answer_str(kind, "choice") == "feature" and _answer_float(kind, "confidence") >= min_conf:
        extra_labels.append("type:feature")
    if (
        not is_high_risk
        and _answer_str(risk, "choice") == "low"
        and _answer_float(risk, "confidence") >= min_conf
    ):
        extra_labels.append("risk:low")

    return {"target_label": target_label, "extra_labels": extra_labels, "answers": answers}


def evaluate_pr_safety_gate(
    cfg: ProjectConfig,
    *,
    pr_title: str,
    pr_diff: str,
    changed_files: Sequence[str],
    prd_text: str = "",
    api_key: Optional[str] = None,
    config_path: Optional[Path] = None,
    transport: Optional[TransportFn] = None,
) -> Optional[dict[str, Any]]:
    """Stage 2: Monotonic semantic pre-ship safety gate (may only tighten to Tier 1)."""
    if not (cfg.decisions.enabled and cfg.decisions.enable_pre_ship_gate):
        return None
    input_text = (
        f"Project: {cfg.project}\n"
        f"PR Title: {pr_title}\n"
        f"Changed files: {', '.join(changed_files)}\n"
        f"PRD:\n{prd_text[:3000]}\n\n"
        f"Diff:\n{pr_diff}"
    )
    questions = {
        "touches_auth_or_secrets": {
            "type": "noul",
            "instructions": "Does this diff modify authentication, authorization, credentials, token handling, or secret exposure?",
        },
        "destructive_migration_or_data_loss": {
            "type": "noul",
            "instructions": "Does this diff perform a destructive schema migration, bulk deletion, or irreversible data mutation?",
        },
        "weakens_or_bypasses_tests": {
            "type": "noul",
            "instructions": "Does this diff weaken, delete, skip, or bypass tests, assertions, or security checks?",
        },
        "introduces_paid_external_api": {
            "type": "noul",
            "instructions": "Does this diff add calls to a new paid external API or metered cloud service?",
        },
        "matches_issue_scope": {
            "type": "noul",
            "instructions": "Is the diff tightly scoped to the PR title and expected project behavior?",
        },
        "semantic_risk_tier": {
            "type": "choice",
            "instructions": "Classify the true semantic risk tier of this diff.",
            "criteria": {
                "tier_1": "High risk requiring explicit human approval before merge.",
                "tier_2": "Standard reversible feature change.",
                "tier_3": "Small, safe, low-risk fix or refactor.",
            },
        },
    }
    res = create_decisions(
        input_text,
        questions,
        cfg=cfg,
        api_key=api_key,
        config_path=config_path,
        transport=transport,
    )
    if not res.get("ok"):
        return None

    answers = res["answers"]
    min_conf = cfg.decisions.min_confidence
    risk_thr = cfg.decisions.risk_threshold
    reasons: list[str] = []
    for key in (
        "touches_auth_or_secrets",
        "destructive_migration_or_data_loss",
        "weakens_or_bypasses_tests",
        "introduces_paid_external_api",
    ):
        ans = answers.get(key)
        prob = _answer_float(ans, "noul")
        if prob >= risk_thr and _answer_float(ans, "confidence") >= min_conf:
            reasons.append(f"{key}={prob:.2f}")

    scope_ans = answers.get("matches_issue_scope")
    scope_prob = _answer_float(scope_ans, "noul", default=1.0)
    if scope_prob <= (1.0 - risk_thr) and _answer_float(scope_ans, "confidence") >= min_conf:
        reasons.append(f"out_of_scope={scope_prob:.2f}")

    sem_tier = answers.get("semantic_risk_tier")
    if _answer_str(sem_tier, "choice") == "tier_1" and _answer_float(sem_tier, "confidence") >= min_conf:
        reasons.append("semantic_risk_tier=tier_1")

    return {"upgrade_to_tier1": bool(reasons), "reasons": reasons, "answers": answers}


def evaluate_design_fast_path(
    cfg: ProjectConfig,
    *,
    issue: dict[str, Any],
    design_markdown: str,
    prd_text: str = "",
    decisions_text: str = "",
    api_key: Optional[str] = None,
    config_path: Optional[Path] = None,
    transport: Optional[TransportFn] = None,
) -> Optional[dict[str, Any]]:
    """Stage 3: Fast-path design promotion/escalation before invoking generative agy."""
    if not (cfg.decisions.enabled and cfg.decisions.enable_design_fast_path):
        return None
    input_text = (
        f"Project: {cfg.project}\n"
        f"Issue #{issue.get('number', 0)}: {issue.get('title', '')}\n\n"
        f"PRD:\n{prd_text[:4000]}\n\n"
        f"Architecture Decisions:\n{decisions_text[:4000]}\n\n"
        f"Proposed Design:\n{design_markdown}"
    )
    questions = {
        "aligned_with_prd": {
            "type": "noul",
            "instructions": "Is the proposed design clearly aligned with the PRD goals and constraints?",
        },
        "conflicts_with_decisions": {
            "type": "noul",
            "instructions": "Does the proposed design contradict existing Architecture Decisions?",
        },
        "touches_tier1_risk": {
            "type": "noul",
            "instructions": "Does the proposed design touch auth, secrets, destructive migrations, paid APIs, or high-risk paths?",
        },
        "needs_slicing": {
            "type": "noul",
            "instructions": "Should this design be split into multiple child feature slice issues instead of one PR?",
        },
        "verdict": {
            "type": "choice",
            "instructions": "Should this design be promoted automatically or escalated to the human owner?",
            "criteria": {
                "promote": "Safe, aligned, bounded, and ready to implement without owner approval.",
                "needs_human": "High-risk, conflicting, or requires owner product/security decision.",
            },
        },
    }
    res = create_decisions(
        input_text,
        questions,
        cfg=cfg,
        api_key=api_key,
        config_path=config_path,
        transport=transport,
    )
    if not res.get("ok"):
        return None

    answers = res["answers"]
    min_conf = cfg.decisions.min_confidence
    risk_thr = cfg.decisions.risk_threshold

    t1 = answers.get("touches_tier1_risk")
    conf_dec = answers.get("conflicts_with_decisions")
    verdict = answers.get("verdict")
    slicing = answers.get("needs_slicing")
    aligned = answers.get("aligned_with_prd")

    if (
        (_answer_float(t1, "noul") >= risk_thr and _answer_float(t1, "confidence") >= min_conf)
        or (_answer_float(conf_dec, "noul") >= risk_thr and _answer_float(conf_dec, "confidence") >= min_conf)
        or (_answer_str(verdict, "choice") == "needs_human" and _answer_float(verdict, "confidence") >= min_conf)
    ):
        return {
            "verdict": "needs_human",
            "reason": "decisions_tier1_or_conflict",
            "summary": "Escalated by Gemini Decision 2 design gate.",
            "child_slices": [],
            "fast_path": True,
        }

    if _answer_float(slicing, "noul") >= 0.5 or _answer_float(slicing, "confidence") < min_conf:
        return None

    if (
        _answer_str(verdict, "choice") == "promote"
        and _answer_float(verdict, "confidence") >= min_conf
        and _answer_float(aligned, "noul") >= 0.5
        and _answer_float(aligned, "confidence") >= min_conf
    ):
        return {
            "verdict": "promote",
            "reason": "decisions_fast_path_aligned",
            "summary": "Promoted via Gemini Decision 2 fast-path.",
            "child_slices": [],
            "fast_path": True,
        }
    return None


def evaluate_scout_proposal(
    cfg: ProjectConfig,
    *,
    proposal: dict[str, Any],
    existing_titles: Sequence[str],
    prd_text: str = "",
    api_key: Optional[str] = None,
    config_path: Optional[Path] = None,
    transport: Optional[TransportFn] = None,
) -> Optional[dict[str, Any]]:
    """Stage 4: Score and semantically deduplicate Proactive Scout candidate proposals."""
    if not (cfg.decisions.enabled and cfg.decisions.enable_scout_filter):
        return None
    input_text = (
        f"Project: {cfg.project}\n"
        f"PRD:\n{prd_text[:3000]}\n\n"
        f"Existing Issue Titles:\n{json.dumps(list(existing_titles)[:50])}\n\n"
        f"Candidate Proposal:\n"
        f"Title: {proposal.get('title', '')}\n"
        f"Kind: {proposal.get('kind', '')}\n"
        f"Risk: {proposal.get('risk', '')}\n"
        f"Body:\n{proposal.get('body', '')}"
    )
    score_criteria = {
        "1": "Very poor / not actionable",
        "2": "Low value or too vague/large",
        "3": "Solid, actionable, reasonably bounded",
        "4": "High value and tightly bounded",
        "5": "Critical, crystal-clear, minimal blast radius",
    }
    questions = {
        "is_duplicate": {
            "type": "noul",
            "instructions": "Is this candidate semantically duplicating any existing issue title?",
        },
        "is_tier1_risk": {
            "type": "noul",
            "instructions": "Does this proposal involve auth, secrets, destructive migrations, paid APIs, or high-risk config?",
        },
        "value_score": {
            "type": "score",
            "instructions": "Rate the engineering/product value of this task for the project.",
            "criteria": score_criteria,
        },
        "boundedness_score": {
            "type": "score",
            "instructions": "Rate how tightly bounded and independently shippable this task is in one PR.",
            "criteria": score_criteria,
        },
    }
    res = create_decisions(
        input_text,
        questions,
        cfg=cfg,
        api_key=api_key,
        config_path=config_path,
        transport=transport,
    )
    if not res.get("ok"):
        return None

    answers = res["answers"]
    min_conf = cfg.decisions.min_confidence
    risk_thr = cfg.decisions.risk_threshold
    dup_ans = answers.get("is_duplicate")
    t1_ans = answers.get("is_tier1_risk")
    dup = _answer_float(dup_ans, "noul") >= risk_thr and _answer_float(dup_ans, "confidence") >= min_conf
    val = _answer_float(answers.get("value_score"), "score", default=0.0)
    bnd = _answer_float(answers.get("boundedness_score"), "score", default=0.0)
    min_score = float(cfg.decisions.scout_min_score)
    keep = (not dup) and (val >= min_score) and (bnd >= min_score)
    upgrade_risk_high = _answer_float(t1_ans, "noul") >= risk_thr and _answer_float(t1_ans, "confidence") >= min_conf
    return {
        "keep": keep,
        "upgrade_risk_high": upgrade_risk_high,
        "value_score": val,
        "boundedness_score": bnd,
        "answers": answers,
    }


def evaluate_tier1_safety_check(
    cfg: ProjectConfig,
    *,
    pr_title: str,
    pr_diff: str,
    changed_files: Sequence[str],
    det_triggers: Sequence[str] = (),
    det_hard_blocks: Sequence[str] = (),
    prd_text: str = "",
    api_key: Optional[str] = None,
    config_path: Optional[Path] = None,
    transport: Optional[TransportFn] = None,
) -> Optional[dict[str, Any]]:
    """Stage 5: Calibrated Tier 1 safety check deciding auto_waive_safe vs require_human vs block_and_fix."""
    if not (cfg.decisions.enabled and cfg.decisions.enable_tier1_safety_check):
        return None
    input_text = (
        f"Project: {cfg.project}\n"
        f"PR Title: {pr_title}\n"
        f"Changed files: {', '.join(changed_files)}\n"
        f"Deterministic triggers: {', '.join(det_triggers) or 'none'}\n"
        f"Deterministic hard blocks: {', '.join(det_hard_blocks) or 'none'}\n"
        f"PRD:\n{prd_text[:3000]}\n\n"
        f"Diff:\n{pr_diff}"
    )
    score_criteria = {
        "1": "Dangerous / exploitable / irreversible data or security risk",
        "2": "High risk with significant blast radius or missing safety guarantees",
        "3": "Moderate risk requiring careful human inspection",
        "4": "Low risk and reversible, minor ambiguity worth noting",
        "5": "Trivially reversible, zero security/privilege/data risk, strictly bounded",
    }
    questions = {
        "is_trivially_reversible": {
            "type": "noul",
            "instructions": "Can this change be completely and cleanly undone with a single git revert without lasting side effects?",
        },
        "introduces_security_or_privilege_regression": {
            "type": "noul",
            "instructions": "Does this diff weaken guards, access checks, permissions, input validation, or secret handling?",
        },
        "touches_auth_or_secrets": {
            "type": "noul",
            "instructions": (
                "Does this diff modify authentication, authorization, credentials, keychain/secrets custody, "
                "or payment/money-movement execution (excluding purely additive, read-only local ledger/analytics logic)?"
            ),
        },
        "has_irreversible_data_or_external_effect": {
            "type": "noul",
            "instructions": "Does this diff perform irreversible data loss, destructive migration, real-money movement, or irreversible external state mutation?",
        },
        "workflow_or_ci_privilege_escalation": {
            "type": "noul",
            "instructions": "Does this diff expand CI/GitHub Actions privileges, triggers (e.g. pull_request_target), or secret access?",
        },
        "safety_score": {
            "type": "score",
            "instructions": "Rate overall safety and reversibility of auto-merging this Tier 1 PR without human review.",
            "criteria": score_criteria,
        },
        "tier1_decision": {
            "type": "choice",
            "instructions": "Should this Tier 1 PR be auto-waived, held for human review, or blocked for fixes?",
            "criteria": {
                "auto_waive_safe": "Trivially reversible, additive/bounded domain logic with zero security/privilege/auth/secrets/irreversible-data risk, safe to auto-ship.",
                "require_human": "Needs targeted human judgment or touches sensitive areas without clear violation.",
                "block_and_fix": "Contains a concrete security, privilege, guard-weakening, or destructive hazard that must be fixed.",
            },
        },
    }
    res = create_decisions(
        input_text,
        questions,
        cfg=cfg,
        api_key=api_key,
        config_path=config_path,
        transport=transport,
    )
    if not res.get("ok"):
        return None

    answers = res["answers"]
    min_conf = cfg.decisions.tier1_min_confidence
    min_score = cfg.decisions.tier1_min_safety_score
    max_hazard = cfg.decisions.tier1_max_hazard_prob
    risk_thr = cfg.decisions.risk_threshold
    base_conf = cfg.decisions.min_confidence

    block_hazard_keys = (
        "introduces_security_or_privilege_regression",
        "has_irreversible_data_or_external_effect",
        "workflow_or_ci_privilege_escalation",
    )
    waiver_hazard_keys = block_hazard_keys + ("touches_auth_or_secrets",)
    hazard_probs = {k: _answer_float(answers.get(k), "noul", default=1.0) for k in waiver_hazard_keys}
    block_reasons: list[str] = []
    for k in block_hazard_keys:
        ans = answers.get(k)
        if hazard_probs[k] >= risk_thr and _answer_float(ans, "confidence") >= base_conf:
            block_reasons.append(f"{k}={hazard_probs[k]:.2f}")

    dec_ans = answers.get("tier1_decision")
    dec_choice = _answer_str(dec_ans, "choice")
    dec_conf = _answer_float(dec_ans, "confidence")
    if dec_choice == "block_and_fix" and dec_conf >= base_conf:
        block_reasons.append(f"tier1_decision=block_and_fix ({dec_conf:.2f})")

    rev_ans = answers.get("is_trivially_reversible")
    rev_prob = _answer_float(rev_ans, "noul", default=0.0)
    rev_conf = _answer_float(rev_ans, "confidence")
    safety_score = _answer_float(answers.get("safety_score"), "score", default=0.0)

    fail_reasons: list[str] = []
    if dec_choice != "auto_waive_safe":
        fail_reasons.append(f"decision_choice:{dec_choice or 'missing'}")
    if dec_conf < min_conf:
        fail_reasons.append(f"decision_confidence:{dec_conf:.2f}<{min_conf:.2f}")
    if safety_score < min_score:
        fail_reasons.append(f"safety_score:{safety_score:.2f}<{min_score:.2f}")
    if rev_prob < (1.0 - max_hazard) or rev_conf < min_conf:
        fail_reasons.append(f"reversibility:{rev_prob:.2f}@{rev_conf:.2f}")
    for k in waiver_hazard_keys:
        h_conf = _answer_float(answers.get(k), "confidence")
        if hazard_probs[k] > max_hazard or h_conf < base_conf:
            fail_reasons.append(f"hazard_{k}:{hazard_probs[k]:.2f}@{h_conf:.2f}")

    block_and_fix = bool(block_reasons)
    safe_to_waive = (not block_and_fix) and (not fail_reasons)
    return {
        "safe_to_waive": safe_to_waive,
        "block_and_fix": block_and_fix,
        "safety_score": safety_score,
        "decision_choice": dec_choice,
        "decision_confidence": dec_conf,
        "reversible_prob": rev_prob,
        "hazard_probs": hazard_probs,
        "block_reasons": block_reasons,
        "fail_reasons": fail_reasons,
        "answers": answers,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Gemini Decisions API (gemini-decision-2) integration CLI.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_status = sub.add_parser("status", help="Show sanitized decisions configuration and key source")
    p_status.add_argument("--repo", default=".")
    p_status.add_argument("--config", default=None)

    p_check = sub.add_parser("check", help="Preview or execute a decisions check against input text")
    p_check.add_argument("--repo", default=".")
    p_check.add_argument("--text", required=True)
    p_check.add_argument("--questions-json", default=None)
    p_check.add_argument("--config", default=None)
    p_check.add_argument("--dry-run", action="store_true")

    p_t1 = sub.add_parser("tier1-check", help="Analyze a local diff or PR against Tier 1 safety gates")
    p_t1.add_argument("--repo", default=".")
    p_t1.add_argument("--base", default=None)
    p_t1.add_argument("--pr", type=int, default=None)
    p_t1.add_argument("--config", default=None)
    p_t1.add_argument("--dry-run", action="store_true")
    p_t1.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    cfg = load_project_config(Path(args.repo).resolve())
    cfg_path = Path(args.config).expanduser() if args.config else None

    if args.cmd == "status":
        key, source = load_api_key(cfg_path)
        print(
            json.dumps(
                {
                    "project": cfg.project,
                    "enabled": cfg.decisions.enabled,
                    "model": cfg.decisions.model,
                    "endpoint": cfg.decisions.endpoint,
                    "min_confidence": cfg.decisions.min_confidence,
                    "risk_threshold": cfg.decisions.risk_threshold,
                    "tier1_min_confidence": cfg.decisions.tier1_min_confidence,
                    "tier1_min_safety_score": cfg.decisions.tier1_min_safety_score,
                    "tier1_max_hazard_prob": cfg.decisions.tier1_max_hazard_prob,
                    "key_configured": bool(key),
                    "key_source": source,
                    "stages": {
                        "triage": cfg.decisions.enable_triage,
                        "pre_ship_gate": cfg.decisions.enable_pre_ship_gate,
                        "design_fast_path": cfg.decisions.enable_design_fast_path,
                        "scout_filter": cfg.decisions.enable_scout_filter,
                        "tier1_safety_check": cfg.decisions.enable_tier1_safety_check,
                    },
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "tier1-check":
        import subprocess

        from dev_infra import tier1_safety
        from dev_infra.config import matches_any_path
        from dev_infra.ship_pr import resolve_gh_bin

        base_ref = args.base or cfg.default_branch
        pr_title = f"diff against {base_ref}"
        labels: list[str] = []
        changed_files: list[str] = []
        non_test_loc = 0
        pr_diff = ""

        if args.pr is not None:
            if not cfg.repo:
                print(json.dumps({"error": "missing_repo_slug"}))
                return 1
            gh = resolve_gh_bin()
            view_proc = subprocess.run(
                [gh, "pr", "view", str(args.pr), "--repo", cfg.repo, "--json", "title,labels,files"],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            pr_meta = json.loads(view_proc.stdout or "{}")
            pr_title = str(pr_meta.get("title") or pr_title)
            labels = [lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in (pr_meta.get("labels") or [])]
            files = pr_meta.get("files") or []
            changed_files = [str(f.get("path") or "") for f in files if isinstance(f, dict) and f.get("path")]
            non_test_loc = sum(
                (int(f.get("additions") or 0) + int(f.get("deletions") or 0))
                for f in files
                if isinstance(f, dict) and not matches_any_path(str(f.get("path") or ""), cfg.autofix.test_path_prefixes)
            )
            diff_proc = subprocess.run(
                [gh, "pr", "diff", str(args.pr), "--repo", cfg.repo],
                cwd=cfg.repo_root,
                check=False,
                capture_output=True,
                text=True,
            )
            pr_diff = diff_proc.stdout if diff_proc.returncode == 0 else ""
        else:
            names_proc = subprocess.run(
                ["git", "diff", "--name-only", f"{base_ref}...HEAD"],
                cwd=cfg.repo_root,
                check=False,
                capture_output=True,
                text=True,
            )
            changed_files = [ln.strip() for ln in (names_proc.stdout or "").splitlines() if ln.strip()]
            numstat_proc = subprocess.run(
                ["git", "diff", "--numstat", f"{base_ref}...HEAD"],
                cwd=cfg.repo_root,
                check=False,
                capture_output=True,
                text=True,
            )
            for ln in (numstat_proc.stdout or "").splitlines():
                parts = ln.split("\t")
                if len(parts) < 3 or matches_any_path(parts[2], cfg.autofix.test_path_prefixes):
                    continue
                if parts[0].isdigit():
                    non_test_loc += int(parts[0])
                if parts[1].isdigit():
                    non_test_loc += int(parts[1])
            diff_proc = subprocess.run(
                ["git", "diff", f"{base_ref}...HEAD"],
                cwd=cfg.repo_root,
                check=False,
                capture_output=True,
                text=True,
            )
            pr_diff = diff_proc.stdout if diff_proc.returncode == 0 else ""

        det = tier1_safety.scan_tier1_hazards(changed_files, pr_diff, labels, non_test_loc, cfg)
        dec = None
        if not args.dry_run:
            dec = evaluate_tier1_safety_check(
                cfg,
                pr_title=pr_title,
                pr_diff=pr_diff,
                changed_files=changed_files,
                det_triggers=det["triggers"],
                det_hard_blocks=det["hard_blocks"],
                config_path=cfg_path,
            )
        decision = (
            "block_and_fix"
            if (det["block_and_fix_hazards"] or (dec is not None and dec.get("block_and_fix")))
            else "require_human"
        )
        payload = {
            "dry_run": args.dry_run,
            "decision": decision,
            "changed_files": changed_files,
            "non_test_loc": non_test_loc,
            "deterministic": det,
            "decisions": dec,
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            audit_stub = {"safety_verdict": "skipped_cli", "reversibility": "unknown", "risk_summary": "CLI tier1-check (no agy audit run)"}
            print(tier1_safety.format_tier1_brief({"decision": decision, "deterministic": det, "audit": audit_stub, "decisions": dec}))
        return 1 if decision == "block_and_fix" else 0

    questions = (
        json.loads(args.questions_json)
        if args.questions_json
        else {
            "is_high_risk": {
                "type": "noul",
                "instructions": "Does this text describe a high-risk security, auth, migration, or billing change?",
            },
            "work_kind": {
                "type": "choice",
                "instructions": "Classify the request type.",
                "criteria": {
                    "bug": "Bug fix or regression.",
                    "feature": "New capability.",
                    "chore": "Maintenance, docs, or tests.",
                },
            },
        }
    )
    if args.dry_run:
        findings = scan_content("<content>", args.text.encode("utf-8"), cfg=cfg, check_path_allowlist=False)
        print(
            json.dumps(
                {
                    "dry_run": True,
                    "model": cfg.decisions.model,
                    "endpoint": cfg.decisions.endpoint,
                    "commit_safety_ok": not findings,
                    "input_chars": min(len(args.text), cfg.decisions.max_input_chars),
                    "questions": list(questions.keys()),
                },
                indent=2,
            )
        )
        return 0 if not findings else 1

    res = create_decisions(args.text, questions, cfg=cfg, config_path=cfg_path)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 1
