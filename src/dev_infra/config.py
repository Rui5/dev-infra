"""Declarative per-repository configuration loader for .dev-infra.json."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Optional, Sequence

from dev_infra.fs import StorageError, atomic_private_json, read_private

CONFIG_FILENAME = ".dev-infra.json"
DEFAULT_HOST_DEFAULTS_PATH = Path.home() / ".config/dev-infra/defaults.json"
DEFAULT_NEVER_AUTO_SHIP_PATHS: tuple[str, ...] = (
    "plugins/devkit-infra/hooks.json",
    "src/dev_infra/fs.py",
    "src/dev_infra/commit_safety.py",
    "src/dev_infra/hooks/",
    "src/dev_infra/tier1_safety.py",
)
INHERITABLE_SECTIONS = frozenset({"guards", "roadmap", "autofix", "ops", "decisions", "proceed", "sync"})
_NON_INHERITABLE_SUBKEYS: dict[str, frozenset[str]] = {
    "guards": frozenset({"sensitive_path_segments", "extra_allowed_scripts"}),
    "roadmap": frozenset({"marker_prefix"}),
    "autofix": frozenset({"agy_project", "test_path_prefixes", "behavioral_paths"}),
    "ops": frozenset(
        {
            "launchd_prefix",
            "health_url",
            "start_command",
            "stop_command",
            "build_command",
            "migrate_command",
            "pre_deploy_snapshot_dbs",
            "app_reload_paths",
            "manual_reload_paths",
            "managed_agents",
            "autopilot_manage_deploy",
            "autopilot_manage_watchdog",
        }
    ),
    "decisions": frozenset(),
    "proceed": frozenset(),
    "sync": frozenset({"skip_files"}),
}
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_INFRA_REF_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:@[^\s]+)?$")
_HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


class ConfigError(ValueError):
    """Raised when .dev-infra.json is malformed or missing required fields."""


@dataclass(frozen=True)
class ProjectPaths:
    worktree_root: Path
    worker_checkout: Optional[Path]
    live_checkout: Optional[Path]
    data_root: Path


@dataclass(frozen=True)
class GuardConfig:
    protect_main_checkout: bool = True
    enable_command_guard: bool = True
    use_global_plugin: bool = True
    allow_worktree_dev_commands: bool = True
    allow_for_review_handoff: bool = False
    sensitive_path_segments: tuple[str, ...] = (".ssh", ".gnupg", ".aws", ".env")
    extra_allowed_binaries: tuple[str, ...] = ()
    extra_allowed_scripts: tuple[str, ...] = ()


@dataclass(frozen=True)
class CommitSafetyConfig:
    max_file_bytes: int = 512 * 1024
    allowed_top_level_paths: Optional[tuple[str, ...]] = None
    allowed_root_files: Optional[tuple[str, ...]] = None
    allowed_binary_paths: tuple[str, ...] = ()
    private_path_markers: tuple[str, ...] = ()


@dataclass(frozen=True)
class VerifyConfig:
    tier0: tuple[str, ...] = ("python3", "-m", "unittest", "discover", "-s", "tests")
    tier1: Optional[tuple[str, ...]] = None
    tier2: Optional[tuple[str, ...]] = None
    eval_cmd: Optional[tuple[str, ...]] = None
    smoke: Optional[tuple[str, ...]] = None


@dataclass(frozen=True)
class RoadmapConfig:
    path: str = "docs/ROADMAP.md"
    marker_prefix: str = "dev-infra"
    section_heading: str = "## Live GitHub Issue Tracker (Auto-Synced)"
    transient_labels: tuple[str, ...] = ("auto:in-progress",)


@dataclass(frozen=True)
class AutofixConfig:
    agy_project: Optional[str] = None
    test_path_prefixes: tuple[str, ...] = ("tests/",)
    behavioral_paths: tuple[str, ...] = ()
    max_open_auto_prs: int = 2
    max_issues_per_run: int = 1
    max_non_test_loc: int = 600
    max_fix_retries: int = 1
    max_consecutive_failures: int = 3
    phase_timeouts_seconds: dict[str, int] = field(
        default_factory=lambda: {
            "red": 600,
            "green": 900,
            "review": 480,
            "design": 450,
            "design_review": 300,
            "arbiter": 300,
            "tier1_safe_audit": 300,
            "tier1_safe_audit_secondary": 300,
            "scout": 300,
            "ci_fix": 600,
        }
    )
    phase_models: dict[str, Optional[str]] = field(
        default_factory=lambda: {"red": None, "green": None, "review": None, "design": None}
    )
    phase_efforts: dict[str, Optional[str]] = field(
        default_factory=lambda: {"red": None, "green": None, "review": None, "design": None}
    )
    coder_model: Optional[str] = None
    coder_effort: Optional[str] = None
    coder_step_up_model: Optional[str] = None
    coder_step_up_effort: Optional[str] = None
    reviewer_model: Optional[str] = None
    reviewer_effort: Optional[str] = None
    arbiter_model: Optional[str] = None
    arbiter_effort: Optional[str] = None
    max_review_rounds: int = 5
    max_stall_rounds: int = 2
    dispatch_interval_seconds: int = 45
    tier2_auto_ship: bool = False
    tier3_auto_ship: bool = False
    tier1_safe_auto_ship: bool = False
    tier1_fallback_secondary_audit: bool = True
    tier1_secondary_audit_model: Optional[str] = None
    tier1_waiver_max_non_test_loc: int = 1500
    tier3_max_non_test_loc: int = 300
    design_auto_promote: bool = True
    auto_promote_roadmap: bool = True
    auto_triage_issues: bool = False
    auto_heal_pr_ci: bool = True
    auto_heal_main_ci: bool = True
    auto_reship_safe_heals: bool = True
    max_ci_heal_attempts: int = 2
    auto_merge_fallback: bool = True
    scout_enabled: bool = False
    scout_interval_hours: int = 12
    scout_max_issues_per_day: int = 2
    scout_max_open_issues: int = 3
    scout_model: Optional[str] = None
    scout_effort: Optional[str] = None
    transient_retries: int = 2
    timezone: str = "America/Los_Angeles"
    schedule_times: tuple[str, ...] = ("04:30", "10:30", "16:30", "22:30")
    backup_quiet_start: str = "02:45"
    backup_quiet_end: str = "03:45"
    min_free_gib: int = 5

    def auto_ship_enabled_for_tier(self, tier: int) -> bool:
        """Return True if automatic merge is enabled for the given PR risk tier."""
        if tier <= 1:
            return False
        if tier == 2:
            return self.tier2_auto_ship
        if tier == 3:
            return self.tier3_auto_ship or self.tier2_auto_ship
        return False


@dataclass(frozen=True)
class OpsConfig:
    launchd_prefix: str = "org.devkit"
    remote: str = "origin"
    poll_interval_seconds: int = 120
    watchdog_interval_seconds: int = 300
    max_restarts_per_window: int = 3
    restart_window_seconds: int = 3600
    notification_cooldown_seconds: int = 1800
    restart_timeout_seconds: int = 90
    health_timeout_seconds: int = 3
    start_if_stopped: bool = True
    health_url: Optional[str] = None
    start_command: Optional[tuple[str, ...]] = None
    stop_command: Optional[tuple[str, ...]] = None
    build_command: Optional[tuple[str, ...]] = None
    migrate_command: Optional[tuple[str, ...]] = None
    pre_deploy_snapshot_dbs: tuple[str, ...] = ()
    backup_retention_count: int = 14
    max_log_bytes: int = 5 * 1024 * 1024
    auto_file_incidents: bool = False
    quiet_hours_start: str = "23:00"
    quiet_hours_end: str = "08:00"
    app_reload_paths: tuple[str, ...] = ("src/",)
    manual_reload_paths: tuple[str, ...] = ()
    managed_agents: tuple[str, ...] = ()
    timezone: str = "America/Los_Angeles"
    backup_quiet_start: str = "02:45"
    backup_quiet_end: str = "03:45"
    quarantine_files: tuple[str, ...] = ("recovery.json",)
    backup_lock_relpath: str = "backups/scheduler/job.lock"
    autopilot_manage_deploy: Optional[bool] = None
    autopilot_manage_watchdog: Optional[bool] = None


@dataclass(frozen=True)
class DecisionsConfig:
    enabled: bool = False
    model: str = "gemini-decision-2"
    endpoint: str = "https://generativelanguage.googleapis.com/v1beta/decisions"
    timeout_seconds: float = 15.0
    min_confidence: float = 0.80
    risk_threshold: float = 0.70
    max_input_chars: int = 120000
    enable_triage: bool = True
    enable_pre_ship_gate: bool = True
    enable_design_fast_path: bool = True
    enable_scout_filter: bool = True
    scout_min_score: float = 3.0
    enable_tier1_safety_check: bool = True
    tier1_min_confidence: float = 0.90
    tier1_min_safety_score: float = 4.5
    tier1_max_hazard_prob: float = 0.15


DEFAULT_PROCEED_PANEL_MODELS: tuple[str, ...] = (
    "gemini-4-neon-high",
    "claude-opus-5-5-high",
    "gemini-4-carbon-high",
)
DEFAULT_PROCEED_FAST_PANEL_MODELS: tuple[str, ...] = (
    "gemini-helium-medium",
    "claude-sonnet-5-5-medium",
    "gemini-4-carbon-medium",
)


@dataclass(frozen=True)
class ProceedConfig:
    enabled: bool = True
    enable_ask_question: bool = True
    enable_stop_questions: bool = True
    enable_command_fallback: bool = True
    enable_stage1_decisions: bool = True
    min_confidence: float = 0.85
    risk_threshold: float = 0.35
    max_continuations_per_turn: int = 3
    panel_enabled: bool = True
    panel_models: tuple[str, ...] = DEFAULT_PROCEED_PANEL_MODELS
    fast_panel_models: Optional[tuple[str, ...]] = None
    panel_timeout_seconds: int = 45
    panel_min_votes: int = 2
    max_transcript_chars: int = 12000
    arbiter_enabled: bool = True
    arbiter_model: str = "gemini-4-neon-high"
    auto_ship_review_packets: bool = True
    preferences_path: Optional[str] = None
    notify_on_escalation: bool = True
    notify_cooldown_seconds: int = 300


@dataclass(frozen=True)
class SyncConfig:
    enabled: bool = True
    infra_ref: str = "Rui5/dev-infra@v1"
    skip_files: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProjectConfig:
    repo_root: Path
    config_path: Optional[Path]
    project: str
    repo: Optional[str]
    allowed_authors: tuple[str, ...]
    default_branch: str
    paths: ProjectPaths
    guards: GuardConfig
    commit_safety: CommitSafetyConfig
    verify: VerifyConfig
    high_risk_paths: tuple[str, ...]
    roadmap: RoadmapConfig
    autofix: AutofixConfig
    ops: OpsConfig
    decisions: DecisionsConfig = field(default_factory=DecisionsConfig)
    proceed: ProceedConfig = field(default_factory=ProceedConfig)
    sync: SyncConfig = field(default_factory=SyncConfig)
    inherit_host_defaults: bool = True
    never_auto_ship_paths: tuple[str, ...] = DEFAULT_NEVER_AUTO_SHIP_PATHS


def _as_str_tuple(raw: Any, field_name: str, *, allow_none: bool = False) -> Optional[tuple[str, ...]]:
    if raw is None:
        return None if allow_none else ()
    if not isinstance(raw, list) or not all(isinstance(x, str) and x.strip() for x in raw):
        raise ConfigError(f"'{field_name}' must be a list of non-empty strings")
    return tuple(x.strip() for x in raw)


def _as_positive_int(raw: Any, field_name: str) -> int:
    if not isinstance(raw, int) or isinstance(raw, bool) or raw <= 0:
        raise ConfigError(f"'{field_name}' must be a positive integer")
    return raw


def _as_bounded_float(raw: Any, field_name: str, *, low: float, high: float) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ConfigError(f"'{field_name}' must be a number between {low} and {high}")
    val = float(raw)
    if val < low or val > high:
        raise ConfigError(f"'{field_name}' must be between {low} and {high} (got {val})")
    return val


def _validate_hhmm(raw: Any, field_name: str) -> str:
    if not isinstance(raw, str) or not _HHMM_RE.fullmatch(raw):
        raise ConfigError(f"'{field_name}' must be HH:MM (got {raw!r})")
    return raw


def find_repo_root(start: Optional[Path] = None) -> Optional[Path]:
    """Locate the enclosing Git repository root from start (default: cwd)."""
    base = Path(start).expanduser().resolve() if start is not None else Path.cwd().resolve()
    if base.is_file():
        base = base.parent
    if not base.exists():
        return None
    proc = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=base,
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return Path(proc.stdout.strip()).resolve()
    for candidate in (base, *base.parents):
        try:
            if (candidate / CONFIG_FILENAME).is_file() or (candidate / ".git").exists():
                return candidate.resolve()
        except PermissionError:
            continue
    return None


def resolve_primary_checkout(repo_hint: Path) -> Path:
    """Resolve the primary checkout root even when repo_hint is a linked git worktree."""
    hint = Path(repo_hint).resolve()
    dot_git = hint / ".git"
    if dot_git.is_dir():
        return hint
    if dot_git.is_file():
        try:
            content = dot_git.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return hint
        if content.startswith("gitdir:"):
            raw_gitdir = content[len("gitdir:") :].strip()
            gitdir = Path(raw_gitdir).expanduser()
            if not gitdir.is_absolute():
                gitdir = hint / gitdir
            gitdir = gitdir.resolve()
            if gitdir.parent.name == "worktrees" and gitdir.parent.parent.name == ".git":
                return gitdir.parent.parent.parent.resolve()
    return hint


def default_config_for_repo(repo_root: Path) -> ProjectConfig:
    """Construct sensible safe defaults when a repo has no .dev-infra.json."""
    resolved = Path(repo_root).resolve()
    slug = re.sub(r"[^a-z0-9._-]+", "-", resolved.name.lower()).strip("-") or "project"
    base_projects = resolved.parent
    return ProjectConfig(
        repo_root=resolved,
        config_path=None,
        project=slug,
        repo=None,
        allowed_authors=(),
        default_branch="main",
        paths=ProjectPaths(
            worktree_root=(base_projects / f"{slug}-work").resolve(),
            worker_checkout=None,
            live_checkout=None,
            data_root=(base_projects / f"{slug}-data").resolve(),
        ),
        guards=GuardConfig(
            protect_main_checkout=False,
            enable_command_guard=True,
            use_global_plugin=True,
            sensitive_path_segments=(f"{slug}-data", ".ssh", ".gnupg", ".aws", ".env"),
        ),
        commit_safety=CommitSafetyConfig(private_path_markers=(f"{slug}-data",)),
        verify=VerifyConfig(),
        high_risk_paths=("AGENTS.md", CONFIG_FILENAME, "configs/"),
        roadmap=RoadmapConfig(marker_prefix=slug),
        autofix=AutofixConfig(agy_project=f"{slug}-worker"),
        ops=OpsConfig(launchd_prefix=f"org.{slug}"),
        decisions=DecisionsConfig(),
        never_auto_ship_paths=DEFAULT_NEVER_AUTO_SHIP_PATHS,
        proceed=ProceedConfig(),
    )


def _deepcopy_dict(data: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in data.items():
        if isinstance(v, dict):
            out[k] = _deepcopy_dict(v)
        elif isinstance(v, list):
            out[k] = list(v)
        else:
            out[k] = v
    return out


def _is_permission_error(exc: BaseException) -> bool:
    return isinstance(exc, PermissionError) or isinstance(exc.__cause__, PermissionError)


def _resolve_host_defaults_target(explicit: Optional[Path] = None) -> tuple[Optional[Path], bool]:
    """Resolve host-level defaults.json path and whether it was explicitly requested."""
    if os.environ.get("DEV_INFRA_DISABLE_HOST_DEFAULTS") == "1":
        return None, False
    if explicit is not None:
        return Path(explicit).expanduser(), True
    if "DEV_INFRA_DEFAULTS_PATH" in os.environ:
        raw_env = os.environ["DEV_INFRA_DEFAULTS_PATH"].strip()
        if not raw_env or raw_env.lower() == "none":
            return None, True
        return Path(raw_env).expanduser(), True
    return DEFAULT_HOST_DEFAULTS_PATH, False


def resolve_host_defaults_path(explicit: Optional[Path] = None) -> Optional[Path]:
    """Resolve host-level defaults.json path, honoring disable and env overrides."""
    return _resolve_host_defaults_target(explicit)[0]


def validate_host_defaults_payload(raw: Any) -> dict[str, dict[str, Any]]:
    """Validate that host defaults only contain inheritable policy sections and keys."""
    if not isinstance(raw, dict):
        raise ConfigError("Host defaults must contain a JSON object")
    cleaned: dict[str, dict[str, Any]] = {}
    for section, value in raw.items():
        if section not in INHERITABLE_SECTIONS:
            raise ConfigError(
                f"Host defaults section '{section}' is not inheritable "
                f"(allowed: {', '.join(sorted(INHERITABLE_SECTIONS))})"
            )
        if not isinstance(value, dict):
            raise ConfigError(f"Host defaults section '{section}' must be a JSON object")
        forbidden = _NON_INHERITABLE_SUBKEYS.get(section, frozenset())
        bad_keys = sorted(k for k in value if k in forbidden)
        if bad_keys:
            raise ConfigError(
                f"Host defaults section '{section}' may not set repo-specific key(s): {', '.join(bad_keys)}"
            )
        cleaned[str(section)] = _deepcopy_dict(value)
    return cleaned


def load_host_defaults(explicit: Optional[Path] = None) -> dict[str, dict[str, Any]]:
    """Load and validate owner-only (0600) host-level defaults.json if present."""
    path, is_explicit = _resolve_host_defaults_target(explicit)
    if path is None:
        return {}
    try:
        present = path.exists() or path.is_symlink()
    except PermissionError as exc:
        if not is_explicit:
            return {}
        raise ConfigError(f"Failed to probe host defaults {path}: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"Failed to probe host defaults {path}: {exc}") from exc
    if not present:
        return {}
    try:
        raw = json.loads(read_private(path))
    except (OSError, ValueError, StorageError) as exc:
        if not is_explicit and _is_permission_error(exc):
            return {}
        raise ConfigError(f"Failed to load host defaults {path}: {exc}") from exc
    return validate_host_defaults_payload(raw)


def starter_host_defaults() -> dict[str, Any]:
    """Return recommended shared host-level policy defaults for ~/.config/dev-infra/defaults.json."""
    return {
        "guards": {
            "allow_worktree_dev_commands": True,
            "allow_for_review_handoff": True,
        },
        "autofix": {
            "tier2_auto_ship": True,
            "tier3_auto_ship": True,
            "tier1_safe_auto_ship": True,
            "tier1_fallback_secondary_audit": True,
            "max_non_test_loc": 600,
            "tier1_waiver_max_non_test_loc": 1500,
            "tier3_max_non_test_loc": 300,
            "design_auto_promote": True,
            "auto_promote_roadmap": True,
            "auto_triage_issues": True,
            "auto_heal_pr_ci": True,
            "auto_heal_main_ci": True,
            "auto_reship_safe_heals": True,
            "auto_merge_fallback": True,
            "scout_enabled": True,
            "scout_interval_hours": 12,
            "scout_max_issues_per_day": 2,
        },
        "ops": {
            "auto_file_incidents": True,
        },
        "decisions": {
            "enabled": True,
            "model": "gemini-decision-2",
            "min_confidence": 0.8,
            "risk_threshold": 0.7,
            "enable_triage": True,
            "enable_pre_ship_gate": True,
            "enable_design_fast_path": True,
            "enable_scout_filter": True,
            "scout_min_score": 3.0,
            "enable_tier1_safety_check": True,
            "tier1_min_confidence": 0.9,
            "tier1_min_safety_score": 4.5,
            "tier1_max_hazard_prob": 0.15,
        },
        "proceed": {
            "enabled": True,
            "enable_ask_question": True,
            "enable_stop_questions": True,
            "enable_command_fallback": True,
            "enable_stage1_decisions": True,
            "min_confidence": 0.85,
            "risk_threshold": 0.35,
            "max_continuations_per_turn": 3,
            "panel_enabled": True,
            "panel_models": list(DEFAULT_PROCEED_PANEL_MODELS),
            "fast_panel_models": list(DEFAULT_PROCEED_FAST_PANEL_MODELS),
            "panel_timeout_seconds": 45,
            "panel_min_votes": 2,
            "max_transcript_chars": 12000,
            "arbiter_enabled": True,
            "arbiter_model": "gemini-4-neon-high",
            "auto_ship_review_packets": True,
            "notify_on_escalation": True,
            "notify_cooldown_seconds": 300,
        },
        "sync": {
            "enabled": True,
            "infra_ref": "Rui5/dev-infra@v1",
        },
    }


def write_host_defaults(payload: dict[str, Any], *, explicit: Optional[Path] = None) -> Path:
    """Validate and atomically write owner-only (0600) host-level defaults.json."""
    validated = validate_host_defaults_payload(payload)
    target = Path(explicit).expanduser() if explicit is not None else DEFAULT_HOST_DEFAULTS_PATH
    return atomic_private_json(target, validated)


def _parse_decisions_config(raw_dec: Any) -> DecisionsConfig:
    if raw_dec is None:
        raw_dec = {}
    if not isinstance(raw_dec, dict):
        raise ConfigError("'decisions' must be an object")
    dec_defaults = DecisionsConfig()
    dec_model = raw_dec.get("model", dec_defaults.model)
    if not isinstance(dec_model, str) or not dec_model.strip():
        raise ConfigError("'decisions.model' must be a non-empty string")
    dec_endpoint = raw_dec.get("endpoint", dec_defaults.endpoint)
    if not isinstance(dec_endpoint, str) or not dec_endpoint.strip().startswith("https://"):
        raise ConfigError("'decisions.endpoint' must be an https:// URL")
    return DecisionsConfig(
        enabled=bool(raw_dec.get("enabled", dec_defaults.enabled)),
        model=dec_model.strip(),
        endpoint=dec_endpoint.strip(),
        timeout_seconds=_as_bounded_float(
            raw_dec.get("timeout_seconds", dec_defaults.timeout_seconds),
            "decisions.timeout_seconds",
            low=1.0,
            high=60.0,
        ),
        min_confidence=_as_bounded_float(
            raw_dec.get("min_confidence", dec_defaults.min_confidence),
            "decisions.min_confidence",
            low=0.0,
            high=1.0,
        ),
        risk_threshold=_as_bounded_float(
            raw_dec.get("risk_threshold", dec_defaults.risk_threshold),
            "decisions.risk_threshold",
            low=0.0,
            high=1.0,
        ),
        max_input_chars=_as_positive_int(
            raw_dec.get("max_input_chars", dec_defaults.max_input_chars),
            "decisions.max_input_chars",
        ),
        enable_triage=bool(raw_dec.get("enable_triage", dec_defaults.enable_triage)),
        enable_pre_ship_gate=bool(raw_dec.get("enable_pre_ship_gate", dec_defaults.enable_pre_ship_gate)),
        enable_design_fast_path=bool(raw_dec.get("enable_design_fast_path", dec_defaults.enable_design_fast_path)),
        enable_scout_filter=bool(raw_dec.get("enable_scout_filter", dec_defaults.enable_scout_filter)),
        scout_min_score=_as_bounded_float(
            raw_dec.get("scout_min_score", dec_defaults.scout_min_score),
            "decisions.scout_min_score",
            low=1.0,
            high=5.0,
        ),
        enable_tier1_safety_check=bool(
            raw_dec.get("enable_tier1_safety_check", dec_defaults.enable_tier1_safety_check)
        ),
        tier1_min_confidence=_as_bounded_float(
            raw_dec.get("tier1_min_confidence", dec_defaults.tier1_min_confidence),
            "decisions.tier1_min_confidence",
            low=0.0,
            high=1.0,
        ),
        tier1_min_safety_score=_as_bounded_float(
            raw_dec.get("tier1_min_safety_score", dec_defaults.tier1_min_safety_score),
            "decisions.tier1_min_safety_score",
            low=1.0,
            high=5.0,
        ),
        tier1_max_hazard_prob=_as_bounded_float(
            raw_dec.get("tier1_max_hazard_prob", dec_defaults.tier1_max_hazard_prob),
            "decisions.tier1_max_hazard_prob",
            low=0.0,
            high=1.0,
        ),
    )


def _parse_proceed_config(raw_p: Any) -> ProceedConfig:
    if raw_p is None:
        raw_p = {}
    if not isinstance(raw_p, dict):
        raise ConfigError("'proceed' must be an object")
    defaults = ProceedConfig()
    if "panel_models" in raw_p:
        panel_models = _as_str_tuple(raw_p["panel_models"], "proceed.panel_models")
        if not panel_models:
            raise ConfigError("'proceed.panel_models' must be a non-empty list of non-empty strings")
    else:
        panel_models = defaults.panel_models
    fast_panel_models: Optional[tuple[str, ...]] = None
    if "fast_panel_models" in raw_p and raw_p["fast_panel_models"] is not None:
        parsed_fast = _as_str_tuple(raw_p["fast_panel_models"], "proceed.fast_panel_models")
        if not parsed_fast:
            raise ConfigError("'proceed.fast_panel_models' must be a non-empty list of non-empty strings")
        fast_panel_models = parsed_fast
    panel_enabled = bool(raw_p.get("panel_enabled", defaults.panel_enabled))
    panel_min_votes = _as_positive_int(
        raw_p.get("panel_min_votes", defaults.panel_min_votes),
        "proceed.panel_min_votes",
    )
    if panel_enabled and panel_min_votes > len(panel_models):
        raise ConfigError(
            f"'proceed.panel_min_votes' ({panel_min_votes}) cannot exceed len(panel_models) ({len(panel_models)})"
        )
    if panel_enabled and fast_panel_models is not None and panel_min_votes > len(fast_panel_models):
        raise ConfigError(
            f"'proceed.panel_min_votes' ({panel_min_votes}) cannot exceed len(fast_panel_models) ({len(fast_panel_models)})"
        )
    arbiter_model_raw = raw_p.get("arbiter_model", defaults.arbiter_model)
    if not isinstance(arbiter_model_raw, str) or not arbiter_model_raw.strip():
        raise ConfigError("'proceed.arbiter_model' must be a non-empty string")
    prefs_raw = raw_p.get("preferences_path")
    prefs_path: Optional[str] = None
    if prefs_raw is not None:
        if not isinstance(prefs_raw, str) or not prefs_raw.strip():
            raise ConfigError("'proceed.preferences_path' must be a non-empty string or null")
        prefs_path = prefs_raw.strip()
    cooldown_raw = raw_p.get("notify_cooldown_seconds", defaults.notify_cooldown_seconds)
    if isinstance(cooldown_raw, bool) or not isinstance(cooldown_raw, int) or cooldown_raw < 0:
        raise ConfigError("'proceed.notify_cooldown_seconds' must be a non-negative integer")
    return ProceedConfig(
        enabled=bool(raw_p.get("enabled", defaults.enabled)),
        enable_ask_question=bool(raw_p.get("enable_ask_question", defaults.enable_ask_question)),
        enable_stop_questions=bool(raw_p.get("enable_stop_questions", defaults.enable_stop_questions)),
        enable_command_fallback=bool(raw_p.get("enable_command_fallback", defaults.enable_command_fallback)),
        enable_stage1_decisions=bool(raw_p.get("enable_stage1_decisions", defaults.enable_stage1_decisions)),
        min_confidence=_as_bounded_float(
            raw_p.get("min_confidence", defaults.min_confidence),
            "proceed.min_confidence",
            low=0.0,
            high=1.0,
        ),
        risk_threshold=_as_bounded_float(
            raw_p.get("risk_threshold", defaults.risk_threshold),
            "proceed.risk_threshold",
            low=0.0,
            high=1.0,
        ),
        max_continuations_per_turn=_as_positive_int(
            raw_p.get("max_continuations_per_turn", defaults.max_continuations_per_turn),
            "proceed.max_continuations_per_turn",
        ),
        panel_enabled=panel_enabled,
        panel_models=panel_models,
        fast_panel_models=fast_panel_models,
        panel_timeout_seconds=_as_positive_int(
            raw_p.get("panel_timeout_seconds", defaults.panel_timeout_seconds),
            "proceed.panel_timeout_seconds",
        ),
        panel_min_votes=panel_min_votes,
        max_transcript_chars=_as_positive_int(
            raw_p.get("max_transcript_chars", defaults.max_transcript_chars),
            "proceed.max_transcript_chars",
        ),
        arbiter_enabled=bool(raw_p.get("arbiter_enabled", defaults.arbiter_enabled)),
        arbiter_model=arbiter_model_raw.strip(),
        auto_ship_review_packets=bool(raw_p.get("auto_ship_review_packets", defaults.auto_ship_review_packets)),
        preferences_path=prefs_path,
        notify_on_escalation=bool(raw_p.get("notify_on_escalation", defaults.notify_on_escalation)),
        notify_cooldown_seconds=cooldown_raw,
    )


def load_proceed_config(
    cwd: Optional[Path] = None,
    *,
    host_defaults_path: Optional[Path] = None,
) -> tuple[ProceedConfig, DecisionsConfig, Optional[ProjectConfig]]:
    """Resolve global/repo proceed & decisions config, falling back cleanly outside repos."""
    if cwd is not None:
        repo_root = find_repo_root(cwd)
        if repo_root is not None:
            primary = resolve_primary_checkout(repo_root)
            candidates = (primary, repo_root) if primary != repo_root else (primary,)
            for root_candidate in candidates:
                try:
                    has_cfg = (root_candidate / CONFIG_FILENAME).is_file()
                except PermissionError:
                    continue
                if has_cfg:
                    try:
                        cfg = load_project_config(root_candidate, host_defaults_path=host_defaults_path)
                        return cfg.proceed, cfg.decisions, cfg
                    except (ConfigError, PermissionError):
                        pass
    try:
        host_defaults = load_host_defaults(host_defaults_path)
    except ConfigError:
        host_defaults = {}
    try:
        proceed_cfg = _parse_proceed_config(host_defaults.get("proceed"))
    except ConfigError:
        proceed_cfg = ProceedConfig()
    raw_dec = host_defaults.get("decisions")
    if isinstance(raw_dec, dict) and "enabled" in raw_dec:
        try:
            dec_cfg = _parse_decisions_config(raw_dec)
        except ConfigError:
            dec_cfg = DecisionsConfig(enabled=True)
    else:
        merged_dec = dict(raw_dec) if isinstance(raw_dec, dict) else {}
        merged_dec.setdefault("enabled", True)
        try:
            dec_cfg = _parse_decisions_config(merged_dec)
        except ConfigError:
            dec_cfg = DecisionsConfig(enabled=True)
    return proceed_cfg, dec_cfg, None


def _merge_dict_prefer_repo(defaults_dict: dict[str, Any], repo_dict: dict[str, Any]) -> dict[str, Any]:
    merged = _deepcopy_dict(defaults_dict)
    for k, v in repo_dict.items():
        if k in merged and isinstance(merged[k], dict) and isinstance(v, dict):
            merged[k] = _merge_dict_prefer_repo(merged[k], v)
        elif isinstance(v, dict):
            merged[k] = _deepcopy_dict(v)
        elif isinstance(v, list):
            merged[k] = list(v)
        else:
            merged[k] = v
    return merged


def _merge_host_defaults(
    host_defaults: dict[str, dict[str, Any]], repo_raw: dict[str, Any]
) -> dict[str, Any]:
    merged = dict(repo_raw)
    for section, section_defaults in host_defaults.items():
        existing = repo_raw.get(section)
        if section not in repo_raw or existing is None:
            merged[section] = _deepcopy_dict(section_defaults)
        elif isinstance(existing, dict):
            merged[section] = _merge_dict_prefer_repo(section_defaults, existing)
    return merged


def load_project_config(
    repo_root: Optional[Path] = None,
    *,
    require_file: bool = False,
    host_defaults_path: Optional[Path] = None,
    use_host_defaults: bool = True,
) -> ProjectConfig:
    """Load and validate .dev-infra.json from repo_root (or discovered git root)."""
    root = Path(repo_root).resolve() if repo_root is not None else find_repo_root()
    if root is None:
        raise ConfigError("Could not locate repository root")
    cfg_path = root / CONFIG_FILENAME
    if not cfg_path.is_file():
        if require_file:
            raise ConfigError(f"Missing required {CONFIG_FILENAME} in {root}")
        return default_config_for_repo(root)

    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"Failed to parse {cfg_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{cfg_path} must contain a JSON object")

    inherit_host_defaults = bool(raw.get("inherit_host_defaults", True))
    if use_host_defaults and inherit_host_defaults:
        host_defaults = load_host_defaults(host_defaults_path)
        if host_defaults:
            raw = _merge_host_defaults(host_defaults, raw)

    defaults = default_config_for_repo(root)

    project = raw.get("project", defaults.project)
    if not isinstance(project, str) or not _PROJECT_RE.fullmatch(project):
        raise ConfigError(f"'project' must match {_PROJECT_RE.pattern}: {project!r}")

    repo = raw.get("repo")
    if repo is not None:
        if not isinstance(repo, str) or not _REPO_SLUG_RE.fullmatch(repo):
            raise ConfigError(f"'repo' must be 'owner/name': {repo!r}")

    allowed_authors = _as_str_tuple(raw.get("allowed_authors", []), "allowed_authors") or ()
    default_branch = raw.get("default_branch", "main")
    if not isinstance(default_branch, str) or not default_branch.strip() or any(c.isspace() for c in default_branch):
        raise ConfigError("'default_branch' must be a valid branch name")

    # Paths
    raw_paths = raw.get("paths") or {}
    if not isinstance(raw_paths, dict):
        raise ConfigError("'paths' must be an object")

    def _opt_path(key: str, default: Optional[Path]) -> Optional[Path]:
        val = raw_paths.get(key)
        if val is None:
            return default
        if not isinstance(val, str) or not val.strip():
            raise ConfigError(f"'paths.{key}' must be a non-empty path string or null")
        return Path(val).expanduser().resolve()

    worktree_root = _opt_path("worktree_root", defaults.paths.worktree_root)
    assert worktree_root is not None
    data_root = _opt_path("data_root", defaults.paths.data_root)
    assert data_root is not None
    paths = ProjectPaths(
        worktree_root=worktree_root,
        worker_checkout=_opt_path("worker_checkout", None),
        live_checkout=_opt_path("live_checkout", None),
        data_root=data_root,
    )

    # Guards
    raw_guards = raw.get("guards") or {}
    if not isinstance(raw_guards, dict):
        raise ConfigError("'guards' must be an object")
    guards = GuardConfig(
        protect_main_checkout=bool(raw_guards.get("protect_main_checkout", True)),
        enable_command_guard=bool(raw_guards.get("enable_command_guard", True)),
        use_global_plugin=bool(raw_guards.get("use_global_plugin", True)),
        allow_worktree_dev_commands=bool(raw_guards.get("allow_worktree_dev_commands", True)),
        allow_for_review_handoff=bool(raw_guards.get("allow_for_review_handoff", False)),
        sensitive_path_segments=_as_str_tuple(
            raw_guards.get("sensitive_path_segments", [f"{project}-data", ".ssh", ".gnupg", ".aws", ".env"]),
            "guards.sensitive_path_segments",
        )
        or (),
        extra_allowed_binaries=_as_str_tuple(
            raw_guards.get("extra_allowed_binaries", []), "guards.extra_allowed_binaries"
        )
        or (),
        extra_allowed_scripts=_as_str_tuple(
            raw_guards.get("extra_allowed_scripts", []), "guards.extra_allowed_scripts"
        )
        or (),
    )

    # Commit safety
    raw_cs = raw.get("commit_safety") or {}
    if not isinstance(raw_cs, dict):
        raise ConfigError("'commit_safety' must be an object")
    commit_safety = CommitSafetyConfig(
        max_file_bytes=_as_positive_int(raw_cs.get("max_file_bytes", 512 * 1024), "commit_safety.max_file_bytes"),
        allowed_top_level_paths=_as_str_tuple(
            raw_cs.get("allowed_top_level_paths"), "commit_safety.allowed_top_level_paths", allow_none=True
        ),
        allowed_root_files=_as_str_tuple(
            raw_cs.get("allowed_root_files"), "commit_safety.allowed_root_files", allow_none=True
        ),
        allowed_binary_paths=_as_str_tuple(
            raw_cs.get("allowed_binary_paths", []), "commit_safety.allowed_binary_paths"
        )
        or (),
        private_path_markers=_as_str_tuple(
            raw_cs.get("private_path_markers", [f"{project}-data"]), "commit_safety.private_path_markers"
        )
        or (),
    )

    # Verify
    raw_verify = raw.get("verify") or {}
    if not isinstance(raw_verify, dict):
        raise ConfigError("'verify' must be an object")
    tier0 = _as_str_tuple(
        raw_verify.get("tier0", list(defaults.verify.tier0)), "verify.tier0"
    )
    assert tier0 is not None
    verify = VerifyConfig(
        tier0=tier0,
        tier1=_as_str_tuple(raw_verify.get("tier1"), "verify.tier1", allow_none=True),
        tier2=_as_str_tuple(raw_verify.get("tier2"), "verify.tier2", allow_none=True),
        eval_cmd=_as_str_tuple(raw_verify.get("eval"), "verify.eval", allow_none=True),
        smoke=_as_str_tuple(raw_verify.get("smoke"), "verify.smoke", allow_none=True),
    )

    high_risk_paths = _as_str_tuple(
        raw.get("high_risk_paths", ["AGENTS.md", CONFIG_FILENAME, "configs/"]), "high_risk_paths"
    ) or ()
    never_auto_ship_paths = _as_str_tuple(
        raw.get("never_auto_ship_paths", list(DEFAULT_NEVER_AUTO_SHIP_PATHS)), "never_auto_ship_paths"
    ) or ()

    # Roadmap
    raw_rm = raw.get("roadmap") or {}
    if not isinstance(raw_rm, dict):
        raise ConfigError("'roadmap' must be an object")
    roadmap = RoadmapConfig(
        path=str(raw_rm.get("path", "docs/ROADMAP.md")).strip() or "docs/ROADMAP.md",
        marker_prefix=str(raw_rm.get("marker_prefix", project)).strip() or project,
        section_heading=str(
            raw_rm.get("section_heading", "## Live GitHub Issue Tracker (Auto-Synced)")
        ).strip(),
        transient_labels=_as_str_tuple(
            raw_rm.get("transient_labels", ["auto:in-progress"]), "roadmap.transient_labels"
        )
        or (),
    )

    # Autofix
    raw_af = raw.get("autofix") or {}
    if not isinstance(raw_af, dict):
        raise ConfigError("'autofix' must be an object")
    phase_timeouts = dict(AutofixConfig().phase_timeouts_seconds)
    if "phase_timeouts_seconds" in raw_af:
        if not isinstance(raw_af["phase_timeouts_seconds"], dict):
            raise ConfigError("'autofix.phase_timeouts_seconds' must be an object")
        for k, v in raw_af["phase_timeouts_seconds"].items():
            phase_timeouts[str(k)] = _as_positive_int(v, f"autofix.phase_timeouts_seconds.{k}")
    phase_models = dict(AutofixConfig().phase_models)
    if "phase_models" in raw_af and isinstance(raw_af["phase_models"], dict):
        phase_models.update({str(k): (str(v) if v is not None else None) for k, v in raw_af["phase_models"].items()})
    phase_efforts = dict(AutofixConfig().phase_efforts)
    if "phase_efforts" in raw_af and isinstance(raw_af["phase_efforts"], dict):
        phase_efforts.update(
            {str(k): (str(v) if v is not None else None) for k, v in raw_af["phase_efforts"].items()}
        )
    sched_raw = raw_af.get("schedule_times", ["04:30", "10:30", "16:30", "22:30"])
    sched_tuple = _as_str_tuple(sched_raw, "autofix.schedule_times") or ()
    for item in sched_tuple:
        _validate_hhmm(item, "autofix.schedule_times")
    def _opt_str(val: Any) -> Optional[str]:
        if val is None:
            return None
        s = str(val).strip()
        return s or None

    coder_model = _opt_str(raw_af.get("coder_model")) or phase_models.get("green")
    coder_effort = _opt_str(raw_af.get("coder_effort")) or phase_efforts.get("green")
    reviewer_model = _opt_str(raw_af.get("reviewer_model")) or phase_models.get("review")
    reviewer_effort = _opt_str(raw_af.get("reviewer_effort")) or phase_efforts.get("review")
    arbiter_model = _opt_str(raw_af.get("arbiter_model")) or reviewer_model
    arbiter_effort = _opt_str(raw_af.get("arbiter_effort")) or reviewer_effort
    scout_model = _opt_str(raw_af.get("scout_model")) or reviewer_model
    scout_effort = _opt_str(raw_af.get("scout_effort")) or reviewer_effort

    autofix = AutofixConfig(
        agy_project=(
            str(raw_af["agy_project"]).strip()
            if raw_af.get("agy_project") is not None
            else f"{project}-worker"
        ),
        test_path_prefixes=_as_str_tuple(
            raw_af.get("test_path_prefixes", ["tests/"]), "autofix.test_path_prefixes"
        )
        or ("tests/",),
        behavioral_paths=_as_str_tuple(
            raw_af.get("behavioral_paths", []), "autofix.behavioral_paths"
        )
        or (),
        max_open_auto_prs=_as_positive_int(raw_af.get("max_open_auto_prs", 2), "autofix.max_open_auto_prs"),
        max_issues_per_run=_as_positive_int(raw_af.get("max_issues_per_run", 1), "autofix.max_issues_per_run"),
        max_non_test_loc=_as_positive_int(raw_af.get("max_non_test_loc", 600), "autofix.max_non_test_loc"),
        max_fix_retries=(
            raw_af["max_fix_retries"]
            if isinstance(raw_af.get("max_fix_retries"), int) and not isinstance(raw_af.get("max_fix_retries"), bool) and raw_af["max_fix_retries"] >= 0
            else _as_positive_int(raw_af.get("max_fix_retries", 1), "autofix.max_fix_retries")
        ),
        max_consecutive_failures=_as_positive_int(
            raw_af.get("max_consecutive_failures", 3), "autofix.max_consecutive_failures"
        ),
        phase_timeouts_seconds=phase_timeouts,
        phase_models=phase_models,
        phase_efforts=phase_efforts,
        coder_model=coder_model,
        coder_effort=coder_effort,
        coder_step_up_model=_opt_str(raw_af.get("coder_step_up_model")),
        coder_step_up_effort=_opt_str(raw_af.get("coder_step_up_effort")),
        reviewer_model=reviewer_model,
        reviewer_effort=reviewer_effort,
        arbiter_model=arbiter_model,
        arbiter_effort=arbiter_effort,
        max_review_rounds=_as_positive_int(raw_af.get("max_review_rounds", 5), "autofix.max_review_rounds"),
        max_stall_rounds=_as_positive_int(raw_af.get("max_stall_rounds", 2), "autofix.max_stall_rounds"),
        dispatch_interval_seconds=_as_positive_int(
            raw_af.get("dispatch_interval_seconds", 45), "autofix.dispatch_interval_seconds"
        ),
        tier2_auto_ship=bool(raw_af.get("tier2_auto_ship", False)),
        tier3_auto_ship=bool(raw_af.get("tier3_auto_ship", False)),
        tier1_safe_auto_ship=bool(raw_af.get("tier1_safe_auto_ship", False)),
        tier1_fallback_secondary_audit=bool(raw_af.get("tier1_fallback_secondary_audit", True)),
        tier1_secondary_audit_model=_opt_str(raw_af.get("tier1_secondary_audit_model")),
        tier1_waiver_max_non_test_loc=_as_positive_int(
            raw_af.get("tier1_waiver_max_non_test_loc", 1500), "autofix.tier1_waiver_max_non_test_loc"
        ),
        tier3_max_non_test_loc=_as_positive_int(
            raw_af.get("tier3_max_non_test_loc", 300), "autofix.tier3_max_non_test_loc"
        ),
        design_auto_promote=bool(raw_af.get("design_auto_promote", True)),
        auto_promote_roadmap=bool(raw_af.get("auto_promote_roadmap", True)),
        auto_triage_issues=bool(raw_af.get("auto_triage_issues", False)),
        auto_heal_pr_ci=bool(raw_af.get("auto_heal_pr_ci", True)),
        auto_heal_main_ci=bool(raw_af.get("auto_heal_main_ci", True)),
        auto_reship_safe_heals=bool(raw_af.get("auto_reship_safe_heals", True)),
        max_ci_heal_attempts=(
            raw_af["max_ci_heal_attempts"]
            if isinstance(raw_af.get("max_ci_heal_attempts"), int)
            and not isinstance(raw_af.get("max_ci_heal_attempts"), bool)
            and raw_af["max_ci_heal_attempts"] >= 0
            else _as_positive_int(raw_af.get("max_ci_heal_attempts", 2), "autofix.max_ci_heal_attempts")
        ),
        auto_merge_fallback=bool(raw_af.get("auto_merge_fallback", True)),
        scout_enabled=bool(raw_af.get("scout_enabled", False)),
        scout_interval_hours=_as_positive_int(
            raw_af.get("scout_interval_hours", 12), "autofix.scout_interval_hours"
        ),
        scout_max_issues_per_day=_as_positive_int(
            raw_af.get("scout_max_issues_per_day", 2), "autofix.scout_max_issues_per_day"
        ),
        scout_max_open_issues=_as_positive_int(
            raw_af.get("scout_max_open_issues", 3), "autofix.scout_max_open_issues"
        ),
        scout_model=scout_model,
        scout_effort=scout_effort,
        transient_retries=(
            raw_af["transient_retries"]
            if isinstance(raw_af.get("transient_retries"), int) and not isinstance(raw_af.get("transient_retries"), bool) and raw_af["transient_retries"] >= 0
            else _as_positive_int(raw_af.get("transient_retries", 2), "autofix.transient_retries")
        ),
        timezone=str(raw_af.get("timezone", "America/Los_Angeles")),
        schedule_times=sched_tuple,
        backup_quiet_start=_validate_hhmm(raw_af.get("backup_quiet_start", "02:45"), "autofix.backup_quiet_start"),
        backup_quiet_end=_validate_hhmm(raw_af.get("backup_quiet_end", "03:45"), "autofix.backup_quiet_end"),
        min_free_gib=_as_positive_int(raw_af.get("min_free_gib", 5), "autofix.min_free_gib"),
    )

    # Ops
    raw_ops = raw.get("ops") or {}
    if not isinstance(raw_ops, dict):
        raise ConfigError("'ops' must be an object")
    manual_reload = _as_str_tuple(
        raw_ops.get("manual_reload_paths", list(high_risk_paths)), "ops.manual_reload_paths"
    ) or ()
    quiet_window = raw_ops.get("backup_quiet_window")
    if isinstance(quiet_window, list) and len(quiet_window) == 2:
        q_start = _validate_hhmm(quiet_window[0], "ops.backup_quiet_window[0]")
        q_end = _validate_hhmm(quiet_window[1], "ops.backup_quiet_window[1]")
    else:
        q_start = _validate_hhmm(raw_ops.get("backup_quiet_start", "02:45"), "ops.backup_quiet_start")
        q_end = _validate_hhmm(raw_ops.get("backup_quiet_end", "03:45"), "ops.backup_quiet_end")

    def _opt_bool(val: Any, field_name: str) -> Optional[bool]:
        if val is None:
            return None
        if not isinstance(val, bool):
            raise ConfigError(f"'{field_name}' must be a boolean or null")
        return val

    ops = OpsConfig(
        launchd_prefix=str(raw_ops.get("launchd_prefix", f"org.{project}")).strip() or f"org.{project}",
        remote=str(raw_ops.get("remote", "origin")).strip() or "origin",
        poll_interval_seconds=_as_positive_int(
            raw_ops.get("poll_interval_seconds", 120), "ops.poll_interval_seconds"
        ),
        watchdog_interval_seconds=_as_positive_int(
            raw_ops.get("watchdog_interval_seconds", 300), "ops.watchdog_interval_seconds"
        ),
        max_restarts_per_window=_as_positive_int(
            raw_ops.get("max_restarts_per_window", 3), "ops.max_restarts_per_window"
        ),
        restart_window_seconds=_as_positive_int(
            raw_ops.get("restart_window_seconds", 3600), "ops.restart_window_seconds"
        ),
        notification_cooldown_seconds=_as_positive_int(
            raw_ops.get("notification_cooldown_seconds", 1800), "ops.notification_cooldown_seconds"
        ),
        restart_timeout_seconds=_as_positive_int(
            raw_ops.get("restart_timeout_seconds", 90), "ops.restart_timeout_seconds"
        ),
        health_timeout_seconds=_as_positive_int(
            raw_ops.get("health_timeout_seconds", 3), "ops.health_timeout_seconds"
        ),
        start_if_stopped=bool(raw_ops.get("start_if_stopped", True)),
        health_url=(str(raw_ops["health_url"]).strip() if raw_ops.get("health_url") else None),
        start_command=_as_str_tuple(raw_ops.get("start_command"), "ops.start_command", allow_none=True),
        stop_command=_as_str_tuple(raw_ops.get("stop_command"), "ops.stop_command", allow_none=True),
        build_command=_as_str_tuple(raw_ops.get("build_command"), "ops.build_command", allow_none=True),
        migrate_command=_as_str_tuple(raw_ops.get("migrate_command"), "ops.migrate_command", allow_none=True),
        pre_deploy_snapshot_dbs=_as_str_tuple(
            raw_ops.get("pre_deploy_snapshot_dbs", []), "ops.pre_deploy_snapshot_dbs"
        )
        or (),
        backup_retention_count=_as_positive_int(
            raw_ops.get("backup_retention_count", 14), "ops.backup_retention_count"
        ),
        max_log_bytes=_as_positive_int(raw_ops.get("max_log_bytes", 5 * 1024 * 1024), "ops.max_log_bytes"),
        auto_file_incidents=bool(raw_ops.get("auto_file_incidents", False)),
        quiet_hours_start=_validate_hhmm(raw_ops.get("quiet_hours_start", "23:00"), "ops.quiet_hours_start"),
        quiet_hours_end=_validate_hhmm(raw_ops.get("quiet_hours_end", "08:00"), "ops.quiet_hours_end"),
        app_reload_paths=_as_str_tuple(
            raw_ops.get("app_reload_paths", ["src/"]), "ops.app_reload_paths"
        )
        or ("src/",),
        manual_reload_paths=manual_reload,
        managed_agents=_as_str_tuple(raw_ops.get("managed_agents", []), "ops.managed_agents") or (),
        timezone=str(raw_ops.get("timezone", "America/Los_Angeles")),
        backup_quiet_start=q_start,
        backup_quiet_end=q_end,
        quarantine_files=_as_str_tuple(
            raw_ops.get("quarantine_files", ["recovery.json"]), "ops.quarantine_files"
        )
        or (),
        backup_lock_relpath=str(raw_ops.get("backup_lock_relpath", "backups/scheduler/job.lock")),
        autopilot_manage_deploy=_opt_bool(
            raw_ops.get("autopilot_manage_deploy"), "ops.autopilot_manage_deploy"
        ),
        autopilot_manage_watchdog=_opt_bool(
            raw_ops.get("autopilot_manage_watchdog"), "ops.autopilot_manage_watchdog"
        ),
    )

    # Decisions (Gemini Decisions API / gemini-decision-2)
    decisions = _parse_decisions_config(raw.get("decisions"))

    # Proceed hook policy (global Hybrid 3-Stage proceed evaluator)
    proceed = _parse_proceed_config(raw.get("proceed"))

    # Sync (managed workflow fan-out)
    raw_sync = raw.get("sync") or {}
    if not isinstance(raw_sync, dict):
        raise ConfigError("'sync' must be an object")
    sync_defaults = SyncConfig()
    sync_infra_ref = raw_sync.get("infra_ref", sync_defaults.infra_ref)
    if not isinstance(sync_infra_ref, str) or not _INFRA_REF_RE.fullmatch(sync_infra_ref.strip()):
        raise ConfigError(f"'sync.infra_ref' must match 'owner/repo[@ref]' (got {sync_infra_ref!r})")
    sync_cfg = SyncConfig(
        enabled=bool(raw_sync.get("enabled", sync_defaults.enabled)),
        infra_ref=sync_infra_ref.strip(),
        skip_files=_as_str_tuple(raw_sync.get("skip_files", []), "sync.skip_files") or (),
    )

    return ProjectConfig(
        repo_root=root,
        config_path=cfg_path,
        project=project,
        repo=repo,
        allowed_authors=allowed_authors,
        default_branch=default_branch,
        paths=paths,
        guards=guards,
        commit_safety=commit_safety,
        verify=verify,
        high_risk_paths=high_risk_paths,
        roadmap=roadmap,
        autofix=autofix,
        ops=ops,
        decisions=decisions,
        proceed=proceed,
        sync=sync_cfg,
        inherit_host_defaults=inherit_host_defaults,
        never_auto_ship_paths=never_auto_ship_paths,
    )


def matches_any_path(path: str, patterns: Sequence[str]) -> bool:
    """Return True if repo-relative POSIX path matches any exact file or directory prefix."""
    clean = path.replace("\\", "/").lstrip("./")
    for pat in patterns:
        norm = pat.replace("\\", "/").lstrip("./")
        if norm.endswith("/"):
            if clean.startswith(norm) or clean == norm.rstrip("/"):
                return True
        elif clean == norm or clean.startswith(norm + "/"):
            return True
    return False
