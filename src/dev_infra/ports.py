"""Host-level loopback port registry (~/.config/dev-infra/ports.json) with 0600 permissions."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from dev_infra.fs import atomic_private_json, exclusive_lock, private_directory, read_private

DEFAULT_REGISTRY_PATH = Path.home() / ".config/dev-infra/ports.json"


def resolve_registry_path(explicit: Optional[Path] = None) -> Path:
    if explicit is not None:
        return Path(explicit).expanduser()
    env_path = os.environ.get("DEV_INFRA_PORTS_PATH", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    return DEFAULT_REGISTRY_PATH


def _load_unlocked(path: Path) -> dict[str, int]:
    if not path.exists():
        return {}
    raw = json.loads(read_private(path))
    if not isinstance(raw, dict):
        return {}
    result: dict[str, int] = {}
    for k, v in raw.items():
        if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 65535:
            result[k] = v
    return result


def list_ports(*, registry_path: Optional[Path] = None) -> dict[str, int]:
    path = resolve_registry_path(registry_path)
    return _load_unlocked(path)


def get_port(project: str, *, registry_path: Optional[Path] = None) -> Optional[int]:
    return list_ports(registry_path=registry_path).get(project)


def allocate_port(
    project: str,
    *,
    registry_path: Optional[Path] = None,
    start_port: int = 8100,
    end_port: int = 8999,
) -> int:
    """Idempotently assign an unused loopback port to project under an exclusive flock."""
    if not project or not project.strip():
        raise ValueError("Project name must be non-empty")
    if start_port <= 0 or end_port < start_port or end_port > 65535:
        raise ValueError(f"Invalid port range: {start_port}-{end_port}")

    path = resolve_registry_path(registry_path)
    private_directory(path.parent)
    lock_path = path.parent / f".{path.name}.lock"
    with exclusive_lock(lock_path):
        mapping = _load_unlocked(path)
        if project in mapping:
            return mapping[project]
        used = set(mapping.values())
        for candidate in range(start_port, end_port + 1):
            if candidate not in used:
                mapping[project] = candidate
                atomic_private_json(path, mapping)
                return candidate
    raise RuntimeError(f"No free ports left in range {start_port}-{end_port}")
