"""Tests for commit_safety scanner (secrets, emails, binaries, private paths, allowlist, hooks)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from dev_infra.commit_safety import install_pre_commit_hook, scan_content, scan_git_range, scan_repository
from dev_infra.config import load_project_config


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


class CommitSafetyTests(unittest.TestCase):
    def _init_repo(self, path: Path) -> Path:
        path.mkdir(parents=True, exist_ok=True)
        _git(path, "init", "-b", "main")
        _git(path, "config", "user.name", "Synthetic")
        _git(path, "config", "user.email", "dev@example.invalid")
        (path / ".dev-infra.json").write_text(
            json.dumps(
                {
                    "project": "sample",
                    "commit_safety": {
                        "allowed_top_level_paths": ["src", "tests"],
                        "allowed_root_files": [".dev-infra.json", "README.md"],
                        "private_path_markers": ["sample-data"],
                    },
                }
            ),
            encoding="utf-8",
        )
        return path

    def test_detects_secrets_emails_binaries_and_private_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._init_repo(Path(tmp) / "sample")
            cfg = load_project_config(repo)

            clean = scan_content("src/ok.py", b"email = 'alice@example.invalid'\n", cfg=cfg)
            self.assertEqual(clean, [])

            pem_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----\nabc\n"
            self.assertTrue(any(f.rule == "private_key" for f in scan_content("src/k.txt", pem_hdr.encode(), cfg=cfg)))

            tok = ("gh" + "p_" + "A" * 24).encode()
            self.assertTrue(any(f.rule == "cloud_token" for f in scan_content("src/t.txt", tok, cfg=cfg)))

            real_mail = ("contact: realperson" + "@" + "gmail.com\n").encode()
            self.assertTrue(any(f.rule == "real_email" for f in scan_content("src/e.txt", real_mail, cfg=cfg)))

            priv_path = b"path = '/Users/alice/Projects/sample-data/db.sqlite'\n"
            self.assertTrue(any(f.rule == "private_data_path" for f in scan_content("src/p.py", priv_path, cfg=cfg)))

            split_data_path = b"path = '/Users/alice/Data/sample/ledger.sqlite3'\n"
            self.assertTrue(any(f.rule == "private_data_path" for f in scan_content("src/p2.py", split_data_path, cfg=cfg)))

            synthetic_data_path = b"path = '/Users/example/Data/sample/ledger.sqlite3'\n"
            self.assertFalse(any(f.rule == "private_data_path" for f in scan_content("src/p3.py", synthetic_data_path, cfg=cfg)))

            optout_repo = Path(tmp) / "optout"
            optout_repo.mkdir()
            (optout_repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "optout",
                        "paths": {"data_root": "/Users/alice/.local/share/optout"},
                        "commit_safety": {"private_path_markers": []},
                    }
                ),
                encoding="utf-8",
            )
            optout_cfg = load_project_config(optout_repo)
            optout_path = b"path = '/Users/alice/.local/share/optout/state.json'\n"
            self.assertFalse(any(f.rule == "private_data_path" for f in scan_content("README.md", optout_path, cfg=optout_cfg)))

            self.assertTrue(any(f.rule == "binary_file" for f in scan_content("src/b.bin", b"\x00\x01\x02", cfg=cfg)))
            self.assertTrue(any(f.rule == "path_allowlist" for f in scan_content("extra/x.py", b"x=1\n", cfg=cfg)))

    def test_staged_range_and_hook_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._init_repo(Path(tmp) / "sample")
            (repo / "README.md").write_text("Synthetic readme\n", encoding="utf-8")
            _git(repo, "add", ".dev-infra.json", "README.md")
            self.assertEqual(scan_repository(repo, mode="staged"), [])
            _git(repo, "commit", "-m", "init")

            (repo / "src").mkdir()
            (repo / "src/bad.py").write_text("url = 'https://live-box." + "trycloudflare.com'\n", encoding="utf-8")
            _git(repo, "add", "src/bad.py")
            findings = scan_repository(repo, mode="staged")
            self.assertTrue(any(f.rule == "tunnel_host" for f in findings))
            _git(repo, "commit", "-m", "bad")

            range_findings = scan_git_range(repo, "HEAD~1..HEAD")
            self.assertTrue(any(f.rule == "tunnel_host" for f in range_findings))

            hook = install_pre_commit_hook(repo)
            self.assertTrue(hook.is_file())


if __name__ == "__main__":
    unittest.main()
