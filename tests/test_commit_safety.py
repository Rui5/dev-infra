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

            aws_akia = ("AK" + "IA" + "0123456789ABCDEF").encode()
            self.assertTrue(any(f.rule == "cloud_token" for f in scan_content("src/aws1.txt", aws_akia, cfg=cfg)))
            aws_asia = ("AS" + "IA" + "ABCDEF0123456789").encode()
            self.assertTrue(any(f.rule == "cloud_token" for f in scan_content("src/aws2.txt", aws_asia, cfg=cfg)))

            tg_tok = ("123456789" + ":" + "aB0_-" * 7).encode()
            self.assertTrue(any(f.rule == "cloud_token" for f in scan_content("src/tg.txt", tg_tok, cfg=cfg)))

            stripe_live = ("sk-" + "live" + "-" + "A" * 24).encode()
            self.assertTrue(any(f.rule == "cloud_token" for f in scan_content("src/st1.txt", stripe_live, cfg=cfg)))
            stripe_test = ("sk-" + "test" + "-" + "B" * 16).encode()
            self.assertTrue(any(f.rule == "cloud_token" for f in scan_content("src/st2.txt", stripe_test, cfg=cfg)))

            for env_path in (".env", "src/.env.local", "src/.env.production", "src/.ENV"):
                self.assertTrue(
                    any(f.rule == "env_file" for f in scan_content(env_path, b"FOO=bar\n", cfg=cfg, check_path_allowlist=False)),
                    f"expected env_file finding for {env_path}",
                )
            for allowed_env in (".env.example", "src/.env.sample", "src/.env.template", "<content>"):
                self.assertFalse(
                    any(f.rule == "env_file" for f in scan_content(allowed_env, b"FOO=bar\n", cfg=cfg, check_path_allowlist=False)),
                    f"unexpected env_file finding for {allowed_env}",
                )

            real_mail = ("contact: realperson" + "@" + "gmail.com\n").encode()
            self.assertTrue(any(f.rule == "real_email" for f in scan_content("src/e.txt", real_mail, cfg=cfg)))

            priv_path = b"path = '/Users/alice/Projects/sample-data/db.sqlite'\n"
            self.assertTrue(any(f.rule == "private_data_path" for f in scan_content("src/p.py", priv_path, cfg=cfg)))

            split_data_path = b"path = '/Users/alice/Data/sample/ledger.sqlite3'\n"
            self.assertTrue(any(f.rule == "private_data_path" for f in scan_content("src/p2.py", split_data_path, cfg=cfg)))

            split_wt_path = b"path = '/Users/alice/Worktrees/sample/feat'\n"
            self.assertTrue(any(f.rule == "private_data_path" for f in scan_content("src/wt.py", split_wt_path, cfg=cfg)))

            split_svc_path = b"path = '/Users/alice/Services/sample/run'\n"
            self.assertTrue(any(f.rule == "private_data_path" for f in scan_content("src/svc.py", split_svc_path, cfg=cfg)))

            tilde_wt_path = b"path = '~/Worktrees/sample/feat'\n"
            self.assertFalse(any(f.rule == "private_data_path" for f in scan_content("src/twt.py", tilde_wt_path, cfg=cfg)))

            tilde_svc_path = b"path = '~/Services/sample/run'\n"
            self.assertFalse(any(f.rule == "private_data_path" for f in scan_content("src/tsvc.py", tilde_svc_path, cfg=cfg)))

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
            optout_wt = b"path = '/Users/alice/Worktrees/optout/feat'\n"
            self.assertFalse(any(f.rule == "private_data_path" for f in scan_content("README.md", optout_wt, cfg=optout_cfg)))
            optout_svc = b"path = '/Users/alice/Services/optout/run'\n"
            self.assertFalse(any(f.rule == "private_data_path" for f in scan_content("README.md", optout_svc, cfg=optout_cfg)))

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
