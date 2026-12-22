from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
class MaintenanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.log = self.directory / "calls.jsonl"
        self.cargo = self.directory / "cargo-stub"
        self.cargo.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "with open(os.environ['STUB_LOG'], 'a', encoding='utf-8') as stream:\n"
            "    stream.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "sys.exit(42 if sys.argv[1] == os.environ.get('STUB_FAIL') else 0)\n",
            encoding="utf-8",
        )
        self.cargo.chmod(0o755)
        self.environment = {
            **os.environ,
            "CARGO_BIN": str(self.cargo),
            "CARGO_NET_OFFLINE": "false",
            "STUB_LOG": str(self.log),
        }

    def run_check(self, script: str = "check-dependency-freshness.sh") -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(ROOT / "scripts" / script)], cwd=ROOT,
            env=self.environment, text=True, capture_output=True, check=False,
        )

    def calls(self) -> list[list[str]]:
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_freshness_checks_stable_manifests_full_lock_and_fresh_advisories(self) -> None:
        result = self.run_check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [
            ["upgrade", "--manifest-path", str(ROOT / "Cargo.toml"), "--incompatible", "allow", "--locked"],
            ["update", "--manifest-path", str(ROOT / "Cargo.toml"), "--locked"],
            ["audit", "--file", str(ROOT / "Cargo.lock"), "--deny", "warnings"],
        ])

    def test_a_failed_or_outdated_check_stops_the_push_preflight(self) -> None:
        for index, command in enumerate(("upgrade", "update", "audit"), start=1):
            with self.subTest(command=command):
                self.log.unlink(missing_ok=True)
                self.environment["STUB_FAIL"] = command
                result = self.run_check()
                self.assertEqual(result.returncode, 42)
                self.assertEqual(len(self.calls()), index)

    def test_offline_freshness_is_rejected(self) -> None:
        self.environment["CARGO_NET_OFFLINE"] = "true"
        result = self.run_check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("online", result.stderr)
        self.assertEqual(self.calls(), [])

    def gh_stub(self, incoming: str = "", fail: bool = False, pulls: list | None = None) -> None:
        """Answer only REST `gh api` calls; GraphQL subcommands (pr, repo) exit 2."""
        gh = self.directory / "gh-stub"
        gh.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, re, subprocess, sys\n"
            "args = sys.argv[1:]\n"
            "with open(os.environ['GH_LOG'], 'a', encoding='utf-8') as stream:\n"
            "    stream.write(json.dumps(args) + '\\n')\n"
            "if os.environ.get('GH_FAIL'):\n"
            "    sys.exit(23)\n"
            "if args[:1] != ['api']:\n"
            "    sys.exit(2)\n"
            "rest = [arg for arg in args[1:] if arg != '--paginate']\n"
            "query = rest[rest.index('--jq') + 1]\n"
            "endpoint = rest[0]\n"
            "if re.fullmatch(r'repos/[^/?]+/[^/?]+', endpoint):\n"
            "    print(endpoint.removeprefix('repos/'))\n"
            "elif re.fullmatch(r'repos/[^/?]+/[^/?]+/pulls\\?state=open&per_page=100', endpoint):\n"
            "    if 'GH_PULLS' in os.environ:\n"
            "        print(subprocess.run(['jq', '-r', query], input=os.environ['GH_PULLS'],\n"
            "              text=True, capture_output=True, check=True).stdout, end='')\n"
            "    else:\n"
            "        print(os.environ['GH_OUTPUT'], end='')\n"
            "else:\n"
            "    sys.exit(2)\n", encoding="utf-8",
        )
        gh.chmod(0o755)
        self.gh_log = self.directory / "gh.jsonl"
        self.environment.update({
            "GH_BIN": str(gh), "GH_LOG": str(self.gh_log), "GH_OUTPUT": incoming,
            "GH_REPO": "gedankrayze/depscan",
        })
        if fail:
            self.environment["GH_FAIL"] = "1"
        if pulls is not None:
            self.environment["GH_PULLS"] = json.dumps(pulls)

    def gh_calls(self) -> list[list[str]]:
        return [json.loads(line) for line in self.gh_log.read_text().splitlines()]

    def test_incoming_pr_check_precedes_dependency_freshness(self) -> None:
        self.gh_stub("#74\tdevelop <- renovate/x\trenovate[bot]\tupdate\turl\n")
        result = self.run_check("pre-push-check.sh")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("incoming pull requests", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_empty_incoming_queue_runs_all_freshness_checks_over_rest_only(self) -> None:
        self.gh_stub("")
        result = self.run_check("pre-push-check.sh")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.calls()), 3)
        calls = self.gh_calls()
        self.assertTrue(all(call[0] == "api" for call in calls), calls)
        self.assertEqual(calls[0], ["api", "repos/gedankrayze/depscan", "--jq", ".full_name"])
        self.assertEqual(calls[1][:3], [
            "api", "--paginate", "repos/gedankrayze/depscan/pulls?state=open&per_page=100",
        ])

    def test_github_failure_is_not_treated_as_an_empty_queue(self) -> None:
        self.gh_stub("", fail=True)
        self.assertNotEqual(self.run_check("pre-push-check.sh").returncode, 0)
        self.assertEqual(self.calls(), [])

    def test_repository_resolves_from_ssh_https_and_proxied_remotes(self) -> None:
        for remote in (
            "git@github.com:gedankrayze/depscan.git",
            "https://github.com/gedankrayze/depscan.git",
            "http://local_proxy@127.0.0.1:41234/git/gedankrayze/depscan",
        ):
            with self.subTest(remote=remote):
                checkout = Path(tempfile.mkdtemp(dir=self.directory))
                subprocess.run(["git", "init", "-q", str(checkout)], check=True)
                subprocess.run(["git", "-C", str(checkout), "remote", "add", "origin", remote], check=True)
                self.gh_stub("#1\tincoming\n")
                self.environment.pop("GH_REPO")
                self.gh_log.unlink(missing_ok=True)
                result = subprocess.run(
                    ["bash", str(ROOT / "scripts" / "pre-push-check.sh")], cwd=checkout,
                    env=self.environment, text=True, capture_output=True, check=False,
                )
                self.assertIn("incoming pull requests", result.stderr)
                self.assertEqual(self.gh_calls()[0][:2], ["api", "repos/gedankrayze/depscan"])

    @unittest.skipUnless(shutil.which("jq"), "jq is required to evaluate the gh --jq filter")
    def test_only_this_repositorys_develop_to_main_pr_is_outgoing(self) -> None:
        def pull(number: int, head: str, base: str, owner: str | None) -> dict:
            repo = {"full_name": f"{owner}/depscan"} if owner else None
            return {"number": number, "head": {"ref": head, "repo": repo}, "base": {"ref": base},
                    "user": {"login": "someone"}, "title": f"PR {number}", "html_url": f"u{number}"}

        own = pull(123, "develop", "main", "gedankrayze")
        self.gh_stub(pulls=[own])
        result = self.run_check("pre-push-check.sh")
        self.assertEqual(result.returncode, 0, result.stderr)

        self.log.unlink(missing_ok=True)
        self.gh_stub(pulls=[own, pull(7, "develop", "main", "fork"),
                            pull(8, "renovate/x", "develop", "gedankrayze"),
                            pull(9, "develop", "main", None)])
        result = self.run_check("pre-push-check.sh")
        self.assertNotEqual(result.returncode, 0)
        for number in ("#7", "#8", "#9"):
            self.assertIn(number, result.stderr)
        self.assertNotIn("#123", result.stderr)
        self.assertEqual(self.calls(), [])


if __name__ == "__main__":
    unittest.main()
