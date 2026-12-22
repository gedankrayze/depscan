from __future__ import annotations

import re
import subprocess
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "cloud-setup.sh"


class CloudSetupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = SCRIPT.read_text(encoding="utf-8")
        self.pins = dict(re.findall(r"^([A-Z0-9_]+)=(\S+)$", self.text, re.MULTILINE))

    def test_script_parses(self) -> None:
        subprocess.run(["bash", "-n", str(SCRIPT)], check=True)

    def test_toolchains_match_the_project_channel_and_msrv(self) -> None:
        channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
        self.assertEqual(self.pins["TOOLCHAIN"], channel)
        self.assertEqual(self.pins["MSRV"], manifest["workspace"]["package"]["rust-version"])

    def test_freshness_tools_are_pinned_exactly_and_installed_locked(self) -> None:
        freshness = (ROOT / "scripts" / "check-dependency-freshness.sh").read_text()
        for subcommand, crate, pin in (
            ("upgrade", "cargo-edit", "CARGO_EDIT_VERSION"),
            ("audit", "cargo-audit", "CARGO_AUDIT_VERSION"),
        ):
            with self.subTest(crate=crate):
                self.assertIn(f'"$cargo_bin" {subcommand} ', freshness)
                self.assertRegex(self.pins[pin], r"^\d+\.\d+\.\d+$")
                self.assertIn(f'install --locked "{crate}@${pin}"', self.text)

    def test_rustup_comes_from_an_allowlisted_pinned_and_verified_download(self) -> None:
        self.assertRegex(self.pins["RUSTUP_VERSION"], r"^\d+\.\d+\.\d+$")
        for arch in ("X86_64", "AARCH64"):
            self.assertRegex(self.pins[f"RUSTUP_SHA256_{arch}"], r"^[0-9a-f]{64}$")
        self.assertIn("https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/", self.text)
        self.assertNotIn("sh.rustup.rs", self.text)
        self.assertIn("checksum mismatch", self.text)
        self.assertIn("rustup set auto-self-update disable", self.text)


if __name__ == "__main__":
    unittest.main()
