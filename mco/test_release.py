# SPDX-License-Identifier: EUPL-1.2
"""Tests of mco/release.py and of the release job's wiring in the workflow.

Only files made in a temporary folder are used: no build, key, network or device.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RELEASE = ROOT / "mco/release.py"
WORKFLOW = ROOT / ".github/workflows/mco.yaml"
TESTKEYS_LINE = ("Files marked -testkeys were built with update keys made in the job and thrown away. "
                 "A box running one can never take a signed update. They are not for customers.")
HARDWARE_LINE = "Every hardware result is NOT TESTED; see mco/HARDWARE.md."
SLOT = 0x200000
ORIGIN = "https://relay.secret.example"
REAL_RELAY = "relay.secret.example"
KEY_MAIN = "04" + "ab" * 64
KEY_SPARE = "04" + "cd" * 64
THROWAWAY = ["04" + "11" * 64, "04" + "22" * 64]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def make_env(root, env, *, image=b"image-bytes", slot=SLOT, factory=None, name=None, dropped=False,
             relay=REAL_RELAY, keys=(KEY_MAIN, KEY_SPARE), flavour=None):
    """One folder as `build.py build --out` writes it: a real relay and the real keys by default."""
    flavour = flavour or env.rsplit("_", 1)[1]
    folder = root / (name or env)
    folder.mkdir(parents=True)
    manifest = {"imageBytes": len(image), "otaSlotBytes": slot, "imageSHA256": sha(image),
                "origin": f"https://{relay}" if flavour != "open" else None,
                "inputs": {"env": env, "flavour": flavour,
                           "relay": {"host": relay, "port": 443} if flavour != "open" else None,
                           "updateKeys": list(keys) if flavour == "secure" else None}}
    (folder / "firmware.bin").write_bytes(image)
    (folder / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    sums = f"{sha(image)}  firmware.bin\n"
    if factory is not None:
        (folder / "factory.bin").write_bytes(factory)
        sums += f"{sha(factory)}  factory.bin\n"
    (folder / "SHA256SUMS").write_text(sums)
    if dropped:
        (folder / "dropped").write_text("")
    return folder


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.src = self.tmp / "in"
        self.src.mkdir()
        self.out = self.tmp / "out"

    def keys(self, *pairs, folder="keys"):
        """A keys folder holding the named files, as (name, point) pairs."""
        path = self.tmp / folder
        path.mkdir()
        for name, point in pairs:
            (path / name).write_text(point + "\n")
        return path

    def real_keys(self):
        return self.keys(("main.txt", KEY_MAIN), ("spare.txt", KEY_SPARE))

    def run_release(self, keys=None):
        """Without a keys folder, as before the owner adds the public keys."""
        return release.assemble(self.src, self.out, keys_dir=keys or self.tmp / "no-keys")

    def files(self):
        return sorted(p.name for p in self.out.iterdir())

    def notes(self):
        return (self.out / "RELEASE-NOTES.md").read_text()


class AssembleTests(Base):
    def test_names_are_prefixed_and_the_sums_follow(self):
        make_env(self.src, "mco_octa_v4_open")
        make_env(self.src, "mco_esp32dev_8M_secure", factory=b"whole-flash", relay="relay.invalid",
                 keys=THROWAWAY)
        self.run_release()
        self.assertEqual(set(self.files()), {
            "RELEASE-NOTES.md", "SHA256SUMS",
            "mco_esp32dev_8M_secure-testkeys-norelay.factory.bin",
            "mco_esp32dev_8M_secure-testkeys-norelay.firmware.bin",
            "mco_esp32dev_8M_secure-testkeys-norelay.manifest.json",
            "mco_esp32dev_8M_secure-testkeys-norelay.SHA256SUMS",
            "mco_octa_v4_open.firmware.bin", "mco_octa_v4_open.manifest.json",
            "mco_octa_v4_open.SHA256SUMS"})
        per_env = (self.out / "mco_esp32dev_8M_secure-testkeys-norelay.SHA256SUMS").read_text()
        manifest = (self.src / "mco_esp32dev_8M_secure/manifest.json").read_bytes()
        self.assertEqual(per_env, f"{sha(b'image-bytes')}  mco_esp32dev_8M_secure-testkeys-norelay.firmware.bin\n"
                                  f"{sha(b'whole-flash')}  mco_esp32dev_8M_secure-testkeys-norelay.factory.bin\n"
                                  f"{sha(manifest)}  mco_esp32dev_8M_secure-testkeys-norelay.manifest.json\n")

    def test_one_sums_file_covers_every_other_uploaded_file(self):
        make_env(self.src, "mco_octa_v4_open")
        make_env(self.src, "mco_octa_v4_secure", factory=b"f")
        self.run_release()
        lines = (self.out / "SHA256SUMS").read_text().splitlines()
        covered = {line.split("  ", 1)[1]: line.split("  ", 1)[0] for line in lines}
        self.assertEqual(set(covered), set(self.files()) - {"SHA256SUMS"})
        for name, digest in covered.items():
            self.assertEqual(digest, sha((self.out / name).read_bytes()), name)

    def test_the_combined_sums_cover_the_manifest(self):
        make_env(self.src, "mco_octa_v4_secure")
        self.run_release(self.real_keys())
        covered = dict(line.split("  ", 1)[::-1] for line in (self.out / "SHA256SUMS").read_text().splitlines())
        name = "mco_octa_v4_secure.manifest.json"
        self.assertEqual(covered[name], sha((self.out / name).read_bytes()))

    def test_a_manifest_changed_after_the_build_sums_listed_it_is_refused(self):
        folder = make_env(self.src, "mco_octa_v4_secure")
        manifest = (folder / "manifest.json").read_bytes()
        (folder / "SHA256SUMS").write_text((folder / "SHA256SUMS").read_text() + f"{sha(manifest)}  manifest.json\n")
        changed = json.loads(manifest)
        changed["security"] = 0
        (folder / "manifest.json").write_text(json.dumps(changed))
        with self.assertRaisesRegex(SystemExit, "manifest.json differs"):
            self.run_release(self.real_keys())

    def test_a_build_sums_file_may_or_may_not_name_the_manifest(self):
        folder = make_env(self.src, "mco_octa_v4_open")
        sums = folder / "SHA256SUMS"
        sums.write_text(sums.read_text() + f"{sha((folder / 'manifest.json').read_bytes())}  manifest.json\n")
        self.run_release()
        self.assertIn("mco_octa_v4_open.manifest.json", (self.out / "mco_octa_v4_open.SHA256SUMS").read_text())

    def test_a_wrong_manifest_line_in_the_build_sums_is_refused(self):
        folder = make_env(self.src, "mco_octa_v4_open")
        sums = folder / "SHA256SUMS"
        sums.write_text(sums.read_text() + f"{sha(b'other')}  manifest.json\n")
        with self.assertRaisesRegex(SystemExit, "manifest.json differs"):
            self.run_release()

    def test_factory_is_uploaded_only_where_the_build_wrote_one(self):
        make_env(self.src, "mco_octa_v4_cloud")
        make_env(self.src, "mco_octa_v4_secure", factory=b"f")
        self.run_release(self.real_keys())
        self.assertFalse(any("cloud.factory" in n for n in self.files()))
        self.assertIn("mco_octa_v4_secure.factory.bin", self.files())

    def test_suffix_testkeys_applies_to_secure_only(self):
        for env in ("mco_octa_v4_open", "mco_octa_v4_cloud", "mco_octa_v4_secure"):
            make_env(self.src, env, keys=THROWAWAY)
        self.run_release()
        self.assertEqual(sorted(n for n in self.files() if n.endswith(".firmware.bin")), [
            "mco_octa_v4_cloud.firmware.bin", "mco_octa_v4_open.firmware.bin",
            "mco_octa_v4_secure-testkeys.firmware.bin"])

    def test_suffix_norelay_comes_from_the_relay_the_manifest_records(self):
        for env in ("mco_octa_v4_open", "mco_octa_v4_cloud", "mco_octa_v4_secure"):
            make_env(self.src, env, relay="relay.invalid")
        make_env(self.src, "mco_esp32dev_8M_cloud")  # a real relay: no suffix
        self.run_release(self.real_keys())
        self.assertEqual(sorted(n for n in self.files() if n.endswith(".firmware.bin")), [
            "mco_esp32dev_8M_cloud.firmware.bin",
            "mco_octa_v4_cloud-norelay.firmware.bin", "mco_octa_v4_open.firmware.bin",
            "mco_octa_v4_secure-norelay.firmware.bin"])

    def test_no_suffix_when_keys_and_relay_are_real(self):
        make_env(self.src, "mco_octa_v4_secure", factory=b"f")
        self.run_release(self.real_keys())
        self.assertIn("mco_octa_v4_secure.firmware.bin", self.files())
        notes = self.notes()
        self.assertNotIn("-testkeys", notes)
        self.assertNotIn("connects to no relay", notes)

    def test_real_keys_must_be_the_ones_the_build_recorded(self):
        make_env(self.src, "mco_octa_v4_secure", keys=THROWAWAY)
        with self.assertRaisesRegex(SystemExit, "mco_octa_v4_secure.*update keys"):
            self.run_release(self.real_keys())
        self.assertFalse(self.out.exists())

    def test_key_files_are_compared_after_stripping_and_in_order(self):
        make_env(self.src, "mco_octa_v4_secure", keys=(KEY_SPARE, KEY_MAIN))
        with self.assertRaisesRegex(SystemExit, "update keys"):
            self.run_release(self.real_keys())

    def test_testkeys_when_the_files_are_absent_whatever_the_manifest_holds(self):
        make_env(self.src, "mco_octa_v4_secure")
        self.run_release(self.tmp / "absent")
        self.assertIn("mco_octa_v4_secure-testkeys.firmware.bin", self.files())

    def test_notes_lines_follow_the_suffixes(self):
        make_env(self.src, "mco_octa_v4_secure", relay="relay.invalid", keys=THROWAWAY)
        self.run_release()
        notes = self.notes()
        self.assertIn(TESTKEYS_LINE, notes)
        self.assertIn(HARDWARE_LINE, notes)
        self.assertRegex(notes, r"-norelay.*connects to no relay.*not for customers")

    def test_the_flavour_comes_from_the_env_name(self):
        make_env(self.src, "mco_octa_v4_secure", flavour="open")
        with self.assertRaisesRegex(SystemExit, "mco_octa_v4_secure.*flavour"):
            self.run_release(self.real_keys())

    def test_an_env_name_of_no_flavour_is_refused(self):
        make_env(self.src, "mco_octa_v4_weird", flavour="weird")
        with self.assertRaisesRegex(SystemExit, "flavour"):
            self.run_release()

    def test_notes_have_a_row_per_env_with_headroom(self):
        make_env(self.src, "mco_octa_v4_open", image=b"x" * 1000, slot=SLOT)
        self.run_release()
        self.assertIn(f"| mco_octa_v4_open | 1000 | {SLOT} | {SLOT - 1000} |", self.notes())

    def test_notes_never_name_the_relay_or_anyone(self):
        make_env(self.src, "mco_octa_v4_cloud")
        self.run_release()
        notes = self.notes()
        self.assertNotIn(ORIGIN, notes)
        self.assertNotIn("secret.example", notes)
        self.assertNotRegex(notes, r"https?://")


class DroppedTests(Base):
    def test_low_headroom_is_dropped_and_listed(self):
        make_env(self.src, "mco_octa_v4_open")
        make_env(self.src, "mco_octa_v4_secure", image=b"x" * (SLOT - 32767), factory=b"f")
        self.run_release()
        self.assertFalse(any(n.startswith("mco_octa_v4_secure") for n in self.files()))
        self.assertRegex(self.notes(), r"(?s)Dropped.*mco_octa_v4_secure.*32767")
        self.assertIn("mco_octa_v4_open.firmware.bin", self.files())

    def test_exactly_the_floor_is_kept(self):
        make_env(self.src, "mco_octa_v4_open", image=b"x" * (SLOT - 32768))
        self.run_release()
        self.assertIn("mco_octa_v4_open.firmware.bin", self.files())
        self.assertNotIn("Dropped", self.notes())

    def test_the_job_s_dropped_marker_drops_an_env(self):
        make_env(self.src, "mco_octa_v4_open", dropped=True)
        make_env(self.src, "mco_octa_v4_cloud")
        self.run_release()
        self.assertFalse(any(n.startswith("mco_octa_v4_open") for n in self.files()))
        self.assertIn("Dropped", self.notes())

    def test_a_dropped_env_is_still_checked(self):
        folder = make_env(self.src, "mco_octa_v4_open", dropped=True)
        (folder / "firmware.bin").write_bytes(b"tampered")
        with self.assertRaises(SystemExit):
            self.run_release()


class RefusalTests(Base):
    def refuses(self, pattern):
        with self.assertRaisesRegex(SystemExit, pattern):
            self.run_release()
        self.assertFalse(self.out.exists() and any(self.out.iterdir()))

    def test_manifest_env_must_match_the_folder(self):
        make_env(self.src, "mco_octa_v4_open", name="mco_octa_v4_cloud")
        self.refuses("mco_octa_v4_cloud.*mco_octa_v4_open")

    def test_missing_firmware(self):
        make_env(self.src, "mco_octa_v4_open")
        (self.src / "mco_octa_v4_open/firmware.bin").unlink()
        self.refuses("firmware.bin")

    def test_missing_manifest(self):
        make_env(self.src, "mco_octa_v4_open")
        (self.src / "mco_octa_v4_open/manifest.json").unlink()
        self.refuses("manifest.json")

    def test_missing_sums(self):
        make_env(self.src, "mco_octa_v4_open")
        (self.src / "mco_octa_v4_open/SHA256SUMS").unlink()
        self.refuses("SHA256SUMS")

    def test_image_differs_from_manifest(self):
        folder = make_env(self.src, "mco_octa_v4_open")
        manifest = json.loads((folder / "manifest.json").read_text())
        manifest["imageSHA256"] = sha(b"other")
        (folder / "manifest.json").write_text(json.dumps(manifest))
        self.refuses("manifest")

    def test_file_differs_from_sums(self):
        folder = make_env(self.src, "mco_octa_v4_secure", factory=b"f")
        (folder / "factory.bin").write_bytes(b"changed")
        self.refuses("factory.bin")

    def test_sums_must_name_a_present_factory(self):
        folder = make_env(self.src, "mco_octa_v4_secure", factory=b"f")
        (folder / "factory.bin").write_bytes(b"f")
        (folder / "SHA256SUMS").write_text(f"{sha(b'image-bytes')}  firmware.bin\n")
        self.refuses("factory.bin")

    def test_nothing_to_release(self):
        self.refuses("no env")

    def test_every_env_dropped_is_not_a_release(self):
        make_env(self.src, "mco_octa_v4_open", dropped=True)
        self.refuses("nothing")

    def test_existing_output_is_refused(self):
        make_env(self.src, "mco_octa_v4_open")
        self.out.mkdir()
        (self.out / "stale").write_text("x")
        with self.assertRaisesRegex(SystemExit, "already"):
            self.run_release()
        self.assertEqual(self.files(), ["stale"])


class KeysTests(Base):
    def test_one_key_file_alone_is_refused(self):
        make_env(self.src, "mco_octa_v4_secure")
        with self.assertRaisesRegex(SystemExit, "spare.txt"):
            self.run_release(self.keys(("main.txt", KEY_MAIN)))

    def test_cli_with_no_keys_makes_testkeys_files(self):
        make_env(self.src, "mco_octa_v4_secure", relay="relay.invalid", keys=THROWAWAY)
        made = subprocess.run([sys.executable, "-B", str(RELEASE), "--in", str(self.src), "--out", str(self.out),
                               "--keys-dir", str(self.keys())], capture_output=True, text=True)
        self.assertEqual(made.returncode, 0, made.stderr)
        self.assertIn("mco_octa_v4_secure-testkeys-norelay.firmware.bin", self.files())

    def test_cli_with_real_keys_adds_no_testkeys(self):
        make_env(self.src, "mco_octa_v4_secure")
        made = subprocess.run([sys.executable, "-B", str(RELEASE), "--in", str(self.src), "--out", str(self.out),
                               "--keys-dir", str(self.real_keys())], capture_output=True, text=True)
        self.assertEqual(made.returncode, 0, made.stderr)
        self.assertIn("mco_octa_v4_secure.firmware.bin", self.files())

    def test_cli_has_no_relay_flag_to_disagree_with_the_build(self):
        made = subprocess.run([sys.executable, "-B", str(RELEASE), "--in", str(self.src), "--out", str(self.out),
                               "--no-relay"], capture_output=True, text=True)
        self.assertEqual(made.returncode, 2)

    def test_cli_failure_is_non_zero_with_a_message(self):
        made = subprocess.run([sys.executable, "-B", str(RELEASE), "--in", str(self.src), "--out", str(self.out),
                               "--keys-dir", str(self.keys())], capture_output=True, text=True)
        self.assertNotEqual(made.returncode, 0)
        self.assertTrue(made.stderr.strip())


def job(text, name):
    """The text of one top-level job of the workflow."""
    match = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [A-Za-z][\w-]*:\n|\Z)", text)
    assert match, name
    return match.group(1)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text()

    def test_release_job_runs_on_tags_only_after_the_builds(self):
        release_job = job(self.text, "release")
        self.assertRegex(release_job, r"needs: \[hygiene, host, mbedtls, firmware\]")
        self.assertIn("if: startsWith(github.ref, 'refs/tags/mco-')", release_job)

    def test_only_the_release_job_can_write(self):
        self.assertRegex(self.text, r"(?m)^permissions:\n  contents: read\n")
        for name in re.findall(r"(?m)^  ([A-Za-z][\w-]*):\n", self.text.split("\njobs:\n", 1)[1]):
            body = job(self.text, name)
            if name == "release":
                self.assertRegex(body, r"(?m)^    permissions:\n      contents: write\n")
            else:
                self.assertNotIn("permissions:", body, name)
        self.assertEqual(len(re.findall(r"contents: write", self.text)), 1)

    def test_no_secret_is_referenced(self):
        self.assertNotRegex(self.text, r"\$\{\{[^}]*\bsecrets\b")
        self.assertNotRegex(self.text, r"(?m)^\s*secrets:|inherit")

    def test_release_is_a_prerelease_from_the_job_token(self):
        body = job(self.text, "release")
        self.assertIn("gh release create", body)
        for flag in ("--verify-tag", "--prerelease", "--notes-file"):
            self.assertIn(flag, body)
        self.assertIn("${{ github.token }}", body)
        self.assertIn("python3 -B mco/release.py", body)
        self.assertIn("actions/download-artifact@v4", body)

    def test_relay_is_a_variable_never_printed_or_defaulted(self):
        self.assertIn("vars.MCO_RELAY", self.text)
        self.assertIn("https://relay.invalid", self.text)
        self.assertNotRegex(self.text, r"(?i)echo[^\n]*MCO_RELAY|RELAY[^\n]*GITHUB_STEP_SUMMARY")

    def test_firmware_keeps_its_output_on_tags_and_drops_by_marker(self):
        body = job(self.text, "firmware")
        self.assertRegex(body, r"(?s)actions/upload-artifact@v4.*retention-days: \d")
        self.assertIn("startsWith(github.ref, 'refs/tags/mco-')", body)
        self.assertIn("dropped", body)
        self.assertIn("32768", body)
        self.assertIn("mco/keys/main.txt", body)

    def test_the_relay_is_masked_and_not_in_job_wide_env(self):
        firmware = job(self.text, "firmware")
        self.assertNotRegex(firmware, r"(?m)^    env:\n(?:      .*\n)*?      RELAY:")
        build = firmware.split("- name: Build and verify", 1)[1].split("- name:", 1)[0]
        self.assertIn("vars.MCO_RELAY", build)
        self.assertRegex(build, r'(?m)^          echo "::add-mask::\$RELAY"')
        self.assertNotIn("MCO_RELAY", job(self.text, "release"))

    def test_the_release_checkout_keeps_no_token(self):
        body = job(self.text, "release")
        self.assertRegex(body, r"actions/checkout@v4\n\s+with:\n\s+persist-credentials: false")

    def test_every_action_is_pinned_like_the_others(self):
        for use in re.findall(r"uses: (\S+)", self.text):
            self.assertRegex(use, r"^actions/[\w/-]+@v\d+$", use)


if __name__ == "__main__":
    unittest.main()
