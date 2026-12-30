# SPDX-License-Identifier: EUPL-1.2
"""Tests of mco/hygiene.sh messages, on throwaway git repositories.

Each test makes a repository in a temporary folder with a copy of the script
and an mco/BASE naming its first commit, commits the messages under test on
top, and runs the script there. Nothing outside the temporary folder is read
or written.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent / "hygiene.sh"


class Messages(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        self.git("init", "-q")
        (self.repo / "mco").mkdir()
        shutil.copyfile(SCRIPT, self.repo / "mco" / "hygiene.sh")
        self.commit("The upstream base")
        base = self.git("rev-parse", "HEAD").strip()
        (self.repo / "mco" / "BASE").write_text(f"{base} upstream\n")
        self.git("add", "mco/BASE")
        self.commit("Record the base")

    def git(self, *args):
        made = subprocess.run(
            ["git", "-C", str(self.repo), "-c", "user.name=Test", "-c", "user.email=test@example.test",
             "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
            capture_output=True, text=True, env=dict(os.environ, GIT_CONFIG_NOSYSTEM="1"))
        self.assertEqual(made.returncode, 0, made.stderr)
        return made.stdout

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)

    @contextmanager
    def on_top(self):
        """Commits made inside are dropped again afterwards, pass or fail."""
        head = self.git("rev-parse", "HEAD").strip()
        try:
            yield
        finally:
            self.git("reset", "-q", "--hard", head)

    def messages(self):
        return subprocess.run(["bash", "mco/hygiene.sh", "messages"], cwd=self.repo,
                              capture_output=True, text=True)

    def test_a_plain_series_is_clean(self):
        self.commit("Keep the lights on\n\nA body that names the Co-authored-by: rule in passing.")
        made = self.messages()
        self.assertEqual(made.returncode, 0, made.stderr)
        self.assertIn("messages: clean (2 commits", made.stdout)

    def test_trailers_are_refused_in_any_case(self):
        for trailer in ("Co-authored-by: Someone <someone@example.test>",
                        "co-authored-by: Someone <someone@example.test>",
                        "CO-AUTHORED-BY: Someone <someone@example.test>",
                        "Signed-off-by: Someone <someone@example.test>",
                        "signed-off-by: Someone <someone@example.test>",
                        "  Signed-off-by: Someone <someone@example.test>"):
            with self.subTest(trailer), self.on_top():
                self.commit(f"Change a thing\n\nWhy it changed.\n\n{trailer}")
                made = self.messages()
                self.assertEqual(made.returncode, 1, made.stdout)
                self.assertIn(trailer.strip(), made.stderr)

    def test_ai_attribution_is_still_refused(self):
        # Joined here, so this file does not hold the text it tests for.
        for line in ("Gener" + "ated with a tool", "Authored by " + "noreply" + "@anthropic.com"):
            with self.subTest(line), self.on_top():
                self.commit(f"Change a thing\n\n{line}")
                self.assertEqual(self.messages().returncode, 1)
        self.assertEqual(self.messages().returncode, 0)


if __name__ == "__main__":
    unittest.main()
