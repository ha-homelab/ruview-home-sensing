"""Execute the committed CI gate with complete, failed and uncertain results."""

import ast
import copy
import json
import os
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXPECTED = [
    "assumed-activity-container",
    "bridge-container",
    "collector-build",
    "enclosure",
    "firmware-build",
    "packages",
    "public-boundary",
    "scope",
    "security",
    "validate",
]
ALWAYS = ["public-boundary", "scope", "security"]


def workflow_jobs():
    """Every job in the committed workflow and the jobs its `needs:` names."""
    jobs, in_jobs, current = {}, False, None
    for line in (ROOT / ".github/workflows/ci.yml").read_text().splitlines():
        if line == "jobs:":
            in_jobs = True
        elif in_jobs and line.startswith("  ") and not line.startswith("   "):
            current = line.strip()[:-1]
            jobs[current] = []
        elif in_jobs and current and line.startswith("    needs: "):
            names = line.split("needs:", 1)[1].strip().strip("[]")
            jobs[current] = [
                item.strip().strip("'\"") for item in names.split(",") if item.strip()
            ]
    return jobs


class WorkflowScopeTests(unittest.TestCase):
    def results(self, docs=False):
        result = {name: {"result": "success"} for name in EXPECTED}
        result["scope"]["outputs"] = {
            "run": "false" if docs else "true",
            "reason": "documentation-only" if docs else "non-documentation-change",
        }
        if docs:
            for name in set(EXPECTED) - set(ALWAYS):
                result[name]["result"] = "skipped"
        return result

    def gate_script(self):
        gate = (
            (ROOT / ".github/workflows/ci.yml")
            .read_text()
            .split("      - name: Require the exact selected validation path\n", 1)[1]
        )
        return textwrap.dedent(gate.split("        run: |\n", 1)[1])

    def stated_prerequisites(self):
        script = self.gate_script()
        start = script.index("prerequisites = {")
        end = script.index("\n}\n", start) + 2
        return ast.literal_eval(script[start + len("prerequisites = ") : end])

    def run_gate_process(self, result):
        return subprocess.run(
            [sys.executable, "-c", self.gate_script()],
            env={**os.environ, "RESULTS": json.dumps(result)},
            capture_output=True,
            text=True,
            timeout=10,
        )

    def run_gate(self, result):
        return self.run_gate_process(result).returncode

    def test_complete_full_and_documentation_paths(self):
        self.assertEqual(self.run_gate(self.results()), 0)
        self.assertEqual(self.run_gate(self.results(True)), 0)

    def test_failed_cancelled_missing_and_unexpected_results_fail(self):
        for docs in (False, True):
            baseline = self.results(docs)
            for name in EXPECTED:
                bad = copy.deepcopy(baseline)
                del bad[name]
                self.assertNotEqual(self.run_gate(bad), 0)
                for status in ("failure", "cancelled"):
                    bad = copy.deepcopy(baseline)
                    bad[name]["result"] = status
                    self.assertNotEqual(self.run_gate(bad), 0)
            self.assertNotEqual(
                self.run_gate({**baseline, "unexpected": {"result": "success"}}), 0
            )

    def test_unknown_scope_and_unexpected_skips_fail(self):
        for outputs in ({}, {"run": "false"}, {"run": "false", "reason": "git-error"}):
            bad = self.results(True)
            bad["scope"]["outputs"] = outputs
            self.assertNotEqual(self.run_gate(bad), 0)
        for name in ALWAYS:
            bad = self.results(True)
            bad[name]["result"] = "skipped"
            self.assertNotEqual(self.run_gate(bad), 0)
        for name in EXPECTED:
            bad = self.results()
            bad[name]["result"] = "skipped"
            self.assertNotEqual(self.run_gate(bad), 0)

    def test_the_gate_states_the_prerequisites_the_workflow_declares(self):
        declared = {
            name: needs for name, needs in workflow_jobs().items() if name != "gate"
        }
        self.assertEqual(set(declared), set(EXPECTED))
        self.assertEqual(
            self.stated_prerequisites(),
            {name: tuple(needs) for name, needs in declared.items()},
        )

    def test_a_skip_behind_a_failed_prerequisite_refuses_and_names_it(self):
        broken = self.results()
        broken["public-boundary"]["result"] = "failure"
        for name in EXPECTED:
            if name not in {"public-boundary", "scope"}:
                broken[name]["result"] = "skipped"
        completed = self.run_gate_process(broken)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(
            "'public-boundary': {'actual': 'failure', 'expected': 'success'}",
            completed.stderr,
        )
        self.assertIn(
            "never started behind a prerequisite that did not succeed", completed.stderr
        )
        for name in set(EXPECTED) - {"public-boundary", "scope"}:
            self.assertIn(f"'{name}': 'public-boundary'", completed.stderr)
            self.assertNotIn(f"'{name}': {{'actual'", completed.stderr)

    def test_a_skip_no_prerequisite_explains_is_a_failure_of_that_job(self):
        unexplained = self.results()
        unexplained["validate"]["result"] = "skipped"
        completed = self.run_gate_process(unexplained)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(
            "'validate': {'actual': 'skipped', 'expected': 'success'}",
            completed.stderr,
        )
        self.assertNotIn("never started", completed.stderr)

    def test_a_documentation_skip_is_the_only_skip_a_scope_can_prove(self):
        ran_anyway = self.results(True)
        ran_anyway["enclosure"]["result"] = "success"
        self.assertNotEqual(self.run_gate(ran_anyway), 0)


if __name__ == "__main__":
    unittest.main()
