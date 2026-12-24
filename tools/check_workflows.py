"""Check the public workflow trust boundary without executing workflow contents."""

import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PIN = re.compile(
    r"venus-os-ci-toolkit/\.github/workflows/[^@\s]+@([0-9a-f]{40})"
)
ACTION_PIN = re.compile(r"venus-os-ci-toolkit/actions/[^@\s]+@([0-9a-f]{40})")


def named_revisions(pattern, names=None):
    """Every toolkit revision the workflows name, read from the workflows themselves.

    A pin is a fact about this tree, not a constant a test may hold: a checker
    that carries the revision as a literal describes the tree it was written for
    and stays quiet the next time the pin moves.
    """
    directory = ROOT / ".github/workflows"
    paths = (
        [directory / name for name in names]
        if names
        else sorted((*directory.glob("*.yml"), *directory.glob("*.yaml")))
    )
    return sorted(
        {
            match.group(1)
            for path in paths
            if path.is_file()
            for match in pattern.finditer(path.read_text())
        }
    )


def single_revision(pattern, kind, names=None):
    """The one revision a kind of call site names, refusing a tree that names two."""
    revisions = named_revisions(pattern, names)
    if len(revisions) != 1:
        raise RuntimeError(
            f"The workflows must name one {kind} revision, not "
            + (", ".join(revisions) if revisions else "none")
        )
    return revisions[0]


TOOLKIT = single_revision(WORKFLOW_PIN, "toolkit workflow")
# Composite actions carry their own pin, which may diverge from the workflow pin.
TOOLKIT_ACTIONS = single_revision(ACTION_PIN, "toolkit composite action")
# The merge caller is reviewed separately, so its pin is read from its own file.
MERGE_TOOLKIT = single_revision(
    WORKFLOW_PIN, "auto-merge toolkit workflow", ["auto-merge.yml"]
)
# These reviewed callers execute only pinned toolkit metadata logic on hosted
# runners. Any byte change needs independent review and an intentional pin update;
# neither a filename alone nor a privileged event grants an exemption. The digests
# are exact bytes, so the pin render changes them whenever it moves a caller's own
# `uses:` revision: a render reddens this record, and the reader confirms the diff
# is the pin line and records the bytes the tree now carries at the pin it names.
# The name this table is declared under, so a pin wave reads it from the tree
# instead of guessing at one literal: `scripts/converge_toolkit_pins.py` rewrites
# every file-keyed digest here after it moves the pin, from the bytes it just wrote.
# toolkit-pin-table: METADATA_CALLERS
METADATA_CALLERS = {
    "auto-approve.yml": "4df053042dacd8c435f490ae65f2677c75117945daf761b9323f7210fdb5ba30",
    "auto-merge.yml": "fe0c2efa362bc13cd244a3a69501d5f74defeeb685ba4ca5069ed71721273adf",
}


def workflow_errors(name, raw):
    errors = []
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return [f"{name}: workflow must be UTF-8"]
    expected = METADATA_CALLERS.get(name)
    reviewed_metadata = (
        expected is not None and hashlib.sha256(raw).hexdigest() == expected
    )
    if expected is not None and not reviewed_metadata:
        errors.append(
            f"{name}: metadata caller differs from independently reviewed bytes"
        )
    for number, line in enumerate(text.splitlines(), 1):
        value = line.strip()
        if value.startswith("runs-on:") and value.split(":", 1)[1].strip() not in {
            "ubuntu-24.04",
            "ubuntu-24.04-arm",
            "ubuntu-latest",
        }:
            errors.append(f"{name}:{number}: runner must be a literal hosted image")
        match = re.search(r"(?:^|\s)uses:\s*(\S+)", line)
        if match and not match[1].startswith("./"):
            if not re.fullmatch(r"[^@]+@[0-9a-f]{40}", match[1]):
                errors.append(f"{name}:{number}: action must use an immutable commit")
            if "venus-os-ci-toolkit/" in match[1]:
                expected_pin = (
                    TOOLKIT_ACTIONS
                    if "/venus-os-ci-toolkit/actions/" in match[1]
                    else TOOLKIT
                )
                if (
                    name == "auto-merge.yml"
                    and reviewed_metadata
                    and match[1].startswith(
                        "victron-venus/venus-os-ci-toolkit/.github/workflows/auto-merge.yml@"
                    )
                ):
                    expected_pin = MERGE_TOOLKIT
                if not match[1].endswith("@" + expected_pin):
                    errors.append(f"{name}:{number}: shared toolkit revisions differ")
        if re.search(
            r"(?:^|[\s,{])['\"]?secrets['\"]?\s*:\s*['\"]?inherit['\"]?(?=\s|[,}]|$)",
            value,
        ):
            errors.append(f"{name}:{number}: workflows must not inherit secrets")
        if "pull_request_target" in value.split("#", 1)[0] and not reviewed_metadata:
            errors.append(
                f"{name}:{number}: privileged PR events require an exact reviewed metadata caller"
            )
    return errors


def main():
    directory = ROOT / ".github/workflows"
    paths = sorted((*directory.glob("*.yml"), *directory.glob("*.yaml")))
    errors = [
        error
        for path in paths
        for error in workflow_errors(path.name, path.read_bytes())
    ]
    if errors:
        raise SystemExit("\n".join(errors))
    print("Public workflow runner, action pin and token boundaries passed.")


if __name__ == "__main__":
    main()
