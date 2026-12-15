"""Identify native catalog inputs separately from reference and fixture files."""

from pathlib import Path

RULE_ROOTS = ("cloudtrail", "correlation", "guardduty")
LIST_ROOT = "lists"
FIXTURE_STUBS = {
    "test_atomic_rule.json",
    "test_correlation_rule.json",
    "test_detection_rule.json",
}


def catalog_files(
    root: Path, *, include_lists: bool = False, include_fixture_stubs: bool = False
) -> list[Path]:
    kinds = (*RULE_ROOTS, LIST_ROOT) if include_lists else RULE_ROOTS
    folders = [root / kind for kind in kinds]
    folders = [
        directory for directory in folders if directory.is_dir() and not directory.is_symlink()
    ]
    paths = [path for directory in folders for path in directory.rglob("*.json")]
    if not any((root / kind).is_dir() for kind in (*RULE_ROOTS, LIST_ROOT)):
        # A flat directory is still accepted by the legacy standalone CLI.
        paths.extend(
            path
            for path in root.glob("*.json")
            if include_fixture_stubs or path.name not in FIXTURE_STUBS
        )
    return sorted(path for path in paths if path.is_file() and not path.is_symlink())
