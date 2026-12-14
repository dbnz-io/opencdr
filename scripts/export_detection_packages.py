"""Export Core's embedded detection packages from exact reviewed Git objects.

This maintainer command performs no network, owner import, deployment or runtime
activation. Working-tree catalog documents are never an input. Original source
JSON remains intact; only its root created_by author annotation is omitted from
the runtime document, whose audit identity belongs to the native owner writer.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.domain.rule_schema import (  # noqa: E402
    LIST_CONDITION_OPS,
    iter_rule_conditions,
    validate_rule_document,
)
from src.management.detection_query import canonical  # noqa: E402

SCHEMA = "opencdr.detection-packages/v1"
REPOSITORY = "https://github.com/dbnz-io/opencdr-detection-rules"
METADATA_COMMIT = "0f79bdf309cefd66e7a79edcef59a192e817e71c"
SOURCE_COMMIT = "6acc11f89a71aff5e06cc546b002b55cf6fca35c"
RELEASE_ID = "aws-core-packages-2026-12-14"
SOURCE_ROOT = f"catalog/source/{RELEASE_ID}"
PACKAGE_ROOT = f"catalog/packages/{RELEASE_ID}"
MINIMUM_RULE_CONTRACT = "3.2.0"
PROFILES = {"aws-essential": 11, "aws-standard": 20, "aws-extended": 26}
POSTURE = {
    "selection_effect": "prepare-review-only",
    "response": "separate-explicit-effects-review",
    "activation": "separate-authorized-release",
    "source_modification": "forbidden-by-metadata",
}
AUDIT_FIELDS = {"rev", "created_by", "updated_by", "updated_at", "timestamp"}
IDENTITY = re.compile(r"[a-z][a-z0-9-]{0,79}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    """Match Core's native case-store digest, including ASCII escaping."""
    return sha256(canonical(value).encode())


def _unique_pairs(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate JSON field")
    return result


def decode(raw):
    def nonfinite(_):
        raise ValueError("Nonfinite JSON value")

    return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=nonfinite)


class GitCatalog:
    """Read regular blobs at immutable commits, independently of local edits."""

    def __init__(self, repository):
        self.repository = Path(repository).expanduser().resolve()
        self._blobs = {}

    def git(self, *arguments):
        environment = {
            key: value for key, value in os.environ.items() if not key.startswith("GIT_")
        }
        return subprocess.check_output(
            ["git", "--no-replace-objects", "-C", str(self.repository), *arguments],
            env=environment,
            stderr=subprocess.PIPE,
        )

    def blob(self, commit, path):
        require(commit in {METADATA_COMMIT, SOURCE_COMMIT}, "Unsupported catalog commit")
        name = PurePosixPath(path)
        require(
            isinstance(path, str)
            and not name.is_absolute()
            and ".." not in name.parts
            and "\\" not in path
            and name.as_posix() == path
            and name.suffix == ".json",
            "Unsafe catalog path",
        )
        key = (commit, path)
        if key in self._blobs:
            return self._blobs[key]
        listing = self.git("ls-tree", "-z", commit, "--", path).split(b"\0")
        require(len(listing) == 2 and not listing[-1], "Missing or ambiguous catalog blob")
        fields, actual_path = listing[0].split(b"\t", 1)
        mode, kind, _ = fields.split()
        require(
            mode == b"100644" and kind == b"blob" and actual_path.decode() == path,
            "Catalog input must be a regular nonexecutable Git blob",
        )
        raw = self.git("show", commit + ":" + path)
        require(0 < len(raw) <= 1_000_000, "Catalog blob exceeds its bound")
        self._blobs[key] = raw
        return raw

    def document(self, commit, path):
        return decode(self.blob(commit, path))


def native_document(raw):
    source_document = decode(raw)
    require(isinstance(source_document, dict), "Native source must be a JSON object")
    document = dict(source_document)
    document.pop("created_by", None)
    return document


def native_rule(entry, raw, review):
    """Require the original reviewed rule; never strip or invent runtime effects."""
    require(
        entry.get("kind") == "signal"
        and entry.get("scope") == "default"
        and entry.get("quality_status") == "validated-content"
        and entry.get("response_review_required") is False
        and entry.get("dependency_review") == {"references": [], "dynamic_signal_selection": []}
        and entry.get("source_enabled") is True
        and type(entry.get("source_notify")) is bool,
        "Rule is not a reviewed standalone default signal",
    )
    path = PurePosixPath(entry["path"])
    require(
        not path.is_absolute()
        and ".." not in path.parts
        and len(path.parts) >= 2
        and path.parts[0] in {"cloudtrail", "guardduty"}
        and path.suffix == ".json"
        and len(raw) <= 65_536,
        "Unsupported native rule path or size",
    )
    require(sha256(raw) == entry["sha256"], "Native Git blob differs from its release pin")
    document = native_document(raw)
    validate_rule_document(document)
    require(
        document.get("rule_id") == entry["id"]
        and document.get("rule_kind") == entry["kind"]
        and type(document.get("version")) is int
        and document["version"] == entry["version"]
        and document.get("enabled") is entry["source_enabled"]
        and document.get("notify") is entry["source_notify"]
        and document.get("tags") == entry.get("tags")
        and not document.get("response_module")
        and not document.get("response_actions")
        and not (AUDIT_FIELDS & document.keys())
        and not any(
            condition.get("op") in LIST_CONDITION_OPS
            for condition in iter_rule_conditions(document)
        ),
        "Native identity, dependencies or effects differ from the reviewed signal",
    )
    require(
        isinstance(review, dict)
        and review.get("rule_id") == entry["id"]
        and review.get("assessment_complete") is True
        and review.get("quality_status") == "validated-content"
        and review.get("version") == entry["version"]
        and review.get("source_path") == entry["path"]
        and review.get("source_sha256") == entry["sha256"],
        "Rule quality assessment is missing or stale",
    )
    return {
        "rule_id": entry["id"],
        "path": entry["path"],
        "source_version": entry["version"],
        "source_sha256": entry["sha256"],
        "source_json": raw.decode("utf-8"),
        "document": document,
        "native_document_sha256": digest(document),
    }


def build_catalog(repository):
    source = GitCatalog(repository)
    release_path = f"catalog/releases/{RELEASE_ID}.json"
    release_raw = source.blob(METADATA_COMMIT, release_path)
    release = decode(release_raw)
    require(
        release.get("schema_version") == "2.0.0"
        and release.get("id") == RELEASE_ID
        and release.get("repository") == REPOSITORY
        and release.get("commit") == SOURCE_COMMIT
        and release.get("minimum_rule_contract") == MINIMUM_RULE_CONTRACT,
        "Unexpected reviewed catalog release",
    )
    quality_path = f"{PACKAGE_ROOT}/quality/rule-reviews.json"
    quality_raw = source.blob(METADATA_COMMIT, quality_path)
    require(
        release.get("quality_review") == {"path": quality_path, "sha256": sha256(quality_raw)},
        "Quality review differs from its release pin",
    )
    quality = decode(quality_raw)
    reviews = {item["rule_id"]: item for item in quality["rules"]}
    require(len(reviews) == len(quality["rules"]), "Duplicate quality assessment")
    entries = {item["id"]: item for item in release["entries"] if item["kind"] != "list"}
    require(
        len(entries) == sum(item["kind"] != "list" for item in release["entries"]),
        "Duplicate native rule identity",
    )
    profiles, selected = [], set()
    for profile_id, expected_count in PROFILES.items():
        used, visiting, rule_ids = {}, set(), set()

        def visit(kind, identity, *, used=used, visiting=visiting, rule_ids=rule_ids):
            require(
                isinstance(identity, str) and IDENTITY.fullmatch(identity),
                "Invalid program identity",
            )
            key = (kind, identity)
            require(key not in visiting, "Cyclic program recipe")
            if key in used:
                return
            require(kind in {"profile", "set"}, "Unsupported program kind")
            path = f"{PACKAGE_ROOT}/{'profiles' if kind == 'profile' else 'sets'}/{identity}.json"
            raw = source.blob(METADATA_COMMIT, path)
            document = decode(raw)
            require(
                document.get("schema_version") == "2.0.0"
                and document.get("kind") == kind
                and document.get("id") == identity
                and document.get("version") == "2.0.0"
                and document.get("catalog_release") == RELEASE_ID
                and document.get("status") == "content-ready",
                "Program recipe is not from the reviewed content release",
            )
            visiting.add(key)
            if kind == "profile":
                require(
                    document.get("posture") == POSTURE,
                    "Program cannot alter activation or effects",
                )
                parent = document.get("extends")
                if parent is not None:
                    visit("profile", parent)
                members = document["set_ids"]
                require(
                    isinstance(members, list) and len(set(members)) == len(members),
                    "Invalid set membership",
                )
                for member in members:
                    visit("set", member)
            else:
                members = document["rule_ids"]
                require(
                    isinstance(members, list)
                    and members
                    and all(isinstance(member, str) for member in members)
                    and len(set(members)) == len(members),
                    "Invalid rule membership",
                )
                rule_ids.update(members)
            visiting.remove(key)
            used[key] = {
                "kind": kind,
                "id": identity,
                "version": document["version"],
                "manifest_sha256": sha256(raw),
            }

        visit("profile", profile_id)
        require(len(rule_ids) == expected_count, "Reviewed profile membership count changed")
        require(rule_ids <= entries.keys(), "Profile references unknown or retired content")
        chosen = sorted(rule_ids)
        selected.update(chosen)
        profile_source = source.document(
            METADATA_COMMIT, f"{PACKAGE_ROOT}/profiles/{profile_id}.json"
        )
        profile = {
            "id": profile_id,
            "title": profile_source["title"],
            "version": profile_source["version"],
            "rule_ids": chosen,
            "rule_count": len(chosen),
            "program_pins": [used[key] for key in sorted(used)],
            "telemetry_requirements": [
                {
                    "rule_id": name,
                    "telemetry": reviews[name]["telemetry"],
                    "known_ingestion_issue": reviews[name]["known_ingestion_issue"],
                }
                for name in chosen
            ],
        }
        # Bind the proposal hash to the native documents, not only membership IDs.
        profile["rule_pins"] = [
            {
                "rule_id": name,
                "source_sha256": entries[name]["sha256"],
                "source_version": entries[name]["version"],
                "native_document_sha256": digest(
                    native_document(
                        source.blob(SOURCE_COMMIT, f"{SOURCE_ROOT}/{entries[name]['path']}")
                    )
                ),
            }
            for name in chosen
        ]
        profile["sha256"] = digest(profile)
        profiles.append(profile)
    require(len(selected) == 26, "Unexpected reviewed package closure")
    rules = [
        native_rule(
            entries[name],
            source.blob(SOURCE_COMMIT, f"{SOURCE_ROOT}/{entries[name]['path']}"),
            reviews.get(name),
        )
        for name in sorted(selected)
    ]
    data = {
        "schema": SCHEMA,
        "catalog": {
            "repository": REPOSITORY,
            "release_id": RELEASE_ID,
            "metadata_commit": METADATA_COMMIT,
            "source_commit": SOURCE_COMMIT,
            "release_index_sha256": sha256(release_raw),
            "quality_review_sha256": sha256(quality_raw),
            "minimum_rule_contract": MINIMUM_RULE_CONTRACT,
        },
        "profiles": profiles,
        "rules": rules,
    }
    data["sha256"] = digest(data)
    return data


def encoded(data):
    return (json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()


def write_output(path, content, *, check=False):
    path = Path(path)
    require(not path.is_symlink(), "Output must not be a symlink")
    if check:
        require(
            path.is_file() and path.read_bytes() == content,
            "Embedded detection packages are stale",
        )
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        dir=path.parent, prefix=".detection-packages-", delete=False
    ) as file:
        temporary = Path(file.name)
        try:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        temporary.chmod(0o644)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--catalog-repository",
        type=Path,
        default=ROOT.parent / "opencdr-detection-rules",
    )
    parser.add_argument("--output", type=Path, default=ROOT / "src/domain/detection_packages.json")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify exact generated bytes without writing",
    )
    arguments = parser.parse_args(argv)
    try:
        data = build_catalog(arguments.catalog_repository)
        write_output(arguments.output, encoded(data), check=arguments.check)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.CalledProcessError,
    ) as error:
        parser.exit(1, "Detection package export failed: " + str(error) + "\n")
    print(
        json.dumps(
            {
                "output": str(arguments.output),
                "sha256": data["sha256"],
                "profiles": {p["id"]: p["rule_count"] for p in data["profiles"]},
                "check": arguments.check,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
