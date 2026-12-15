"""Versioned, metadata-only runtime content identity. Not a Library artifact hash."""

from __future__ import annotations

import hashlib

from .detection_query import canonical

DOMAIN = "opencdr.runtime-document/1"
# Only root-level storage/release annotations; nested executable values are retained.
ANNOTATIONS = frozenset(
    {
        "rev",
        "timestamp",
        "created_by",
        "updated_by",
        "expected_rev",
        "release_id",
        "release_version",
        "contract_version",
        "content_fingerprint",
        "source_type",
        "source_commit",
        "catalog_generation",
    }
)
MAX_RULES = 50


def fingerprint(document: dict) -> dict:
    content = {k: v for k, v in document.items() if k not in ANNOTATIONS}
    return {
        "domain": DOMAIN,
        "sha256": hashlib.sha256(canonical(content).encode()).hexdigest(),
        "kind": document.get("rule_kind"),
        "runtime_id": document.get("rule_id"),
    }


def rule_metadata(rules: list[dict]) -> dict:
    ordered = sorted(rules, key=lambda r: (str(r.get("rule_kind")), str(r.get("rule_id"))))
    return {
        "complete": len(ordered) <= MAX_RULES,
        "rules": [
            {**fingerprint(rule), "enabled": rule.get("enabled") is True}
            for rule in ordered[:MAX_RULES]
        ],
    }
