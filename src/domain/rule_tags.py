"""Optional rule discovery metadata shared by validation, releases and listing."""

from __future__ import annotations

import json
import re
from typing import Any

TAG_CATEGORIES = ("cloud", "service", "tactic", "other")
MAX_TAGS_PER_CATEGORY = 16
MAX_TAG_LENGTH = 64
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SLUG = re.compile(r"[a-z0-9][a-z0-9-]*")
_TACTIC = re.compile(r"TA[0-9]{4}")


def rule_tag_contract() -> dict[str, Any]:
    return {
        "version": 1,
        "categories": list(TAG_CATEGORIES),
        "max_items_per_category": MAX_TAGS_PER_CATEGORY,
        "max_label_length": MAX_TAG_LENGTH,
        "filter_parameter": "tags",
        "filter_encoding": "json",
        "untagged_parameter": "untagged",
        "filter_match": {"within_category": "any", "across_categories": "all"},
    }


def normalize_rule_tags(value: Any) -> dict[str, list[str]]:
    """Return an independent, validated copy with canonical slug and tactic values."""
    if not isinstance(value, dict):
        raise ValueError("tags must be an object")
    if value.keys() - set(TAG_CATEGORIES):
        raise ValueError(f"tags may contain only {', '.join(TAG_CATEGORIES)}")

    tags: dict[str, list[str]] = {}
    for category, values in value.items():
        path = f"tags.{category}"
        if not isinstance(values, list) or len(values) > MAX_TAGS_PER_CATEGORY:
            raise ValueError(f"{path} must be an array of at most {MAX_TAGS_PER_CATEGORY} labels")
        seen: set[str] = set()
        tags[category] = []
        for raw in values:
            if not isinstance(raw, str) or _CONTROL.search(raw):
                raise ValueError(f"{path} labels must be text without control characters")
            label = raw.strip()
            if not label or len(label) > MAX_TAG_LENGTH:
                raise ValueError(f"{path} labels must be 1–{MAX_TAG_LENGTH} characters")
            if category in ("cloud", "service"):
                label = label.lower()
                if not _SLUG.fullmatch(label):
                    raise ValueError(f"{path} labels must be lowercase slugs")
            elif category == "tactic":
                label = label.upper()
                if not _TACTIC.fullmatch(label):
                    raise ValueError(
                        f"{path} labels must be MITRE ATT&CK tactic IDs such as TA0001"
                    )
            key = label.lower()
            if key not in seen:
                seen.add(key)
                tags[category].append(label)
    return tags


def parse_rule_tag_filter(raw: str | None) -> dict[str, list[str]]:
    if raw is None:
        return {}
    try:
        value = json.loads(raw)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("tags query parameter must be a JSON object") from exc
    return {category: labels for category, labels in normalize_rule_tags(value).items() if labels}


def parse_rule_tag_selection(
    raw: str | None, untagged: str | None
) -> tuple[dict[str, list[str]], bool]:
    tags = parse_rule_tag_filter(raw)
    if untagged not in (None, "true", "false"):
        raise ValueError("untagged query parameter must be true or false")
    if untagged == "true" and tags:
        raise ValueError("untagged=true cannot be combined with category filters")
    return tags, untagged == "true"


def rule_matches_tag_filter(
    rule: dict[str, Any], tags: dict[str, list[str]], *, untagged: bool = False
) -> bool:
    """Match any requested value per category and every requested category."""
    if not untagged and not any(tags.values()):
        return True
    try:
        stored = normalize_rule_tags(rule.get("tags", {}))
    except ValueError:
        # Releases before tag validation could store opaque tags values.
        return False
    if untagged:
        return not any(stored.values())
    return all(
        {label.lower() for label in values} & {label.lower() for label in stored.get(category, [])}
        for category, values in tags.items()
        if values
    )
