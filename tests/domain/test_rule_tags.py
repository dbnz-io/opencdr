import pytest

from src.domain.rule_tags import (
    normalize_rule_tags,
    parse_rule_tag_selection,
    rule_matches_tag_filter,
    rule_tag_contract,
)


def test_normalization_keeps_first_spelling_and_future_tactic_ids():
    tags = {
        "cloud": [" AWS ", "aws"],
        "service": ["CLOUDTRAIL"],
        "tactic": ["ta0112", "TA9999"],
        "other": [" Audit coverage ", "audit COVERAGE"],
    }
    assert normalize_rule_tags(tags) == {
        "cloud": ["aws"],
        "service": ["cloudtrail"],
        "tactic": ["TA0112", "TA9999"],
        "other": ["Audit coverage"],
    }
    assert rule_tag_contract()["version"] == 1


@pytest.mark.parametrize(
    "tags",
    [
        None,
        {"unknown": ["aws"]},
        {"cloud": "aws"},
        {"service": ["Not a slug"]},
        {"tactic": ["TA١١١٢"]},
        {"other": ["x\x85"]},
        {"other": ["x" * 65]},
        {"other": [str(i) for i in range(17)]},
    ],
)
def test_invalid_tag_shapes_and_bounds(tags):
    with pytest.raises(ValueError, match="tags"):
        normalize_rule_tags(tags)


def test_or_within_and_across_categories_and_untagged_selection():
    rule = {"tags": {"cloud": ["aws"], "service": ["rds"], "other": ["Audit coverage"]}}
    tags, untagged = parse_rule_tag_selection(
        '{"cloud":["azure","AWS"],"service":["RDS"],"other":["audit coverage"]}', None
    )
    assert rule_matches_tag_filter(rule, tags, untagged=untagged)
    assert not rule_matches_tag_filter(rule, {**tags, "service": ["iam"]})
    assert not rule_matches_tag_filter({}, tags)
    assert not rule_matches_tag_filter(rule, {}, untagged=True)
    assert rule_matches_tag_filter({"tags": {"cloud": []}}, {}, untagged=True)
    assert rule_matches_tag_filter({"tags": []}, {})
