import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import opencdr


def test_catalog_is_unarmed_unless_explicitly_requested():
    source = {
        "rule_id": "example",
        "rule_kind": "signal",
        "response_actions": [{"module": "disable_user"}],
    }
    assert opencdr._catalog_rule(source)["response_actions"] == []
    assert opencdr._catalog_rule(source, arm=True)["response_actions"] == source["response_actions"]
    assert source["response_actions"]  # callers' drafts are unchanged


def test_catalog_preserves_read_revision_and_does_not_retry_conflict(tmp_path):
    path = tmp_path / "rule.json"
    path.write_text('{"rule_id":"one","rule_kind":"signal","response_module":"disable_user"}')
    with (
        patch.object(opencdr, "RULES_DIR", tmp_path),
        patch.object(
            opencdr,
            "_request",
            side_effect=[(200, {"valid": True}), (200, {"rev": 7}), (409, {"message": "conflict"})],
        ) as request,
    ):
        assert opencdr._load_catalog("https://example.invalid", "test", [path]) == (0, 0, 1)
    assert request.call_count == 3
    assert request.call_args.kwargs["json"]["expected_rev"] == 7
    assert request.call_args.kwargs["json"]["response_module"] == ""
