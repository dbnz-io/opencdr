import pytest

from src.domain.execution_policy import apply_execution_policy, response_allowed


@pytest.mark.parametrize("mode", ["analysis", "shadow", "invalid"])
def test_non_production_cannot_notify_or_respond(mode):
    event = apply_execution_policy(
        {
            "evaluation_mode": mode,
            "notify": True,
            "response_module": "disable_user",
            "response_actions": [{"module": "disable_user"}],
        }
    )
    assert not event["notify"]
    assert not event["response_module"]
    assert not event["response_actions"]
    assert not response_allowed(event)


def test_unarmed_cannot_respond_and_replay_is_defended_at_consumer():
    assert not response_allowed({"response_mode": "unarmed"})
    assert not response_allowed({"provenance": {"mode": "analysis"}})
    assert response_allowed({"response_mode": "dry-run"})
    assert response_allowed({})  # legacy rules retain their deployed response setting
