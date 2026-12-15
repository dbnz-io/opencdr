import json
from unittest.mock import Mock

import pytest

from src.handlers import api


@pytest.mark.parametrize("order", ["asc", "desc"])
@pytest.mark.parametrize(
    "path,table_name,selector",
    [
        ("/signals", "signals_table", {"severity": "HIGH"}),
        ("/logs", "logs_table", {"service": "OPENCDR-API"}),
    ],
)
def test_exact_day_boundary_keeps_unvisited_days(monkeypatch, order, path, table_name, selector):
    table = Mock()
    table.query.side_effect = [
        {"Items": [{"id": "first-day"}]},
        {"Items": [{"id": "second-day"}]},
    ]
    monkeypatch.setattr(api, table_name, table)
    query = {
        **selector,
        "date_from": "2026-11-08",
        "date_to": "2026-11-09",
        "page_size": "1",
        "order": order,
    }
    event = {"httpMethod": "GET", "path": path, "queryStringParameters": query}
    first = json.loads(api.lambda_handler(event, None)["body"])
    assert first["items"] == [{"id": "first-day"}]
    assert first["has_next"] is True
    assert first["next_token"]
    event["queryStringParameters"] = {**query, "next_token": first["next_token"]}
    second = json.loads(api.lambda_handler(event, None)["body"])
    assert second["items"] == [{"id": "second-day"}]
    assert second["has_next"] is False
    assert table.query.call_count == 2
