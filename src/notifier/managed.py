"""Shared delivery for reviewed Core destinations and explicit synthetic tests."""

import base64
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
from urllib.parse import urlsplit

import boto3
from botocore.config import Config

from .egress_policy import check_destination

CHANNELS = ("slack", "discord", "email", "securityhub", "jira", "webhook")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
ONCE = Config(connect_timeout=3, read_timeout=6, retries={"total_max_attempts": 1})


def _require(value):
    if not value:
        raise ValueError("Invalid notification destination")


def normalized(channel, config, owner):
    """Canonicalize a complete destination; never include inputs in errors."""
    keys = {
        "email": {"topic_arn"},
        "securityhub": set(),
        "jira": {"base_url", "project_key", "email", "api_token"},
    }.get(channel, {"webhook_url"})
    _require(channel in CHANNELS and isinstance(config, dict) and set(config) == keys)
    _require(
        all(
            isinstance(v, str) and v and v == v.strip() and v.isprintable() for v in config.values()
        )
    )
    raw = json.dumps(config, separators=(",", ":"), sort_keys=True)
    _require(len(raw) <= 3900)
    if channel == "email":
        _require(
            config["topic_arn"]
            == f"arn:aws:sns:{owner['home_region']}:{owner['account_id']}:opencdr-{owner['stage']}-alerts"
        )
    if channel in {"slack", "discord", "webhook", "jira"}:
        value = config.get("base_url") or config["webhook_url"]
        url = urlsplit(value)
        host = url.hostname or ""
        _require(
            value.isascii()
            and " " not in value
            and "\\" not in value
            and not url.fragment
            and url.scheme == "https"
            and url.netloc == host
            and re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.[a-z]{2,63}", host)
        )
        if channel == "slack":
            _require(
                host in {"hooks.slack.com", "hooks.slack-gov.com"}
                and url.path.startswith("/services/")
            )
        if channel == "discord":
            _require(
                host in {"discord.com", "discordapp.com"} and url.path.startswith("/api/webhooks/")
            )
        if channel == "jira":
            _require(
                re.fullmatch(r"[a-z0-9-]+\.atlassian\.net", host)
                and not url.query
                and url.path in {"", "/"}
            )
            _require(
                re.fullmatch(r"[A-Z][A-Z0-9_]{0,49}", config["project_key"])
                and re.fullmatch(r"[^@:\s]+@[^@:\s]+", config["email"])
            )
        check_destination(value)
    return raw


def reference(owner, channel, raw):
    checksum = hashlib.sha256(raw.encode()).hexdigest()
    return f"ssm:/opencdr-{owner['stage']}/settings/global/notifications/{channel}/{checksum}"


def validate_ref(owner, channel, ref):
    _require(channel in CHANNELS)
    prefix = reference(owner, channel, "").rsplit("/", 1)[0] + "/"
    _require(
        isinstance(ref, str)
        and ref.startswith(prefix)
        and re.fullmatch("[a-f0-9]{64}", ref[len(prefix) :])
    )


def validate_channel(owner, name, channel):
    """Protect reviewed references on full-document settings edits too."""
    _require(set(channel) == {"enabled", "destination_ref", "severities"})
    _require(type(channel["enabled"]) is bool)
    selected = channel["severities"]
    _require(
        isinstance(selected, list)
        and 1 <= len(selected) <= len(SEVERITIES)
        and all(s in SEVERITIES for s in selected)
        and len(selected) == len(set(selected))
    )
    validate_ref(owner, name, channel["destination_ref"])


def resolve(owner, channel, ref):
    validate_ref(owner, channel, ref)
    row = boto3.client("ssm", config=ONCE).get_parameter(Name=ref[4:], WithDecryption=True)[
        "Parameter"
    ]
    _require(row["Type"] == "SecureString")
    config = json.loads(row["Value"])
    _require(reference(owner, channel, normalized(channel, config, owner)) == ref)
    return config


def _post(url, body, headers):
    """Connect to the checked public address, verify TLS for the original host, never redirect."""
    check_destination(url)
    target = urlsplit(url)
    answers = socket.getaddrinfo(target.hostname, 443, type=socket.SOCK_STREAM)
    addresses = [ipaddress.ip_address(row[4][0]) for row in answers]
    _require(
        addresses
        and all(ip.is_global and not ip.is_multicast and not ip.is_unspecified for ip in addresses)
    )
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(target.hostname, timeout=6, context=context)
    try:
        with socket.create_connection((str(addresses[0]), 443), timeout=4) as plain:
            conn.sock = context.wrap_socket(plain, server_hostname=target.hostname)
            path = (target.path or "/") + ("?" + target.query if target.query else "")
            conn.request(
                "POST",
                path,
                body=json.dumps(body, default=str).encode(),
                headers={"Content-Type": "application/json", "User-Agent": "OpenCDR/1", **headers},
            )
            response = conn.getresponse()
            return response.status, response.read(4096)
    finally:
        conn.close()


def _deliver(owner, channel, config, item):
    from ..handlers import notifier

    builders = {
        "remediation_success": (
            notifier.build_remediation_success_email_message,
            notifier.build_remediation_success_slack_payload,
            notifier.build_remediation_success_discord_payload,
        ),
        "rollback_success": (
            notifier.build_rollback_success_email_message,
            notifier.build_rollback_success_slack_payload,
            notifier.build_rollback_success_discord_payload,
        ),
    }
    email, slack, discord = builders.get(
        item.get("type"),
        (
            notifier.build_email_message,
            notifier.build_slack_payload,
            notifier.build_discord_payload,
        ),
    )
    if channel == "email":
        subject, message = email(item)
        result = boto3.client("sns", config=ONCE).publish(
            TopicArn=config["topic_arn"], Subject=subject, Message=message
        )
        return "accepted" if result.get("MessageId") else "unknown"
    if channel == "securityhub":
        account = owner["account_id"]
        product = f"arn:aws:securityhub:{owner['home_region']}:{account}:product/{account}/default"
        finding = notifier.build_securityhub_finding(item, product_arn=product, account_id=account)
        result = boto3.client("securityhub", config=ONCE).batch_import_findings(Findings=[finding])
        if result.get("FailedCount"):
            return "failed"
        return "accepted" if result.get("SuccessCount") == 1 else "unknown"
    url, headers, payload = config.get("webhook_url"), {}, item
    if channel == "slack":
        payload = slack(item)
    elif channel == "discord":
        payload = {**discord(item), "allowed_mentions": {"parse": []}}
    elif channel == "jira":
        url = config["base_url"].rstrip("/") + "/rest/api/3/issue"
        token = base64.b64encode((config["email"] + ":" + config["api_token"]).encode()).decode()
        headers = {"Authorization": "Basic " + token}
        payload = notifier.build_jira_issue(item, project_key=config["project_key"])
    status, result = _post(url, payload, headers)
    if 300 <= status < 500:
        return "failed"
    if not 200 <= status < 300:
        return "unknown"
    if channel == "slack" and result.strip() != b"ok":
        return "unknown"
    if channel == "jira" and not json.loads(result).get("key"):
        return "unknown"
    return "accepted"


def send(owner, channel, ref, item):
    """No provider payloads, URLs, response bodies or exceptions cross this boundary."""
    try:
        config = resolve(owner, channel, ref)
    except Exception:
        return "failed"
    try:
        return _deliver(owner, channel, config, item)
    except Exception:
        return "unknown"
