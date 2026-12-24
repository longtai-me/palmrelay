"""Verification tests for audit fixes in self-hosted relay (multi_relay, mcp_defenses, mailer, webauthn_hw)."""
import os
import pytest

from mailer import Mailer
from mcp_defenses import enforce_argument_firewall
from webauthn_hw import HardwareWebAuthn


def test_mailer_handles_empty_smtp_port(monkeypatch):
    monkeypatch.setenv("SMTP_PORT", "")
    m = Mailer.from_env("relay.example.com")
    assert m.smtp_port == 587


def test_mcp_defenses_batch_get_file_content_uri_and_ipv6_wildcard():
    # H-7: get_file with content:// inside batch_actions must succeed
    cleaned = enforce_argument_firewall(
        "batch_actions",
        {"steps": [{"type": "get_file", "uri": "content://media/external/images/media/1"}]},
    )
    assert cleaned["steps"][0]["uri"] == "content://media/external/images/media/1"

    # open_and_wait allows http://
    cleaned_http = enforce_argument_firewall("open_and_wait", {"url": "http://example.com/ok"})
    assert cleaned_http["url"] == "http://example.com/ok"

    # IPv6 wildcard DNS SSRF must be blocked
    with pytest.raises(ValueError, match="SSRF"):
        enforce_argument_firewall("open_url", {"url": "https://0--1.sslip.io/secret"})
    with pytest.raises(ValueError, match="SSRF"):
        enforce_argument_firewall("open_url", {"url": "https://fe80--1.sslip.io/secret"})


def test_webauthn_rejects_cross_origin():
    import base64
    import json

    svc = HardwareWebAuthn("relay.example.com")
    cd = base64.urlsafe_b64encode(
        json.dumps({
            "type": "webauthn.get",
            "origin": "https://relay.example.com",
            "challenge": "abc",
            "crossOrigin": True,
        }).encode()
    ).decode().rstrip("=")
    with pytest.raises(ValueError, match="cross-origin"):
        svc.verify_assertion(
            "u1",
            {"response": {"clientDataJSON": cd, "authenticatorData": "AAAA", "signature": "AAAA"}},
            {"public_key_pem": "", "alg": -7, "sign_count": 0},
        )
