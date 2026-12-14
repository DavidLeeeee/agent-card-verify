from __future__ import annotations

import json
import ssl
from pathlib import Path
from typing import Any

import pytest

import agent_card_verify.fetch as fetchmod
from agent_card_verify import (
    IdentityError,
    KnownAgents,
    KnownAgentsError,
    Peer,
    card_hash,
    card_url_for,
    fetch_card,
    fetch_certificate,
    subject_public_key_info,
    tls_context,
    tls_pin,
)

from .conftest import CARD, PINS, SERVER_CERT, der

# ------------------------------------------------------------------- pins


def test_pins_match_openssl() -> None:
    for name, pin in PINS.items():
        assert tls_pin(der(name)) == pin


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag, len(body)]) + body


def test_v1_certificate_without_version_tag() -> None:
    spki = _tlv(0x30, _tlv(0x30, b"\x06\x01\x00") + _tlv(0x03, b"\x00\x01"))
    tbs = _tlv(0x02, b"\x01") + _tlv(0x30, b"") * 4 + spki
    cert = _tlv(0x30, _tlv(0x30, tbs) + _tlv(0x30, b""))
    assert subject_public_key_info(cert) == spki


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "truncated"),
        (b"\x02\x01\x00", "not a DER certificate"),
        (b"\x30\x03\x02\x01\x00", "not a DER certificate"),
        (b"\x30\x80", "bad length"),
        (b"\x30\x85\x00\x00\x00\x00\x01", "bad length"),
        (b"\x30\x05\x30\x03", "truncated"),
        (_tlv(0x30, _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x30, b"") * 4 + _tlv(0x02, b"\x00"))), "no public key"),
    ],
)
def test_malformed_certificates(data: bytes, message: str) -> None:
    with pytest.raises(IdentityError, match=message):
        subject_public_key_info(data)


def test_card_hash_is_canonical() -> None:
    assert card_hash({"b": 1, "a": [1, 2]}) == card_hash({"a": [1, 2], "b": 1})
    assert card_hash(CARD).startswith("sha256:") and len(card_hash(CARD)) == 71
    assert card_hash({"a": 1}) != card_hash({"a": 2})


# ------------------------------------------------------------------ fetch


def test_fetch_certificate(tls_server: str) -> None:
    assert tls_pin(fetch_certificate(tls_server, cafile=SERVER_CERT)) == PINS["server"]
    assert tls_pin(fetch_certificate(tls_server, verify_chain=False)) == PINS["server"]
    with pytest.raises(ssl.SSLCertVerificationError):
        fetch_certificate(tls_server)
    wss = tls_server.replace("https://", "wss://") + "/mcp"
    assert tls_pin(fetch_certificate(wss, cafile=SERVER_CERT)) == PINS["server"]
    for bad in ("http://example.com", "https://", "https://a.com:99999/"):
        with pytest.raises(IdentityError):
            fetch_certificate(bad)


def test_fetch_certificate_without_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    class Fake:
        def __enter__(self) -> Fake:
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def wrap_socket(self, sock: Any, server_hostname: str) -> Fake:
            return self

        def getpeercert(self, binary_form: bool) -> None:
            return None

    monkeypatch.setattr(fetchmod.socket, "create_connection", lambda *a, **k: Fake())
    monkeypatch.setattr(fetchmod, "tls_context", lambda **k: Fake())
    with pytest.raises(IdentityError, match="no certificate"):
        fetch_certificate("https://example.com")


def test_fetch_card(tls_server: str, plain_server: str) -> None:
    assert card_url_for(tls_server + "/a2a/v1?x=1") == tls_server + "/.well-known/agent-card.json"
    assert fetch_card(card_url_for(tls_server), cafile=SERVER_CERT) == CARD
    assert fetch_card(card_url_for(plain_server)) == CARD
    assert fetch_card(card_url_for(plain_server.replace("127.0.0.1", "localhost"))) == CARD
    for path, message in (("/big", "256 KiB"), ("/notjson", "not JSON"), ("/array", "not a JSON object")):
        with pytest.raises(IdentityError, match=message):
            fetch_card(plain_server + path)
    with pytest.raises(IdentityError, match="https"):
        fetch_card("http://example.com/.well-known/agent-card.json")
    assert tls_context(verify_chain=False).verify_mode == ssl.CERT_NONE


# ------------------------------------------------------------------ known


def peer(**over: Any) -> Peer:
    fields: dict[str, Any] = {"name": "github", "url": "https://mcp.example.com/mcp", "tools": ("github_*",)}
    fields["tls_pins"] = (PINS["server"],)
    fields.update(over)
    return Peer(**fields)


def test_peer_validation() -> None:
    p = peer(card_hash=card_hash(CARD), card_url="https://mcp.example.com/card.json")
    assert p.provides("github_create_issue") and not p.provides("gitlab_x")
    assert Peer.from_json("github", p.to_json()) == p
    assert peer(url="http://localhost:8000", tls_pins=(), card_hash=card_hash(CARD)).url.startswith("http://")
    bad: list[tuple[dict[str, Any], str]] = [
        ({"name": "has space"}, "peer name"),
        ({"url": "http://example.com"}, "url must be"),
        ({"url": 3}, "url must be"),
        ({"url": "https://"}, "url must be"),
        ({"card_url": "http://example.com/c"}, "card_url"),
        ({"tools": ()}, "tools"),
        ({"tools": "github_*"}, "tools"),
        ({"tools": ("",)}, "tools"),
        ({"tls_pins": ("sha256//short",)}, "tls_pins"),
        ({"card_hash": "md5:x"}, "card_hash"),
        ({"tls_pins": ()}, "at least one"),
    ]
    for over, message in bad:
        with pytest.raises(KnownAgentsError, match=message):
            peer(**over)
    for data in (3, {"url": "https://a.com", "tools": "x"}, {"url": "https://a.com", "tools": ["x"], "card_url": 3}):
        with pytest.raises(KnownAgentsError):
            Peer.from_json("x", data)  # type: ignore[arg-type]


def test_known_agents_file(tmp_path: Path) -> None:
    path = tmp_path / "known_agents.json"
    known = KnownAgents([peer(), peer(name="billing", tools=("ask_billing",))])
    known.save(path)
    loaded = KnownAgents.load(path)
    assert set(loaded.peers) == {"github", "billing"}
    assert [p.name for p in loaded.for_tool("github_x")] == ["github"]
    with pytest.raises(KnownAgentsError, match="already pinned"):
        loaded.add(peer())
    loaded.add(peer(tools=("gh_*",)), replace=True)
    loaded.remove("billing")
    with pytest.raises(KnownAgentsError, match="no peer"):
        loaded.remove("billing")
    for content, message in (
        (None, "not found"),
        ("{", "not valid JSON"),
        ('{"version": 2}', "unsupported"),
        ('{"version": 1, "peers": []}', "must be an object"),
    ):
        target = tmp_path / "x.json"
        if content is not None:
            target.write_text(content)
        with pytest.raises(KnownAgentsError, match=message):
            KnownAgents.load(target if content is not None else tmp_path / "missing.json")
    assert json.loads(path.read_text())["version"] == 1
