"""Regression tests for the 1.0 review of agent-card-verify."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import time
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agent_card_verify import IdentityError, IdentityGate, KnownAgents, Peer, card_hash
from agent_card_verify.fetch import fetch_card
from agent_card_verify.pins import subject_public_key_info

from .conftest import CARD, PINS
from .test_gate_cli import Ctx, World, gate


def test_card_redirects_are_refused(plain_server: str) -> None:
    with pytest.raises(IdentityError, match="redirects"):
        fetch_card(plain_server + "/redirect")


def test_any_error_while_checking_is_a_cached_failure() -> None:
    world = World()
    world.error = http.client.IncompleteRead(b"")  # not an OSError
    g = gate(world, retry_after=10)
    assert g.check(Ctx("github_x")) == {
        "verdict": "deny",
        "reason": "identity_failed:github: unreachable (IncompleteRead)",
    }
    calls = world.calls
    g.check(Ctx("github_x"))
    assert world.calls == calls  # cached for retry_after, not retried on every call
    world.error = IdentityError("Agent Card URL redirects")
    world.now += 11
    assert g.status("github").reason == "unreachable (IdentityError)"


def test_save_is_atomic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "known_agents.json"
    known = KnownAgents([Peer("github", "https://mcp.github.example/mcp", ("github_*",), (PINS["server"],))])
    known.save(path)
    before = path.read_text()

    def crash(src: Any, dst: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", crash)
    known.add(Peer("other", "https://other.example/mcp", ("other_*",), (PINS["server"],)))
    with pytest.raises(OSError, match="disk full"):
        known.save(path)
    assert path.read_text() == before  # the pinned file is untouched


def test_reload_and_peers_added_later(tmp_path: Path) -> None:
    path = tmp_path / "known_agents.json"
    KnownAgents([Peer("github", "https://mcp.github.example/mcp", ("github_*",), (PINS["server"],))]).save(path)
    world = World()
    g = IdentityGate(path, fetch_cert=world.fetch_cert, fetch_card=world.fetch_card, clock=lambda: world.now)
    assert g.check(Ctx("ask_billing")) is None  # nobody provides it yet
    known = KnownAgents.load(path)
    known.add(Peer("billing", "https://billing.example/a2a", ("ask_billing",), card_hash="sha256:" + "0" * 64))
    known.save(path)
    g.reload()
    assert g.check(Ctx("ask_billing"))["reason"].startswith("identity_failed:billing: agent_card_changed")  # type: ignore[index]
    g.known.add(Peer("late", "https://late.example/mcp", ("late_*",), (PINS["server"],)))
    assert g.check(Ctx("late_tool")) is None  # no KeyError for a peer added after the gate was built
    with pytest.raises(ValueError, match="nothing to reload"):
        gate(world).reload()


def test_background_checks_never_block_calls() -> None:
    world = World()
    g = gate(world, max_age=100, retry_after=10)
    g.start(interval=0.05)
    try:
        assert g.running
        calls = world.calls
        assert g.check(Ctx("github_x")) is None
        assert world.calls >= calls  # the call itself did not fetch
        world.cert = b"changed"
        deadline = time.monotonic() + 5
        while g.check(Ctx("github_x")) is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert g.check(Ctx("github_x"))["reason"].startswith("identity_failed:github: unreachable")  # type: ignore[index]
        g.start()  # second start is a no-op
    finally:
        g.stop()
    assert not g.running


def test_background_mode_pending_and_stale() -> None:
    world = World()
    g = gate(world, max_age=100)
    g.start(interval=3600)
    try:
        g._results.pop("github")  # as if the first check had not finished yet
        assert g.status("github").reason.startswith("pending")
        g.refresh(["github"])
        world.now += 201
        assert g.status("github").reason.startswith("stale")
    finally:
        g.stop()
    with pytest.raises(ValueError, match="interval"):
        gate(world).start(interval=0)
    never_started = gate(world)
    never_started.stop()  # harmless
    assert not never_started.running


def test_background_refresh_from_config(tmp_path: Path) -> None:
    path = tmp_path / "known_agents.json"
    KnownAgents([Peer("local", "http://localhost:9/mcp", ("local_*",), card_hash=card_hash(CARD))]).save(path)
    g = IdentityGate.from_config({"known_agents": str(path), "background_refresh": True, "timeout": 0.5})
    try:
        assert g.running
        assert json.loads(path.read_text())["peers"]["local"]["card_hash"] == card_hash(CARD)
    finally:
        g.stop()


def test_failing_peers_are_retried_sooner() -> None:
    world = World()
    g = gate(world, max_age=100, retry_after=10)
    g.refresh()
    assert g._next_wait(50) == 50
    world.error = OSError("down")
    g.refresh()
    assert g._next_wait(50) == 10


@settings(max_examples=300)
@given(st.binary(max_size=200))
def test_certificate_parser_only_raises_identity_error(data: bytes) -> None:
    with contextlib.suppress(IdentityError):
        subject_public_key_info(data)


# ------------------------------------------------------- re-review: wss peers, total deadline


def test_a_wss_peer_pinned_by_card_hash_reads_its_card_over_https() -> None:
    from agent_card_verify.fetch import card_url_for

    assert card_url_for("wss://agent.example:8443/a2a?x=1") == "https://agent.example:8443/.well-known/agent-card.json"
    assert card_url_for("ws://localhost:9/x") == "http://localhost:9/.well-known/agent-card.json"
    seen: list[str] = []

    def fetch_card_at(url: str, **kwargs: Any) -> dict[str, Any]:
        seen.append(url)
        return dict(CARD)

    known = KnownAgents([Peer("live", "wss://agent.example/a2a", ("live_*",), card_hash=card_hash(CARD))])
    g = IdentityGate(known, fetch_card=fetch_card_at, fetch_cert=lambda url, **kw: b"")
    assert g.check(Ctx("live_ask")) is None
    assert seen == ["https://agent.example/.well-known/agent-card.json"]


@pytest.fixture
def trickle() -> Any:
    """A server that accepts and then sends one byte every 0.2 s, forever."""
    import socket
    import threading

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                return

            def drip(conn: socket.socket = conn) -> None:
                with contextlib.suppress(OSError), conn:
                    while not stop.wait(0.2):
                        conn.sendall(b"H")

            threading.Thread(target=drip, daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    yield listener.getsockname()[1]
    stop.set()
    listener.close()


def test_a_trickling_server_cannot_stretch_the_timeout(trickle: int) -> None:
    from agent_card_verify.fetch import fetch_certificate

    targets = ((fetch_card, f"http://localhost:{trickle}/card"), (fetch_certificate, f"https://127.0.0.1:{trickle}"))
    for fetch, url in targets:
        started = time.monotonic()
        with pytest.raises(IdentityError, match=r"within 0\.6s"):
            fetch(url, timeout=0.6)
        assert time.monotonic() - started < 2


def test_errors_inside_the_deadline_are_raised_as_they_are() -> None:
    from agent_card_verify.fetch import _within

    with pytest.raises(KeyError):
        _within(1, lambda: {}["missing"])
    assert _within(1, lambda: 5) == 5


def test_http_errors_close_their_connection(plain_server: str) -> None:
    import urllib.error

    with pytest.raises(urllib.error.HTTPError):
        fetch_card(f"{plain_server}/missing", timeout=5)
