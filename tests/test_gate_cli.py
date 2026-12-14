from __future__ import annotations

import json
import logging
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from agent_card_verify import IdentityError, IdentityGate, KnownAgents, Peer, card_hash
from agent_card_verify.cli import main

from .conftest import CARD, PINS, SERVER_CERT, der


@dataclass
class Ctx:
    tool: str
    phase: str = "call"


class World:
    """Fake network: which certificate and card each peer currently serves."""

    def __init__(self) -> None:
        self.cert = der("server")
        self.card: dict[str, Any] = dict(CARD)
        self.error: Exception | None = None
        self.calls = 0
        self.now = 1000.0

    def fetch_cert(self, url: str, **kwargs: Any) -> bytes:
        self.calls += 1
        if self.error:
            raise self.error
        return self.cert

    def fetch_card(self, url: str, **kwargs: Any) -> dict[str, Any]:
        self.calls += 1
        return self.card


def gate(world: World, **kwargs: Any) -> IdentityGate:
    known = KnownAgents(
        [
            Peer("github", "https://mcp.github.example/mcp", ("github_*",), (PINS["server"],)),
            Peer(
                "billing",
                "https://billing.example/a2a",
                ("ask_billing",),
                card_hash=card_hash(CARD),
                card_url=None,
            ),
        ]
    )
    return IdentityGate(
        known, fetch_cert=world.fetch_cert, fetch_card=world.fetch_card, clock=lambda: world.now, **kwargs
    )


def test_pinned_peers_pass_and_changes_block(caplog: pytest.LogCaptureFixture) -> None:
    world = World()
    g = gate(world)
    assert g.check(Ctx("github_create_issue")) is None
    assert g.check(Ctx("ask_billing", phase="list")) is None
    assert g.check(Ctx("local_tool")) is None
    world.cert = der("other")
    world.now += 4000
    reason = g.check(Ctx("github_x"))["reason"]  # type: ignore[index]
    assert reason.startswith("identity_failed:github: tls_key_changed (sha256//")
    assert "github failed" in caplog.text
    world.card = {**CARD, "skills": [{"id": "refund"}, {"id": "wire_money"}]}
    world.now += 4000
    assert "agent_card_changed" in g.check(Ctx("ask_billing"))["reason"]  # type: ignore[index]


def test_failures_and_unknown_tools() -> None:
    world = World()
    for error, reason in (
        (ssl.SSLCertVerificationError("bad"), "tls_certificate_invalid"),
        (OSError("refused"), "unreachable (OSError)"),
        (IdentityError("x"), "unreachable (IdentityError)"),
    ):
        world.error = error
        result = gate(world).verify_peer(gate(world).known.peers["github"])
        assert not result.ok and result.reason == reason
    strict = gate(World(), on_unknown="deny")
    assert strict.check(Ctx("local_tool")) == {"verdict": "deny", "reason": "unknown_provider"}


def test_results_are_cached() -> None:
    world = World()
    g = gate(world, max_age=100, retry_after=10)
    assert g.refresh(["github"])["github"].ok
    calls = world.calls
    g.check(Ctx("github_x"))
    assert world.calls == calls  # fresh result reused
    world.now += 101
    g.check(Ctx("github_x"))
    assert world.calls == calls + 1  # stale: checked again
    world.error = OSError("down")
    world.now += 101
    assert g.status("github").ok is False
    calls = world.calls
    world.error = None
    world.now += 5
    assert g.status("github").ok is False and world.calls == calls  # failure kept for retry_after
    world.now += 6
    assert g.status("github").ok is True
    assert set(g.refresh()) == {"github", "billing"}


def test_filter_and_options(tmp_path: Path) -> None:
    world = World()
    g = gate(world)
    tools = ["github_x", {"name": "local"}, {"name": "ask_billing"}, object()]
    assert g.filter(tools) == tools
    world.cert = der("other")
    world.now += 99999
    assert g.filter(tools) == tools[1:]
    assert g.filter([{"n": "github_x"}], name=lambda t: t["n"]) == []
    for kwargs in ({"on_unknown": "warn"}, {"max_age": 0}, {"timeout": -1}):
        with pytest.raises(ValueError):
            gate(World(), **kwargs)
    path = tmp_path / "known.json"
    g.known.save(path)
    built = IdentityGate.from_config({"known_agents": str(path), "max_age": 60, "on_unknown": "deny"})
    assert set(built.known.peers) == {"github", "billing"} and built.on_unknown == "deny"
    for section, message in (({}, "known_agents is required"), ({"known_agents": "x", "age": 1}, "unknown key")):
        with pytest.raises(ValueError, match=message):
            IdentityGate.from_config(section)
    assert IdentityGate.name == "identity" and IdentityGate.config_section == "identity"


# --------------------------------------------------------------------- CLI


def test_cli_round_trip(tls_server: str, plain_server: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    file = str(tmp_path / "known_agents.json")
    ca = ["--cafile", SERVER_CERT]
    assert main(["pin", tls_server, "--card", *ca]) == 0
    out = capsys.readouterr().out
    assert f"tls  {PINS['server']}" in out and f"card {card_hash(CARD)}" in out
    assert main(["pin", tls_server, "--no-chain"]) == 0
    assert main(["add", "mcp", tls_server, "--tools", "mcp_*", "--card", "--file", file, *ca]) == 0
    assert main(["add", "mcp", tls_server, "--tools", "mcp_*", "--file", file, *ca]) == 2
    assert main(["add", "mcp", tls_server, "--tools", "mcp_*", "--file", file, "--replace", *ca]) == 0
    assert main(["add", "local", plain_server, "--tools", "ask_local", "--card-only", "--file", file]) == 0
    capsys.readouterr()
    assert main(["list", "--file", file]) == 0
    listed = capsys.readouterr().out
    assert "pins=tls" in listed and "pins=card" in listed
    assert main(["check", "--file", file, *ca]) == 0
    assert "ok   mcp" in capsys.readouterr().out

    data = json.loads(Path(file).read_text())
    data["peers"]["mcp"]["tls_pins"] = [PINS["other"]]
    Path(file).write_text(json.dumps(data))
    assert main(["check", "--file", file, *ca]) == 1
    assert "FAIL mcp: tls_key_changed" in capsys.readouterr().out
    assert main(["remove", "mcp", "--file", file]) == 0
    assert main(["remove", "mcp", "--file", file]) == 2


def test_cli_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check", "--file", str(tmp_path / "missing.json")]) == 2
    assert "not found" in capsys.readouterr().err
    assert main(["pin", "http://example.com"]) == 2
    with pytest.raises(SystemExit):
        main(["--version"])


def test_logging_quiet_when_ok(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, "agent_card_verify"):
        gate(World()).refresh()
    assert caplog.text == ""
