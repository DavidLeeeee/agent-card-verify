"""``known_agents.json``: the pinned identity of every MCP server and A2A agent, like SSH's known_hosts."""

from __future__ import annotations

import json
import os
import re
import urllib.parse
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_card_verify._version import __version__
from agent_card_verify.pins import CARD_HASH, TLS_PIN

FILE_VERSION = 1
_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_LOCAL = frozenset({"localhost", "127.0.0.1", "::1"})


def _secure_url(url: object) -> bool:
    if not isinstance(url, str):
        return False
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname:
        return False
    return parts.scheme in ("https", "wss") or (parts.scheme == "http" and parts.hostname in _LOCAL)


class KnownAgentsError(ValueError):
    """known_agents.json is missing or malformed."""


@dataclass(frozen=True, slots=True)
class Peer:
    """One MCP server or A2A agent, the tools it provides, and its pinned identity."""

    name: str
    url: str
    tools: tuple[str, ...]
    tls_pins: tuple[str, ...] = ()
    card_url: str | None = None
    card_hash: str | None = None
    verify_chain: bool = True
    _regex: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        where = f"peer {self.name!r}"
        if not isinstance(self.name, str) or not _NAME.fullmatch(self.name):
            raise KnownAgentsError(f"peer name must be 1-64 characters of A-Z a-z 0-9 _ . -, got {self.name!r}")
        if not _secure_url(self.url):
            raise KnownAgentsError(f"{where}: url must be https:// or wss:// (http:// only for localhost)")
        if self.card_url is not None and not _secure_url(self.card_url):
            raise KnownAgentsError(f"{where}: card_url must be https:// (http:// only for localhost)")
        if isinstance(self.tools, str) or not all(isinstance(t, str) and t for t in self.tools) or not self.tools:
            raise KnownAgentsError(f"{where}: tools must be a non-empty list of tool names or patterns")
        if not all(isinstance(p, str) and TLS_PIN.fullmatch(p) for p in self.tls_pins):
            raise KnownAgentsError(f"{where}: tls_pins must look like sha256//<base64>")
        if self.card_hash is not None and not (isinstance(self.card_hash, str) and CARD_HASH.fullmatch(self.card_hash)):
            raise KnownAgentsError(f"{where}: card_hash must look like sha256:<hex>")
        if not self.tls_pins and self.card_hash is None:
            raise KnownAgentsError(f"{where}: pin at least one of tls_pins or card_hash")
        regex = "|".join(
            "(?:" + "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in t) + ")"
            for t in self.tools
        )
        object.__setattr__(self, "_regex", re.compile(regex))

    def provides(self, tool: str) -> bool:
        return self._regex.fullmatch(tool) is not None

    def to_json(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "tools": list(self.tools),
            "tls_pins": list(self.tls_pins),
            "card_url": self.card_url,
            "card_hash": self.card_hash,
            "verify_chain": self.verify_chain,
        }

    @classmethod
    def from_json(cls, name: str, data: Mapping[str, Any]) -> Peer:
        if not isinstance(data, Mapping):
            raise KnownAgentsError(f"peer {name!r} must be an object")
        tools, pins = data.get("tools", ()), data.get("tls_pins", ())
        if isinstance(tools, str) or isinstance(pins, str):
            raise KnownAgentsError(f"peer {name!r}: tools and tls_pins must be lists")
        card_url = data.get("card_url")
        if card_url is not None and not isinstance(card_url, str):
            raise KnownAgentsError(f"peer {name!r}: card_url must be a string")
        return cls(
            name,
            data.get("url"),  # type: ignore[arg-type]  # validated in __post_init__
            tuple(tools),
            tuple(pins),
            card_url,
            data.get("card_hash"),
            bool(data.get("verify_chain", True)),
        )


class KnownAgents:
    """The set of pinned peers. ``KnownAgents.load(path)`` / ``.save(path)``."""

    def __init__(self, peers: Iterable[Peer] = ()) -> None:
        self.peers: dict[str, Peer] = {}
        for peer in peers:
            self.add(peer)

    def add(self, peer: Peer, *, replace: bool = False) -> None:
        if peer.name in self.peers and not replace:
            raise KnownAgentsError(f"peer {peer.name!r} is already pinned (replace it on purpose)")
        self.peers[peer.name] = peer

    def remove(self, name: str) -> None:
        if name not in self.peers:
            raise KnownAgentsError(f"no peer named {name!r}")
        del self.peers[name]

    def for_tool(self, tool: str) -> list[Peer]:
        return [p for p in self.peers.values() if p.provides(tool)]

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> KnownAgents:
        file = Path(path)
        if not file.exists():
            raise KnownAgentsError(f"{file} not found; add a peer with `agent-card-verify add NAME URL --tools ...`")
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise KnownAgentsError(f"{file} is not valid JSON") from exc
        if not isinstance(data, Mapping) or data.get("version") != FILE_VERSION:
            raise KnownAgentsError(f"{file}: unsupported file (version {FILE_VERSION} expected)")
        peers = data.get("peers")
        if not isinstance(peers, Mapping):
            raise KnownAgentsError(f'{file}: "peers" must be an object')
        return cls(Peer.from_json(name, entry) for name, entry in peers.items())

    def save(self, path: str | os.PathLike[str]) -> None:
        data = {
            "version": FILE_VERSION,
            "generated_by": f"agent-card-verify {__version__}",
            "peers": {name: peer.to_json() for name, peer in sorted(self.peers.items())},
        }
        target = Path(path)
        temporary = target.with_name(f".{target.name}.{os.getpid()}.tmp")
        temporary.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(temporary, target)  # atomic: a crash never leaves a half-written pin file
