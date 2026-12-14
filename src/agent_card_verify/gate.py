"""IdentityGate: tools of a server or agent whose identity no longer matches its pin are hidden and blocked."""

from __future__ import annotations

import logging
import os
import ssl
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from agent_card_verify.fetch import card_url_for, fetch_card, fetch_certificate
from agent_card_verify.known import KnownAgents, Peer
from agent_card_verify.pins import IdentityError, card_hash, tls_pin

logger = logging.getLogger("agent_card_verify")
OnUnknown = Literal["allow", "deny"]
CertFetcher = Callable[..., bytes]
CardFetcher = Callable[..., Mapping[str, Any]]
_SECTION_KEYS = frozenset({"known_agents", "max_age", "retry_after", "timeout", "on_unknown", "cafile"})


@dataclass(frozen=True, slots=True)
class Result:
    """Outcome of checking one peer. ``reason`` is empty when ``ok``."""

    peer: str
    ok: bool
    reason: str = ""
    checked_at: float = 0.0


class IdentityGate:
    """Pins who provides each tool, like SSH's known_hosts.

    Each peer in ``known_agents.json`` (an MCP server or an A2A agent) has a TLS public-key pin
    and/or an Agent Card hash, and the tool names it provides. When a peer's key or card no
    longer matches, or it cannot be reached, its tools are hidden in the list phase and denied in
    the call phase.

    Checks hit the network, so results are cached: ``max_age`` seconds for a good result,
    ``retry_after`` seconds for a failure. Call :meth:`refresh` at startup (and from a background
    job) so that tool calls rarely wait for the network. Tools that no peer provides are allowed
    (``on_unknown="allow"``: your own local tools) or denied.

    This checks the peer in its own connection; it does not pin the connection your MCP client
    makes. It detects a changed key or card, not a man-in-the-middle on that other connection.
    """

    name = "identity"
    config_section = "identity"

    def __init__(
        self,
        known: KnownAgents | str | os.PathLike[str],
        *,
        max_age: float = 3600.0,
        retry_after: float = 60.0,
        timeout: float = 10.0,
        on_unknown: OnUnknown = "allow",
        cafile: str | None = None,
        fetch_cert: CertFetcher = fetch_certificate,
        fetch_card: CardFetcher = fetch_card,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if on_unknown not in ("allow", "deny"):
            raise ValueError("on_unknown must be 'allow' or 'deny'")
        if min(max_age, retry_after, timeout) <= 0:
            raise ValueError("max_age, retry_after and timeout must be > 0")
        self.known = known if isinstance(known, KnownAgents) else KnownAgents.load(known)
        self.on_unknown: OnUnknown = on_unknown
        self._max_age, self._retry_after, self._timeout = max_age, retry_after, timeout
        self._cafile = cafile
        self._fetch_cert, self._fetch_card, self._clock = fetch_cert, fetch_card, clock
        self._results: dict[str, Result] = {}
        self._locks = {name: threading.Lock() for name in self.known.peers}

    @classmethod
    def from_config(cls, section: Mapping[str, Any]) -> IdentityGate:
        """``[identity]`` in tooljigi.toml: ``known_agents`` (required), ``max_age``, ``retry_after``, ..."""
        unknown = sorted(set(section) - _SECTION_KEYS)
        if unknown:
            raise ValueError(f"[identity]: unknown key(s) {unknown}; known: {sorted(_SECTION_KEYS)}")
        path = section.get("known_agents")
        if not isinstance(path, str) or not path:
            raise ValueError('[identity]: known_agents is required, e.g. known_agents = "known_agents.json"')
        options = {k: v for k, v in section.items() if k != "known_agents"}
        return cls(path, **options)

    # ---------------------------------------------------------------- checks

    def verify_peer(self, peer: Peer) -> Result:
        """Contact the peer now and compare with its pins."""
        now = self._clock()
        options = {"timeout": self._timeout, "verify_chain": peer.verify_chain, "cafile": self._cafile}
        try:
            if peer.tls_pins:
                pin = tls_pin(self._fetch_cert(peer.url, **options))
                if pin not in peer.tls_pins:
                    return Result(peer.name, False, f"tls_key_changed ({pin})", now)
            if peer.card_hash is not None:
                card = self._fetch_card(peer.card_url or card_url_for(peer.url), **options)
                digest = card_hash(card)
                if digest != peer.card_hash:
                    return Result(peer.name, False, f"agent_card_changed ({digest})", now)
        except ssl.SSLCertVerificationError:
            return Result(peer.name, False, "tls_certificate_invalid", now)
        except (OSError, IdentityError, ValueError) as exc:
            return Result(peer.name, False, f"unreachable ({type(exc).__name__})", now)
        return Result(peer.name, True, "", now)

    def refresh(self, names: Iterable[str] | None = None) -> dict[str, Result]:
        """Check peers now (all of them by default) and cache the results."""
        selected = list(self.known.peers) if names is None else list(names)
        return {name: self._check_now(self.known.peers[name]) for name in selected}

    def _check_now(self, peer: Peer) -> Result:
        result = self.verify_peer(peer)
        self._results[peer.name] = result
        if not result.ok:
            logger.warning("agent_card_verify: %s failed: %s", peer.name, result.reason)
        return result

    def status(self, name: str) -> Result:
        """The cached result for one peer, refreshed when it is too old."""
        peer = self.known.peers[name]
        with self._locks[name]:
            cached = self._results.get(name)
            if cached is not None:
                age = self._clock() - cached.checked_at
                if age < (self._max_age if cached.ok else self._retry_after):
                    return cached
            return self._check_now(peer)

    def denial(self, tool: str) -> str | None:
        """Why ``tool`` is blocked, or None."""
        peers = self.known.for_tool(tool)
        if not peers:
            return "unknown_provider" if self.on_unknown == "deny" else None
        for peer in peers:
            result = self.status(peer.name)
            if not result.ok:
                return f"identity_failed:{peer.name}: {result.reason}"
        return None

    # ------------------------------------------------------------------ gate

    def check(self, ctx: Any) -> dict[str, str] | None:
        """Gate contract: hide and deny tools whose provider fails its pins; otherwise abstain."""
        reason = self.denial(str(getattr(ctx, "tool", "")))
        return {"verdict": "deny", "reason": reason} if reason else None

    def filter(self, tools: Iterable[Any], *, name: Callable[[Any], str] | None = None) -> list[Any]:
        """Keep the tools whose provider passes (standalone use, before tools reach the model)."""
        get = name or _tool_name
        return [t for t in tools if self.denial(get(t)) is None]


def _tool_name(tool: object) -> str:
    if isinstance(tool, str):
        return tool
    value = tool.get("name") if isinstance(tool, Mapping) else getattr(tool, "name", None)
    return value if isinstance(value, str) else ""
