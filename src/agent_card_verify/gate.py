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
from agent_card_verify.pins import card_hash, tls_pin

logger = logging.getLogger("agent_card_verify")
OnUnknown = Literal["allow", "deny"]
CertFetcher = Callable[..., bytes]
CardFetcher = Callable[..., Mapping[str, Any]]
_SECTION_KEYS = frozenset(
    {"known_agents", "max_age", "retry_after", "timeout", "on_unknown", "cafile", "background_refresh"}
)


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
    ``retry_after`` seconds for a failure. Tools that no peer provides are allowed
    (``on_unknown="allow"``: your own local tools) or denied.

    In a server (especially an async one) call :meth:`start` once: a background thread then
    re-checks every peer before its result expires, and tool calls only read the cache, so they
    never wait for the network. A result that is more than twice ``max_age`` old (the background
    checks stopped) counts as failed (``stale``). Without :meth:`start`, an expired result is
    re-checked during the tool call that finds it.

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
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()
        self._path = None if isinstance(known, KnownAgents) else os.fspath(known)
        self._stop: threading.Event | None = None
        self._thread: threading.Thread | None = None

    @classmethod
    def from_config(cls, section: Mapping[str, Any]) -> IdentityGate:
        """``[identity]`` in tooljigi.toml: ``known_agents`` (required), ``max_age``, ``retry_after``, ..."""
        unknown = sorted(set(section) - _SECTION_KEYS)
        if unknown:
            raise ValueError(f"[identity]: unknown key(s) {unknown}; known: {sorted(_SECTION_KEYS)}")
        path = section.get("known_agents")
        if not isinstance(path, str) or not path:
            raise ValueError('[identity]: known_agents is required, e.g. known_agents = "known_agents.json"')
        options = {k: v for k, v in section.items() if k not in ("known_agents", "background_refresh")}
        gate = cls(path, **options)
        if section.get("background_refresh", False):
            gate.start()
        return gate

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
        except Exception as exc:  # any failure to check is a failed check, cached like one
            logger.debug("agent_card_verify: checking %s failed: %s", peer.name, exc)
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

    def _lock(self, name: str) -> threading.Lock:
        with self._locks_guard:
            return self._locks.setdefault(name, threading.Lock())

    def status(self, name: str) -> Result:
        """The cached result for one peer, refreshed when it is too old.

        With :meth:`start` running this never touches the network: a peer not checked yet
        is ``pending`` and a result older than twice ``max_age`` is ``stale`` (both fail).
        """
        peer = self.known.peers[name]
        cached = self._results.get(name)
        if self.running:
            now = self._clock()
            if cached is None:
                return Result(name, False, "pending (first check not finished)", now)
            if now - cached.checked_at > 2 * self._max_age:
                return Result(name, False, "stale (background checks stopped)", cached.checked_at)
            return cached
        with self._lock(name):
            cached = self._results.get(name)
            if cached is not None:
                age = self._clock() - cached.checked_at
                if age < (self._max_age if cached.ok else self._retry_after):
                    return cached
            return self._check_now(peer)

    # ------------------------------------------------------- background / reload

    @property
    def running(self) -> bool:
        """True while the background checks of :meth:`start` run."""
        return self._thread is not None and self._thread.is_alive()

    def start(self, *, interval: float | None = None) -> None:
        """Check every peer now, then again in a background thread every ``interval`` seconds
        (default: half of ``max_age``, at most ``retry_after`` while a peer is failing)."""
        if self.running:
            return
        self.refresh()
        every = interval if interval is not None else self._max_age / 2
        if every <= 0:
            raise ValueError("interval must be > 0")
        stop = threading.Event()

        def loop() -> None:
            while not stop.wait(self._next_wait(every)):
                try:
                    self.refresh()
                except Exception:  # pragma: no cover - refresh catches per peer; keep the thread alive
                    logger.exception("agent_card_verify: background refresh failed")

        self._stop = stop
        self._thread = threading.Thread(target=loop, name="agent-card-verify", daemon=True)
        self._thread.start()

    def _next_wait(self, every: float) -> float:
        failing = any(not r.ok for r in self._results.values())
        return min(every, self._retry_after) if failing else every

    def stop(self) -> None:
        """Stop the background checks; calls go back to checking on demand."""
        if self._stop is not None:
            self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self._timeout * 2 + 1)
        self._thread = None

    def reload(self) -> None:
        """Read ``known_agents.json`` again (after ``agent-card-verify add --replace``) and re-check."""
        if self._path is None:
            raise ValueError("this gate was given a KnownAgents object, not a file: nothing to reload")
        self.known = KnownAgents.load(self._path)
        self._results = {name: r for name, r in self._results.items() if name in self.known.peers}
        self.refresh()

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
