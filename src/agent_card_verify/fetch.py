"""Network: read a server's TLS certificate, and fetch an A2A Agent Card. Standard library only."""

from __future__ import annotations

import json
import socket
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any, NoReturn, TypeVar

from agent_card_verify.pins import IdentityError

CARD_PATH = "/.well-known/agent-card.json"
MAX_CARD_BYTES = 256 * 1024
_LOCAL = frozenset({"localhost", "127.0.0.1", "::1"})
_T = TypeVar("_T")


def _within(timeout: float, work: Callable[[], _T]) -> _T:
    """Run ``work`` but give up after ``timeout`` seconds in total.

    Socket timeouts limit each read, not the whole exchange: a server sending one byte a
    second would keep a check (and every tool call waiting on it) busy for minutes. The work
    runs in a daemon thread; after the deadline its result is ignored.
    """
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["value"] = work()
        except BaseException as exc:  # handed to the caller below
            box["error"] = exc

    thread = threading.Thread(target=run, name="agent-card-verify-fetch", daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise IdentityError(f"no complete answer within {timeout:g}s")
    if "error" in box:
        raise box["error"]
    return box["value"]  # type: ignore[no-any-return]


def tls_context(*, verify_chain: bool = True, cafile: str | None = None) -> ssl.SSLContext:
    """The normal certificate checks, or none at all (``verify_chain=False``: the pin is the only check)."""
    context = ssl.create_default_context(cafile=cafile)
    if not verify_chain:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _endpoint(url: str) -> tuple[str, int]:
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise IdentityError(f"bad URL: {url!r}") from exc
    if parts.scheme not in ("https", "wss") or not parts.hostname:
        raise IdentityError(f"TLS pins need an https:// or wss:// URL, got {url!r}")
    return parts.hostname, port or 443


def fetch_certificate(
    url: str, *, timeout: float = 10.0, verify_chain: bool = True, cafile: str | None = None
) -> bytes:
    """The DER certificate the server at ``url`` presents (``timeout``: for the whole exchange)."""
    host, port = _endpoint(url)
    context = tls_context(verify_chain=verify_chain, cafile=cafile)

    def handshake() -> bytes:
        with (
            socket.create_connection((host, port), timeout=timeout) as raw,
            context.wrap_socket(raw, server_hostname=host) as tls,
        ):
            return tls.getpeercert(binary_form=True) or b""

    der = _within(timeout, handshake)
    if not der:
        raise IdentityError("the server sent no certificate")
    return der


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A card is read from exactly the URL that was pinned: a redirect could leave https or the host."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> NoReturn:
        fp.close()
        raise IdentityError(f"Agent Card URL redirects ({code}) to {newurl!r}; pin the final URL as card_url")


def card_url_for(url: str) -> str:
    """Where an agent publishes its card: ``<origin>/.well-known/agent-card.json``.

    For a ``wss://`` (``ws://``) peer the card is on the same host over ``https://`` (``http://``).
    """
    parts = urllib.parse.urlsplit(url)
    scheme = {"wss": "https", "ws": "http"}.get(parts.scheme, parts.scheme)
    return urllib.parse.urlunsplit((scheme, parts.netloc, CARD_PATH, "", ""))


def fetch_card(
    url: str, *, timeout: float = 10.0, verify_chain: bool = True, cafile: str | None = None
) -> dict[str, Any]:
    """Download and parse an Agent Card (``https://``, or ``http://localhost`` for development).

    Redirects are refused: the card must come from the URL that was pinned. ``timeout`` limits
    the whole download, not each read.
    """
    parts = urllib.parse.urlsplit(url)
    if not (parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in _LOCAL)):
        raise IdentityError(f"Agent Cards are fetched over https://, got {url!r}")
    headers = {"Accept": "application/json", "User-Agent": "agent-card-verify"}
    request = urllib.request.Request(url, headers=headers)  # noqa: S310 - scheme checked above
    context = tls_context(verify_chain=verify_chain, cafile=cafile)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _NoRedirects())

    def download() -> bytes:
        try:
            with opener.open(request, timeout=timeout) as response:
                data: bytes = response.read(MAX_CARD_BYTES + 1)
        except urllib.error.HTTPError as exc:
            exc.close()  # it holds the connection
            raise
        return data

    body = _within(timeout, download)
    if len(body) > MAX_CARD_BYTES:
        raise IdentityError("Agent Card is larger than 256 KiB")
    try:
        card = json.loads(body)
    except ValueError as exc:
        raise IdentityError("Agent Card is not JSON") from exc
    if not isinstance(card, dict):
        raise IdentityError("Agent Card is not a JSON object")
    return card
