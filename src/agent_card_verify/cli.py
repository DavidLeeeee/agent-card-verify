"""``agent-card-verify pin | add | check | list | remove``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from agent_card_verify._version import __version__
from agent_card_verify.fetch import card_url_for, fetch_card, fetch_certificate
from agent_card_verify.gate import IdentityGate
from agent_card_verify.known import KnownAgents, KnownAgentsError, Peer
from agent_card_verify.pins import IdentityError, card_hash, tls_pin

DEFAULT_FILE = "known_agents.json"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-card-verify", description="Pin the identity of MCP servers and A2A agents."
    )
    parser.add_argument("--version", action="version", version=f"agent-card-verify {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(cmd: argparse.ArgumentParser, *, file: bool = True) -> None:
        if file:
            cmd.add_argument("--file", default=DEFAULT_FILE, help=f"pins file (default: {DEFAULT_FILE})")
        cmd.add_argument("--timeout", type=float, default=10.0)
        cmd.add_argument("--cafile", help="extra CA certificates (PEM) for internal servers")

    pin = sub.add_parser("pin", help="print the current pins of a URL (like ssh-keyscan)")
    pin.add_argument("url")
    pin.add_argument("--card", action="store_true", help="also hash the A2A Agent Card")
    pin.add_argument("--card-url", help="card location (default: <origin>/.well-known/agent-card.json)")
    pin.add_argument("--no-chain", action="store_true", help="skip CA validation (self-signed server); pin only")
    common(pin, file=False)

    add = sub.add_parser("add", help="pin a server or agent as it is now (trust on first use)")
    add.add_argument("name")
    add.add_argument("url")
    add.add_argument("--tools", nargs="+", required=True, help="tool names or patterns it provides")
    add.add_argument("--card", action="store_true", help="also pin the A2A Agent Card")
    add.add_argument("--card-only", action="store_true", help="pin only the Agent Card, no TLS key")
    add.add_argument("--card-url")
    add.add_argument("--no-chain", action="store_true")
    add.add_argument("--replace", action="store_true", help="overwrite an existing pin (after review)")
    common(add)

    check = sub.add_parser("check", help="contact every pinned peer (exit 1 on any failure)")
    common(check)
    lst = sub.add_parser("list", help="show the pinned peers")
    lst.add_argument("--file", default=DEFAULT_FILE)
    rm = sub.add_parser("remove", help="forget a peer")
    rm.add_argument("name")
    rm.add_argument("--file", default=DEFAULT_FILE)
    return parser


def _current(args: argparse.Namespace, *, tls: bool, card: bool) -> tuple[list[str], str | None]:
    options = {"timeout": args.timeout, "verify_chain": not args.no_chain, "cafile": args.cafile}
    pins = [tls_pin(fetch_certificate(args.url, **options))] if tls else []
    digest = card_hash(fetch_card(args.card_url or card_url_for(args.url), **options)) if card else None
    return pins, digest


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "pin":
            pins, digest = _current(args, tls=True, card=args.card)
            print(f"tls  {pins[0]}")
            if digest:
                print(f"card {digest}")
            return 0
        if args.command == "list":
            for name, peer in sorted(KnownAgents.load(args.file).peers.items()):
                pinned = ", ".join(["tls"] * bool(peer.tls_pins) + ["card"] * bool(peer.card_hash))
                print(f"{name:20} {peer.url}  tools={' '.join(peer.tools)}  pins={pinned}")
            return 0
        if args.command == "remove":
            known = KnownAgents.load(args.file)
            known.remove(args.name)
            known.save(args.file)
            print(f"removed {args.name}")
            return 0
        if args.command == "add":
            known = KnownAgents.load(args.file) if Path(args.file).exists() else KnownAgents()
            pins, digest = _current(args, tls=not args.card_only, card=args.card or args.card_only)
            peer = Peer(args.name, args.url, tuple(args.tools), tuple(pins), args.card_url, digest, not args.no_chain)
            known.add(peer, replace=args.replace)
            known.save(args.file)
            print(f"pinned {args.name}: {' '.join(pins + ([digest] if digest else []))}")
            return 0
        gate = IdentityGate(args.file, timeout=args.timeout, cafile=args.cafile)
        results = gate.refresh()
        for name, result in sorted(results.items()):
            print(f"{'ok  ' if result.ok else 'FAIL'} {name}{'' if result.ok else ': ' + result.reason}")
        return 0 if all(r.ok for r in results.values()) else 1
    except (KnownAgentsError, IdentityError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
