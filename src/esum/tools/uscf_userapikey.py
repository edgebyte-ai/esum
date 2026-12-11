"""Headless USCF User API Key login. The user still approves the request in a browser."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import stat
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

from cryptography.hazmat.primitives import serialization

from esum.core.registry import Registry
from esum.engines.discourse import auth

PENDING_FILE = Path("/workspace/box-bootstrap/run/uscf-pending.json")
PAYLOAD_ENV = "USCF_USER_API_PAYLOAD"


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # Even a payload accidentally passed as an argument must not be echoed.
        self.exit(2, "error: invalid arguments. Run with --help for usage.\n")


def _start(site: str, base_url: str, scopes: list[str]) -> str:
    pending = auth.start(base_url, scopes, auth.load_key(site))
    pem = pending.private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()).decode("ascii")
    state = {"private_key_pem": pem, "client_id": pending.client_id, "nonce": pending.nonce,
             "scopes": pending.scopes, "base_url": base_url}
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=PENDING_FILE.parent, delete=False) as temporary:
        try:
            os.fchmod(temporary.fileno(), 0o600)
            json.dump(state, temporary)
            temporary.close()
            os.replace(temporary.name, PENDING_FILE)
        finally:
            Path(temporary.name).unlink(missing_ok=True)
    return pending.url


def _finish(site: str, base_url: str, payload: str) -> str:
    fd = os.open(PENDING_FILE, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r+", encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("pending login must be a private file")
        state = json.load(stream)
        if state["base_url"] != base_url:
            raise ValueError("pending login is for a different site URL")
        scopes = auth.parse_scopes(",".join(state["scopes"]))
        private = serialization.load_pem_private_key(state["private_key_pem"].encode("ascii"), password=None)
        pending = auth.PendingLogin("", private, state["client_id"], state["nonce"], scopes)
        auth.finish(site, pending, payload)
        try:
            # Clear the private key from the file before unlinking the pending state.
            stream.seek(0)
            stream.write("\0" * info.st_size)
            stream.flush()
            os.fsync(stream.fileno())
            PENDING_FILE.unlink()
        except OSError:
            raise _CleanupError from None
    return f"saved: {','.join(scopes)}"


class _CleanupError(Exception):
    """The key was saved, but the pending state could not be removed."""


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(prog="uscf-userapikey.py", description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    start = subcommands.add_parser("start", help="Create a pending login and print its authorization URL")
    start.add_argument("--site", choices=["uscf"], required=True)
    start.add_argument("--scopes", default="read")
    finish = subcommands.add_parser("finish", help="Read the encrypted browser approval and save the key")
    finish.add_argument("--site", choices=["uscf"], required=True)
    args = parser.parse_args(argv)

    os.environ["ESUM_KEYSTORE"] = "file"
    try:
        site = Registry.discover(custom_root=False).get(args.site)
        if site is None or site.engine != "discourse":
            raise ValueError("USCF is unavailable")
        if args.command == "start":
            scopes = auth.parse_scopes(args.scopes)
        else:
            payload = os.environ.get(PAYLOAD_ENV)
            if payload is None:
                payload = sys.stdin.read()
        directory = PENDING_FILE.parent
        directory.mkdir(mode=0o700, exist_ok=True)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError("pending directory must be private")
            fcntl.flock(fd, fcntl.LOCK_EX)
            result = (_start(args.site, site.base_url, scopes) if args.command == "start"
                      else _finish(args.site, site.base_url, payload))
        finally:
            os.close(fd)
    except _CleanupError:
        print("error: key saved, but the pending file could not be cleared.", file=sys.stderr)
        return 1
    except Exception:
        # Pending state, approval strings, and unexpected exception text can contain secrets.
        if args.command == "start":
            print("error: could not start login. Check the scopes and the private run directory.", file=sys.stderr)
        else:
            print("error: could not finish login. Check the pending file and the browser approval.", file=sys.stderr)
        return 1
    print(result)
    return 0
