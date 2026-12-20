"""Keys for the audit log's MACs, kept in the macOS login Keychain.

Uses /usr/bin/security. Keys go in over stdin, never as an argument, so they
don't show up in the process list. Nothing here writes a key to disk or logs it.

What this protects against: someone, or an agent, who can change files but
can't run programs as you. A program running as you can ask the Keychain too.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Protocol

SERVICE = "blindfold-receipts"
_NOT_FOUND = 44  # errSecItemNotFound, as `security` reports it


class KeyStoreError(RuntimeError):
    """The key store can't be used, or a key we need isn't in it."""


class KeyStore(Protocol):
    def create(self) -> str: ...  # make a new key, return its id

    def get(self, kid: str) -> bytes | None: ...  # None: no such key

    def anchor(self, log: Path) -> dict[str, Any] | None: ...

    def set_anchor(self, log: Path, data: dict[str, Any]) -> None: ...


class KeychainKeys:
    """One Keychain item per key, plus one "anchor" per log file: which record
    it was first keyed at. Without the anchor, stripping every MAC would make
    a keyed log look like an old one that never had any."""

    def __init__(self, run: Callable[..., subprocess.CompletedProcess] = subprocess.run):
        self.run = run

    def _security(self, args: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
        try:
            return self.run(["/usr/bin/security", *args], input=stdin, capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise KeyStoreError(f"couldn't reach the Keychain ({type(e).__name__})") from None

    def _read(self, account: str) -> str | None:
        r = self._security(["find-generic-password", "-s", SERVICE, "-a", account, "-w"])
        if r.returncode == _NOT_FOUND:
            return None
        if r.returncode != 0:  # locked, denied, no login keychain
            raise KeyStoreError(f"couldn't read from the Keychain (security exit {r.returncode}); is it unlocked?")
        return r.stdout.strip()

    def _write(self, account: str, value: str) -> None:
        # `value` is always hex, so it needs no quoting here.
        self._security(["-i"], f"add-generic-password -U -s {SERVICE} -a {account} -w {value}\n")
        if self._read(account) != value:  # `security -i` doesn't report every failure
            raise KeyStoreError("couldn't save to the Keychain; is it unlocked?")

    def create(self) -> str:
        kid = "k" + secrets.token_hex(6)
        self._write(kid, secrets.token_hex(32))
        return kid

    def get(self, kid: str) -> bytes | None:
        value = self._read(kid)
        return bytes.fromhex(value) if value else None

    @staticmethod
    def _anchor_account(log: Path) -> str:
        return "anchor-" + hashlib.sha256(str(Path(log).resolve()).encode()).hexdigest()[:24]

    def anchor(self, log: Path) -> dict[str, Any] | None:
        value = self._read(self._anchor_account(log))
        return json.loads(bytes.fromhex(value)) if value else None

    def set_anchor(self, log: Path, data: dict[str, Any]) -> None:
        self._write(self._anchor_account(log), json.dumps(data, sort_keys=True).encode().hex())


def key_store(receipts_key: str) -> KeyStore | None:
    """The store for `receipts_key` in blindfold.yaml, or None for no MACs."""
    if receipts_key == "off" or (receipts_key == "auto" and sys.platform != "darwin"):
        return None
    if sys.platform != "darwin":
        raise KeyStoreError("receipts_key: keychain works only on macOS")
    return KeychainKeys()
