"""SSH key management without plaintext secrets (Windows and macOS).

Private keys are generated locally (Ed25519) and only ever written in encrypted form:

* Windows  - DPAPI (current-user scope), exactly as in v1.
* macOS    - AES-256-GCM; the random 256-bit wrapping key is stored in the user's login Keychain
             (via `keyring`'s native macOS backend, no command-line exposure).
* Linux    - AES-256-GCM with the wrapping key in the Secret Service (CI/tests may inject a backend).

Keys are decrypted in memory when a Paramiko connection is opened and are never printed or logged.
Each laptop only holds the keys of its own role (attacker: attacker1/2; defender: vm_admin,
defender_agent).
"""
from __future__ import annotations

import ctypes
import io
import os
import secrets
from pathlib import Path
from typing import Optional, Protocol

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .platform_support import IS_MACOS, IS_WINDOWS, harden_dir, harden_file

ENTROPY = b"cyberswarm-lab-v2"
ROLE_KEYS = {"attacker": ("attacker1", "attacker2"), "defender": ("vm_admin", "defender_agent")}
KEYRING_SERVICE = "CyberSwarm"
MAGIC = b"CSW2GCM1"


class KeystoreError(RuntimeError):
    pass


class Protector(Protocol):
    scheme: str

    def protect(self, data: bytes) -> bytes: ...

    def unprotect(self, blob: bytes) -> bytes: ...


# --------------------------------------------------------------------------- DPAPI (Windows)
if IS_WINDOWS:
    from ctypes import wintypes

    class _Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def _blob(data: bytes):
        buf = ctypes.create_string_buffer(data, len(data))
        return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def _dpapi(data: bytes, protect: bool) -> bytes:
    if not IS_WINDOWS:
        raise KeystoreError("DPAPI is only available on Windows")
    blob_in, _keep1 = _blob(data)
    entropy, _keep2 = _blob(ENTROPY)
    out = _Blob()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    desc = "cyberswarm" if protect else None
    if not fn(ctypes.byref(blob_in), desc, ctypes.byref(entropy), None, None, 0x1, ctypes.byref(out)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


def dpapi_protect(data: bytes) -> bytes:
    return _dpapi(data, True)


def dpapi_unprotect(data: bytes) -> bytes:
    return _dpapi(data, False)


class DpapiProtector:
    scheme = "dpapi"

    def protect(self, data: bytes) -> bytes:
        return dpapi_protect(data)

    def unprotect(self, blob: bytes) -> bytes:
        return dpapi_unprotect(blob)


# ------------------------------------------------------------- AES-GCM + OS keyring (macOS)
class KeyringAesGcmProtector:
    """AES-256-GCM file encryption; the wrapping key never leaves the OS secret store."""
    scheme = "aesgcm"

    def __init__(self, account: str, backend) -> None:
        self.account, self.backend = account, backend

    def _key(self, create: bool) -> bytes:
        value = self.backend.get_password(KEYRING_SERVICE, self.account)
        if value is None:
            if not create:
                raise KeystoreError("wrapping key missing from the OS secret store; regenerate keys")
            value = secrets.token_hex(32)
            self.backend.set_password(KEYRING_SERVICE, self.account, value)
        key = bytes.fromhex(value)
        if len(key) != 32:
            raise KeystoreError("wrapping key in the OS secret store is malformed")
        return key

    def protect(self, data: bytes) -> bytes:
        nonce = os.urandom(12)
        return MAGIC + nonce + AESGCM(self._key(create=True)).encrypt(nonce, data, self.account.encode())

    def unprotect(self, blob: bytes) -> bytes:
        if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 12 + 16:
            raise KeystoreError("not a CyberSwarm AES-GCM key file")
        nonce, ct = blob[len(MAGIC):len(MAGIC) + 12], blob[len(MAGIC) + 12:]
        return AESGCM(self._key(create=False)).decrypt(nonce, ct, self.account.encode())


def default_protector(account: str) -> Protector:
    if IS_WINDOWS:
        return DpapiProtector()
    if IS_MACOS:
        from keyring.backends import macOS
        return KeyringAesGcmProtector(account, macOS.Keyring())
    try:
        from keyring.backends import SecretService
        backend = SecretService.Keyring()
        backend.priority  # raises when no Secret Service is available
        return KeyringAesGcmProtector(account, backend)
    except Exception as exc:  # pragma: no cover - depends on the desktop session
        raise KeystoreError("no OS-protected secret store available (DPAPI / macOS Keychain / Secret "
                            f"Service): {exc}") from exc


# --------------------------------------------------------------------------------- keystore
class Keystore:
    def __init__(self, directory: Path, protector: Optional[Protector] = None, account: str = "cyberswarm"):
        self.dir = Path(directory)
        self._protector = protector
        self.account = account

    @property
    def protector(self) -> Protector:
        if self._protector is None:
            self._protector = default_protector(self.account)
        return self._protector

    def _priv(self, name: str) -> Path:
        return self.dir / f"{name}.key.{self.protector.scheme}"

    def _pub(self, name: str) -> Path:
        return self.dir / f"{name}.pub"

    def exists(self, name: str) -> bool:
        return self._priv(name).exists() and self._pub(name).exists()

    def generate(self, name: str, overwrite: bool = False) -> str:
        if self.exists(name) and not overwrite:
            return self.public_key(name)
        harden_dir(self.dir)
        key = Ed25519PrivateKey.generate()
        private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                    serialization.NoEncryption())
        public = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                               serialization.PublicFormat.OpenSSH).decode()
        self._priv(name).write_bytes(self.protector.protect(private))
        harden_file(self._priv(name))
        self._pub(name).write_text(f"{public} cyberswarm-{name.replace('_', '-')}\n", encoding="ascii")
        del private
        return self.public_key(name)

    def public_key(self, name: str) -> str:
        return self._pub(name).read_text(encoding="ascii").strip()

    def load_pkey(self, name: str) -> paramiko.PKey:
        if not self.exists(name):
            raise KeystoreError(f"key '{name}' missing; run: python -m cyberswarm <role> keys")
        pem = self.protector.unprotect(self._priv(name).read_bytes()).decode("ascii")
        return paramiko.Ed25519Key.from_private_key(io.StringIO(pem))


def keystore_for(cfg) -> Keystore:
    return Keystore(cfg.secrets_dir, account=cfg.keyring_account)


__all__ = ["Keystore", "KeystoreError", "DpapiProtector", "KeyringAesGcmProtector", "default_protector",
           "dpapi_protect", "dpapi_unprotect", "ROLE_KEYS", "keystore_for"]
