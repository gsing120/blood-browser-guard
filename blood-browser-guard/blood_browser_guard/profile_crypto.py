"""Authenticated encryption at rest (AES-256-GCM + scrypt) and master-key resolution.

Primary AEAD backend: `cryptography.hazmat` if installed, else OpenSSL `libcrypto` via
`ctypes` (zero third-party pip deps). Fails closed if no AEAD backend is available.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import getpass
import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any

from blood_browser_guard.profile_models import PROFILE_ENVELOPE_FORMAT, validate_profile_name

DEFAULT_KEY_ENV = "BLOOD_GUARD_PROFILE_KEY"
DEFAULT_SCRYPT_N = 32768
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1
MIN_SCRYPT_N = 16384
MIN_SCRYPT_R = 8
MIN_SCRYPT_P = 1
KEY_LEN_BYTES = 32
SALT_LEN_BYTES = 16
NONCE_LEN_BYTES = 12
TAG_LEN_BYTES = 16
MIN_PASSPHRASE_LEN = 8

_EVP_CTRL_GCM_SET_IVLEN = 0x9
_EVP_CTRL_GCM_GET_TAG = 0x10
_EVP_CTRL_GCM_SET_TAG = 0x11

_LIBCRYPTO_CACHE: ctypes.CDLL | None = None
_LIBCRYPTO_INITIALIZED = False


class CryptoBackendUnavailableError(RuntimeError):
    """Raised when no verified AES-256-GCM backend is available (fails closed)."""


class ProfileDecryptError(ValueError):
    """Raised when decryption or AEAD tag/AAD verification fails."""


class MasterKeyError(RuntimeError):
    """Raised when a profile master key cannot be resolved safely."""


@dataclass(frozen=True)
class EncryptedEnvelope:
    """Serialized outer envelope stored in `<name>.bbprofile.enc` (no origin/cookie metadata)."""

    format: str
    cipher: str
    kdf: str
    kdf_params: dict[str, int]
    profile: str
    salt_b64: str
    nonce_b64: str
    ciphertext_b64: str
    tag_b64: str
    updated_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "cipher": self.cipher,
            "kdf": self.kdf,
            "kdf_params": dict(self.kdf_params),
            "profile": self.profile,
            "salt_b64": self.salt_b64,
            "nonce_b64": self.nonce_b64,
            "ciphertext_b64": self.ciphertext_b64,
            "tag_b64": self.tag_b64,
            "updated_at": self.updated_at,
        }


def _load_cryptography_aesgcm() -> Any | None:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-not-found]

        return AESGCM
    except Exception:
        return None


def _load_libcrypto() -> ctypes.CDLL | None:
    global _LIBCRYPTO_CACHE, _LIBCRYPTO_INITIALIZED
    if _LIBCRYPTO_INITIALIZED:
        return _LIBCRYPTO_CACHE
    _LIBCRYPTO_INITIALIZED = True

    candidates: list[str] = []
    found = ctypes.util.find_library("crypto")
    if found:
        candidates.append(found)
    candidates.extend(["libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.dylib"])

    for name in candidates:
        try:
            lib = ctypes.CDLL(name)
            lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
            lib.EVP_CIPHER_CTX_new.argtypes = []
            lib.EVP_CIPHER_CTX_free.restype = None
            lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
            lib.EVP_aes_256_gcm.argtypes = []
            lib.EVP_CIPHER_CTX_ctrl.restype = ctypes.c_int
            lib.EVP_CIPHER_CTX_ctrl.argtypes = [
                ctypes.c_void_p,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_void_p,
            ]
            lib.EVP_EncryptInit_ex.restype = ctypes.c_int
            lib.EVP_EncryptInit_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
            ]
            lib.EVP_EncryptUpdate.restype = ctypes.c_int
            lib.EVP_EncryptUpdate.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_int),
                ctypes.c_char_p,
                ctypes.c_int,
            ]
            lib.EVP_EncryptFinal_ex.restype = ctypes.c_int
            lib.EVP_EncryptFinal_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_int),
            ]
            lib.EVP_DecryptInit_ex.restype = ctypes.c_int
            lib.EVP_DecryptInit_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
            ]
            lib.EVP_DecryptUpdate.restype = ctypes.c_int
            lib.EVP_DecryptUpdate.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_int),
                ctypes.c_char_p,
                ctypes.c_int,
            ]
            lib.EVP_DecryptFinal_ex.restype = ctypes.c_int
            lib.EVP_DecryptFinal_ex.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_int),
            ]
            _LIBCRYPTO_CACHE = lib
            return lib
        except OSError:
            continue
        except AttributeError:
            continue
    _LIBCRYPTO_CACHE = None
    return None


def detect_crypto_backend() -> str:
    """Return 'cryptography', 'libcrypto', or 'unavailable'."""
    if _load_cryptography_aesgcm() is not None:
        return "cryptography"
    if _load_libcrypto() is not None:
        return "libcrypto"
    return "unavailable"


def _derive_key_scrypt(
    passphrase: str,
    salt: bytes,
    *,
    n: int = DEFAULT_SCRYPT_N,
    r: int = DEFAULT_SCRYPT_R,
    p: int = DEFAULT_SCRYPT_P,
    dklen: int = KEY_LEN_BYTES,
) -> bytes:
    if n < MIN_SCRYPT_N or r < MIN_SCRYPT_R or p < MIN_SCRYPT_P or dklen != KEY_LEN_BYTES:
        raise ProfileDecryptError(
            f"Rejected weak or invalid scrypt parameters (n={n}, r={r}, p={p}, dklen={dklen})."
        )
    if (n & (n - 1)) != 0:
        raise ProfileDecryptError(f"scrypt parameter n={n} must be a power of 2.")
    maxmem = max(67_108_864, 128 * n * r + 4 * 1024 * 1024)
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=maxmem,
        dklen=dklen,
    )


def _build_aad(profile_name: str) -> bytes:
    payload = {
        "cipher": "aes-256-gcm",
        "format": PROFILE_ENVELOPE_FORMAT,
        "kdf": "scrypt",
        "profile": profile_name,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _aes256_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    aesgcm_cls = _load_cryptography_aesgcm()
    if aesgcm_cls is not None:
        ct_and_tag = aesgcm_cls(key).encrypt(nonce, plaintext, aad)
        return ct_and_tag[:-TAG_LEN_BYTES], ct_and_tag[-TAG_LEN_BYTES:]

    lib = _load_libcrypto()
    if lib is None:
        raise CryptoBackendUnavailableError(
            "No verified AES-256-GCM backend available (neither cryptography nor OpenSSL libcrypto)."
        )

    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise CryptoBackendUnavailableError("OpenSSL EVP_CIPHER_CTX_new failed.")
    try:
        if lib.EVP_EncryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            raise CryptoBackendUnavailableError("OpenSSL EVP_EncryptInit_ex(cipher) failed.")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(nonce), None) != 1:
            raise CryptoBackendUnavailableError("OpenSSL EVP_CTRL_GCM_SET_IVLEN failed.")
        if lib.EVP_EncryptInit_ex(ctx, None, None, key, nonce) != 1:
            raise CryptoBackendUnavailableError("OpenSSL EVP_EncryptInit_ex(key/iv) failed.")

        outlen = ctypes.c_int(0)
        if aad:
            if lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) != 1:
                raise CryptoBackendUnavailableError("OpenSSL EVP_EncryptUpdate(AAD) failed.")

        out_buf = ctypes.create_string_buffer(len(plaintext) + 32)
        total = 0
        if plaintext:
            if lib.EVP_EncryptUpdate(ctx, out_buf, ctypes.byref(outlen), plaintext, len(plaintext)) != 1:
                raise CryptoBackendUnavailableError("OpenSSL EVP_EncryptUpdate(plaintext) failed.")
            total += outlen.value

        final_buf = ctypes.create_string_buffer(32)
        final_len = ctypes.c_int(0)
        if lib.EVP_EncryptFinal_ex(ctx, final_buf, ctypes.byref(final_len)) != 1:
            raise CryptoBackendUnavailableError("OpenSSL EVP_EncryptFinal_ex failed.")

        tag_buf = ctypes.create_string_buffer(TAG_LEN_BYTES)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_GET_TAG, TAG_LEN_BYTES, tag_buf) != 1:
            raise CryptoBackendUnavailableError("OpenSSL EVP_CTRL_GCM_GET_TAG failed.")

        ciphertext = out_buf.raw[:total] + final_buf.raw[: final_len.value]
        return ciphertext, tag_buf.raw[:TAG_LEN_BYTES]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def _aes256_gcm_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    aad: bytes,
) -> bytes:
    if len(tag) != TAG_LEN_BYTES or len(nonce) != NONCE_LEN_BYTES:
        raise ProfileDecryptError("Invalid AES-256-GCM nonce or authentication tag length.")

    aesgcm_cls = _load_cryptography_aesgcm()
    if aesgcm_cls is not None:
        try:
            return bytes(aesgcm_cls(key).decrypt(nonce, ciphertext + tag, aad))
        except Exception as exc:
            raise ProfileDecryptError("AEAD authentication failed (wrong key or tampered profile).") from exc

    lib = _load_libcrypto()
    if lib is None:
        raise CryptoBackendUnavailableError(
            "No verified AES-256-GCM backend available (neither cryptography nor OpenSSL libcrypto)."
        )

    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise CryptoBackendUnavailableError("OpenSSL EVP_CIPHER_CTX_new failed.")
    try:
        if lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            raise CryptoBackendUnavailableError("OpenSSL EVP_DecryptInit_ex(cipher) failed.")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(nonce), None) != 1:
            raise CryptoBackendUnavailableError("OpenSSL EVP_CTRL_GCM_SET_IVLEN failed.")
        if lib.EVP_DecryptInit_ex(ctx, None, None, key, nonce) != 1:
            raise CryptoBackendUnavailableError("OpenSSL EVP_DecryptInit_ex(key/iv) failed.")

        outlen = ctypes.c_int(0)
        if aad:
            if lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) != 1:
                raise ProfileDecryptError("OpenSSL EVP_DecryptUpdate(AAD) failed.")

        out_buf = ctypes.create_string_buffer(len(ciphertext) + 32)
        total = 0
        if ciphertext:
            if lib.EVP_DecryptUpdate(ctx, out_buf, ctypes.byref(outlen), ciphertext, len(ciphertext)) != 1:
                raise ProfileDecryptError("OpenSSL EVP_DecryptUpdate(ciphertext) failed.")
            total += outlen.value

        tag_buf = ctypes.create_string_buffer(tag, TAG_LEN_BYTES)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_TAG, TAG_LEN_BYTES, tag_buf) != 1:
            raise ProfileDecryptError("OpenSSL EVP_CTRL_GCM_SET_TAG failed.")

        final_buf = ctypes.create_string_buffer(32)
        final_len = ctypes.c_int(0)
        if lib.EVP_DecryptFinal_ex(ctx, final_buf, ctypes.byref(final_len)) != 1:
            raise ProfileDecryptError("AEAD authentication failed (wrong key or tampered profile).")

        return out_buf.raw[:total] + final_buf.raw[: final_len.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def encrypt_profile_bytes(
    profile_name: str,
    plaintext: bytes,
    passphrase: str,
    *,
    updated_at: float | None = None,
) -> bytes:
    """Encrypt profile JSON bytes with AES-256-GCM + scrypt and profile-bound AAD."""
    safe_name = validate_profile_name(profile_name)
    if not isinstance(passphrase, str) or len(passphrase.strip()) < MIN_PASSPHRASE_LEN:
        raise MasterKeyError(
            f"Profile master key must be at least {MIN_PASSPHRASE_LEN} non-whitespace characters."
        )
    salt = secrets.token_bytes(SALT_LEN_BYTES)
    nonce = secrets.token_bytes(NONCE_LEN_BYTES)
    key = _derive_key_scrypt(
        passphrase,
        salt,
        n=DEFAULT_SCRYPT_N,
        r=DEFAULT_SCRYPT_R,
        p=DEFAULT_SCRYPT_P,
        dklen=KEY_LEN_BYTES,
    )
    aad = _build_aad(safe_name)
    ciphertext, tag = _aes256_gcm_encrypt(key, nonce, plaintext, aad)
    envelope = EncryptedEnvelope(
        format=PROFILE_ENVELOPE_FORMAT,
        cipher="aes-256-gcm",
        kdf="scrypt",
        kdf_params={
            "n": DEFAULT_SCRYPT_N,
            "r": DEFAULT_SCRYPT_R,
            "p": DEFAULT_SCRYPT_P,
            "dklen": KEY_LEN_BYTES,
        },
        profile=safe_name,
        salt_b64=base64.b64encode(salt).decode("ascii"),
        nonce_b64=base64.b64encode(nonce).decode("ascii"),
        ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        tag_b64=base64.b64encode(tag).decode("ascii"),
        updated_at=float(time.time() if updated_at is None else updated_at),
    )
    return (json.dumps(envelope.to_dict(), indent=2, sort_keys=True) + "\n").encode("utf-8")


def decrypt_profile_bytes(
    profile_name: str,
    envelope_bytes: bytes,
    passphrase: str,
) -> bytes:
    """Verify envelope format, KDF bounds, profile-bound AAD, and decrypt AEAD ciphertext."""
    safe_name = validate_profile_name(profile_name)
    if not isinstance(passphrase, str) or not passphrase:
        raise ProfileDecryptError("Master passphrase must not be empty.")

    try:
        raw = json.loads(envelope_bytes.decode("utf-8"))
    except Exception as exc:
        raise ProfileDecryptError("Encrypted profile file is not valid JSON.") from exc

    if not isinstance(raw, dict):
        raise ProfileDecryptError("Encrypted profile envelope must be a JSON object.")
    if raw.get("format") != PROFILE_ENVELOPE_FORMAT:
        raise ProfileDecryptError(f"Unsupported profile envelope format: {raw.get('format')!r}")
    if raw.get("cipher") != "aes-256-gcm" or raw.get("kdf") != "scrypt":
        raise ProfileDecryptError("Unsupported cipher or KDF in profile envelope.")

    env_profile = str(raw.get("profile") or "")
    if not hmac.compare_digest(env_profile, safe_name):
        raise ProfileDecryptError(
            f"Profile name mismatch: envelope belongs to {env_profile!r}, expected {safe_name!r}."
        )

    kdf_params = raw.get("kdf_params")
    if not isinstance(kdf_params, dict):
        raise ProfileDecryptError("Missing kdf_params in profile envelope.")

    try:
        n = int(kdf_params["n"])
        r = int(kdf_params["r"])
        p = int(kdf_params["p"])
        dklen = int(kdf_params["dklen"])
        salt = base64.b64decode(str(raw["salt_b64"]), validate=True)
        nonce = base64.b64decode(str(raw["nonce_b64"]), validate=True)
        ciphertext = base64.b64decode(str(raw["ciphertext_b64"]), validate=True)
        tag = base64.b64decode(str(raw["tag_b64"]), validate=True)
    except Exception as exc:
        raise ProfileDecryptError("Malformed base64 or KDF parameters in profile envelope.") from exc

    if len(salt) < SALT_LEN_BYTES:
        raise ProfileDecryptError("Profile envelope salt is too short.")

    key = _derive_key_scrypt(passphrase, salt, n=n, r=r, p=p, dklen=dklen)
    aad = _build_aad(safe_name)
    return _aes256_gcm_decrypt(key, nonce, ciphertext, tag, aad)


def _lookup_secret_service_key(service_key: str) -> str | None:
    tool = shutil.which("secret-tool")
    if not tool:
        return None
    proc = subprocess.run(
        [tool, "lookup", "service", "blood-browser-guard", "key", service_key],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if proc.returncode != 0:
        return None
    val = proc.stdout.rstrip("\r\n")
    return val or None


def resolve_master_key(
    *,
    key_source: str = "auto",
    key_env: str = DEFAULT_KEY_ENV,
    service_key: str = "profile-master",
    env: dict[str, str] | None = None,
) -> str:
    """Resolve master key from Secret Service, env var, or TTY prompt (never CLI argv)."""
    source = (key_source or "auto").strip().lower()
    if source not in ("auto", "secret-service", "env", "prompt"):
        raise MasterKeyError(
            f"Unsupported key_source {key_source!r}; expected one of: auto, secret-service, env, prompt."
        )

    env_map = os.environ if env is None else env
    key_value: str | None = None

    if source == "secret-service":
        if not shutil.which("secret-tool"):
            raise MasterKeyError(
                "Secret Service requested, but 'secret-tool' is not installed on this host. "
                f"Use --key-source env with {key_env} instead."
            )
        key_value = _lookup_secret_service_key(service_key)
        if not key_value:
            raise MasterKeyError(
                f"No master key found in Secret Service (service=blood-browser-guard, key={service_key})."
            )
    elif source == "env":
        key_value = (env_map.get(key_env) or "").strip()
        if not key_value:
            raise MasterKeyError(
                f"Master key environment variable {key_env} is unset or empty."
            )
    elif source == "prompt":
        if not sys.stdin.isatty():
            raise MasterKeyError(
                "Interactive key prompt refused on non-TTY stdin (prevents piped secrets in logs). "
                f"Set {key_env} or use Secret Service instead."
            )
        key_value = getpass.getpass("blood-browser-guard profile master key: ").strip()
    else:  # auto
        if shutil.which("secret-tool"):
            key_value = _lookup_secret_service_key(service_key)
        if not key_value:
            key_value = (env_map.get(key_env) or "").strip() or None
        if not key_value:
            raise MasterKeyError(
                f"No profile master key found. Set {key_env} in your environment "
                "(or store under Secret Service service=blood-browser-guard key=profile-master)."
            )

    if len(key_value.strip()) < MIN_PASSPHRASE_LEN:
        raise MasterKeyError(
            f"Profile master key must be at least {MIN_PASSPHRASE_LEN} non-whitespace characters."
        )
    return key_value
