"""
ComplyChain Crypto Engine
Implements GLBA §314.4(c)(3) — Data Encryption

Provides quantum-safe digital signatures via CRYSTALS-Dilithium3 (NIST FIPS 204 / ML-DSA).
Falls back to RSA-4096 when liboqs is not available.

Key storage uses AES-GCM-256 with Scrypt key derivation (OWASP 2024 parameters).
"""

import ctypes
import json
import logging
import os
import secrets
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .exceptions import KeyValidationError

# Try quantum-safe backend (liboqs — FIPS 204 / ML-DSA)
try:
    # No "type: ignore" here: oqs is listed under
    # [[tool.mypy.overrides]] ignore_missing_imports, so the marker was
    # itself reported as unused.
    import oqs

    # Trigger early library load so we catch RuntimeError (liboqs C lib missing) at import time
    if not hasattr(oqs, "Signature"):
        raise ImportError("oqs.Signature not available")
    OQS_AVAILABLE = True
    logging.getLogger(__name__).info(
        "liboqs available — FIPS 204 / ML-DSA (Dilithium3) enabled"
    )
except (ImportError, OSError, AttributeError, RuntimeError):
    # Each of these is a real way the probe fails: ImportError when
    # liboqs-python is absent, OSError when the wrapper cannot load the
    # liboqs C library, AttributeError reaching into a partially-initialised
    # module, and RuntimeError from liboqs' own setup. A bare `Exception` was
    # caught here too, which swallowed every other fault in the module and
    # reported it as "no liboqs, falling back to RSA" with no trace of the
    # real cause.
    OQS_AVAILABLE = False
    logging.getLogger(__name__).warning(
        "liboqs not available — falling back to RSA-4096. "
        "Install liboqs-python + liboqs C library for FIPS 204 / ML-DSA support."
    )

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Security parameters
# ---------------------------------------------------------------------------
# Scrypt parameters per OWASP 2024 recommendation: N=16384, r=8, p=1
# (Use N=131072 / 2^17 for higher-security deployments)
SCRYPT_N = 2**14  # 16,384 — balanced for production
SCRYPT_R = 8
SCRYPT_P = 1
MIN_SALT_LEN = 32  # 256-bit salt

DEFAULT_KEY_DIR = Path.home() / ".complychain" / "keys"


# ---------------------------------------------------------------------------
# Custom exceptions
# ---------------------------------------------------------------------------


class KeyStoreError(Exception):
    """Key store operation failed (wrong password, corruption, or missing keys)."""

    pass


class CorruptKeyError(KeyStoreError):
    """Key file is corrupt or has been tampered with."""

    pass


# ---------------------------------------------------------------------------
# QuantumSafeSigner
# ---------------------------------------------------------------------------


class QuantumSafeSigner:
    """
    GLBA §314.4(c)(3) — Quantum-safe digital signatures.

    Algorithm hierarchy:
        Dilithium3 (NIST FIPS 204 / ML-DSA) via liboqs  →  RSA-4096 fallback

    Key storage:
        AES-GCM-256 encrypted, Scrypt-derived key (OWASP 2024 parameters).
        Default location: ~/.complychain/keys/
    """

    # Accept both the legacy CRYSTALS name and the NIST FIPS 204 name.
    _DILITHIUM_ALIASES = frozenset(
        {
            "DILITHIUM3",
            "DILITHIUM",
            "ML-DSA-65",
            "MLDSA65",
            "MLDSA",
            "ML_DSA_65",
        }
    )

    @staticmethod
    def describe_algorithm(requested: str) -> dict:
        """
        What you asked for, what you would actually get, and whether that is a
        downgrade.

        QuantumSafeSigner silently drops to RSA-4096 when liboqs is missing, and
        the image builds only ML-DSA-65, so `falcon` and `sphincs+` fall back
        too. Any endpoint that takes an algorithm has to be able to say so —
        reporting the requested name alone would attribute RSA behaviour to a
        post-quantum algorithm that never ran.
        """
        norm = (requested or "").upper().replace("-", "").replace("_", "")
        requested_pq = norm in {
            "DILITHIUM3",
            "DILITHIUM",
            "MLDSA65",
            "MLDSA",
            "FALCON",
            "FALCON512",
            "FALCON1024",
            "SPHINCS",
            "SPHINCS+",
            "SPHINCSPLUS",
        }
        effective = "ML-DSA-65" if (requested_pq and OQS_AVAILABLE) else "RSA-4096"
        # liboqs here provides ML-DSA-65 only; anything else post-quantum is a
        # downgrade even when liboqs is present.
        if (
            requested_pq
            and OQS_AVAILABLE
            and norm not in {"DILITHIUM3", "DILITHIUM", "MLDSA65", "MLDSA"}
        ):
            effective = "RSA-4096"
        return {
            "requested_algorithm": requested,
            "effective_algorithm": effective,
            "fallback_active": bool(requested_pq and effective == "RSA-4096"),
        }

    def __init__(self, algorithm: str = "ML-DSA-65"):
        self._private_key: Optional[bytes] = None
        self._public_key: Optional[bytes] = None
        # (key_bytes, parsed_key) for the RSA backend. See _rsa_private_key.
        self._rsa_priv_cache: Optional[tuple] = None

        # Declared before the branches rather than annotated in one of them:
        # annotating in the else arm redefined the attribute mypy had already
        # inferred as str from the if arm.
        self._oqs_algorithm: Optional[str]

        _algo_norm = algorithm.upper().replace("-", "").replace("_", "")
        _is_dilithium = _algo_norm in {"DILITHIUM3", "DILITHIUM", "MLDSA65", "MLDSA"}
        if _is_dilithium and OQS_AVAILABLE:
            self._backend = "liboqs"
            self._oqs_algorithm = "ML-DSA-65"  # NIST FIPS 204 / ML-DSA name
            self.algorithm = "ML-DSA-65"
        else:
            if not _is_dilithium and _algo_norm not in {"RSA4096", "RSA"}:
                logger.warning(
                    f"{algorithm} requested but liboqs is not available — "
                    "falling back to RSA-4096"
                )
            self._backend = "rsa"
            self._oqs_algorithm = None
            self.algorithm = "RSA-4096"

    # ------------------------------------------------------------------
    # Key generation
    # ------------------------------------------------------------------

    def generate_keys(self) -> tuple:
        """
        Generate a key pair.

        Returns:
            (private_key_bytes, public_key_bytes)
        """
        try:
            if self._backend == "liboqs":
                with oqs.Signature(self._oqs_algorithm) as signer:
                    public_key = signer.generate_keypair()
                    private_key = signer.export_secret_key()
                self._private_key = private_key
                self._public_key = public_key
                logger.info(
                    f"Generated {self._oqs_algorithm} (FIPS 204) key pair via liboqs"
                )
            else:
                priv = rsa.generate_private_key(public_exponent=65537, key_size=4096)
                pub = priv.public_key()
                self._private_key = priv.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                self._public_key = pub.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                logger.info("Generated RSA-4096 fallback key pair")

            return self._private_key, self._public_key

        except Exception as e:
            logger.error(f"Key generation failed: {e}")
            raise RuntimeError(f"Failed to generate {self.algorithm} keys: {e}") from e

    # ------------------------------------------------------------------
    # Sign / Verify
    # ------------------------------------------------------------------

    def _rsa_private_key(self) -> rsa.RSAPrivateKey:
        """Parse the RSA private key, caching the result.

        load_pem_private_key on a 4096-bit key costs roughly 310ms, and sign()
        called it on every signature: 297ms per signature against a 5.4ms
        signing primitive, a 55x overhead that was pure re-parsing.

        The cache is keyed on the identity of the key bytes, so every
        reassignment of _private_key — generate_keys, load_keys, PEM import —
        invalidates it without those call sites needing to know it exists.
        Key bytes are immutable, so identity is a sound invalidation signal.
        """
        if self._private_key is None:
            raise RuntimeError(
                "No private key available — call generate_keys() or load_keys() first"
            )
        if (
            self._rsa_priv_cache is None
            or self._rsa_priv_cache[0] is not self._private_key
        ):
            parsed = serialization.load_pem_private_key(
                self._private_key, password=None
            )
            # load_pem_private_key returns any private key type the PEM
            # happens to hold. Everything below signs with RSA-PSS, so a
            # DSA or EC key would have reached priv.sign() with PSS padding
            # and raised an opaque TypeError from inside cryptography.
            if not isinstance(parsed, rsa.RSAPrivateKey):
                raise KeyValidationError(
                    "The RSA backend was given a "
                    f"{type(parsed).__name__} private key; RSA-4096 is required."
                )
            self._rsa_priv_cache = (self._private_key, parsed)
        key = self._rsa_priv_cache[1]
        assert isinstance(key, rsa.RSAPrivateKey)  # nosec B101
        return key

    def sign(self, message: bytes) -> bytes:
        """Sign a message. Keys must be loaded via generate_keys() or load_keys() first."""
        if not self._private_key:
            raise RuntimeError(
                "No private key available — call generate_keys() or load_keys() first"
            )
        try:
            if self._backend == "liboqs":
                with oqs.Signature(
                    self._oqs_algorithm, secret_key=self._private_key
                ) as signer:
                    # oqs ships no type information, so its return is
                    # Any; the cast makes the declared bytes honest.
                    return bytes(signer.sign(message))
            else:
                priv = self._rsa_private_key()
                return priv.sign(
                    message,
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH,
                    ),
                    hashes.SHA256(),
                )
        except Exception as e:
            raise RuntimeError(f"Signing failed: {e}") from e

    def verify(
        self, message: bytes, signature: bytes, public_key: Optional[bytes] = None
    ) -> bool:
        """Verify a signature. Uses internal public key when public_key is None."""
        pub = public_key if public_key is not None else self._public_key
        if pub is None:
            raise RuntimeError("No public key available for verification")
        try:
            if self._backend == "liboqs":
                pub_bytes = self._decode_liboqs_pem(pub)
                with oqs.Signature(self._oqs_algorithm) as verifier:
                    return bool(verifier.verify(message, signature, pub_bytes))
            else:
                loaded_pub = serialization.load_pem_public_key(pub)
                # Same reason as _rsa_private_key: the loader returns a union
                # of every public key type, and only RSA has a verify() that
                # takes PSS padding. A non-RSA PEM used to reach .verify()
                # and raise AttributeError or TypeError from inside
                # cryptography instead of saying what was wrong.
                if not isinstance(loaded_pub, rsa.RSAPublicKey):
                    raise KeyValidationError(
                        "The RSA backend was given a "
                        f"{type(loaded_pub).__name__} public key; "
                        "RSA-4096 is required."
                    )
                try:
                    loaded_pub.verify(
                        signature,
                        message,
                        padding.PSS(
                            mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH,
                        ),
                        hashes.SHA256(),
                    )
                    return True
                except InvalidSignature:
                    # A bad signature is a False, not an error. Catching bare
                    # Exception here also reported a corrupt or wrong-type key
                    # as "signature invalid"; those now reach the handler
                    # below and surface as a RuntimeError naming the cause.
                    return False
        except Exception as e:
            raise RuntimeError(f"Verification failed: {e}") from e

    # ------------------------------------------------------------------
    # Encrypted key storage (AES-GCM-256 + Scrypt)
    # ------------------------------------------------------------------

    def save_keys(self, path: Path, password: str) -> None:
        """
        Encrypt and save the key pair to disk.

        Encryption: AES-GCM-256
        KDF: Scrypt (N=16384, r=8, p=1) per OWASP 2024
        """
        if self._private_key is None or self._public_key is None:
            raise KeyStoreError("No keys to save — call generate_keys() first")
        if not password:
            raise KeyStoreError("Password required for key storage")

        path = Path(path)
        path.mkdir(parents=True, exist_ok=True)

        salt = secrets.token_bytes(MIN_SALT_LEN)
        nonce = secrets.token_bytes(12)
        derived = self._derive_key(password, salt)

        try:
            aesgcm = AESGCM(derived)
            encrypted_priv = aesgcm.encrypt(nonce, self._private_key, b"")
        except Exception as e:
            raise KeyStoreError(f"Key encryption failed: {e}") from e
        finally:
            self._zeroize(bytearray(derived))

        pub_bytes = (
            self._public_key
            if isinstance(self._public_key, bytes)
            else self._public_key.encode()
        )

        payload = {
            "algorithm": self.algorithm,
            "backend": self._backend,
            "salt": salt.hex(),
            "nonce": nonce.hex(),
            "encrypted_private_key": encrypted_priv.hex(),
            "public_key": pub_bytes.hex(),
        }

        key_file = path / "keystore.json"
        with tempfile.NamedTemporaryFile(
            mode="w", dir=path, delete=False, suffix=".tmp"
        ) as f:
            json.dump(payload, f, indent=2)
            tmp_path = f.name
        shutil.move(tmp_path, key_file)
        os.chmod(key_file, 0o600)
        logger.info(f"Keys saved to {key_file}")

    def load_keys(self, path: Path, password: str) -> None:
        """Load and decrypt a key pair from disk."""
        key_file = Path(path) / "keystore.json"
        if not key_file.exists():
            raise KeyStoreError(f"Key store not found: {key_file}")
        if not password:
            raise KeyStoreError("Password required to load keys")

        with open(key_file) as f:
            payload = json.load(f)

        salt = bytes.fromhex(payload["salt"])
        nonce = bytes.fromhex(payload["nonce"])
        encrypted_priv = bytes.fromhex(payload["encrypted_private_key"])

        derived = self._derive_key(password, salt)
        try:
            aesgcm = AESGCM(derived)
            self._private_key = aesgcm.decrypt(nonce, encrypted_priv, b"")
        except InvalidTag as exc:
            raise KeyStoreError(
                "Authentication failed — incorrect password or corrupted key store"
            ) from exc
        except Exception as e:
            raise KeyStoreError(f"Key decryption failed: {e}") from e
        finally:
            self._zeroize(bytearray(derived))

        self._public_key = bytes.fromhex(payload["public_key"])
        # Restore backend / algorithm from stored metadata.
        # Translate legacy "Dilithium3" keystore entries to the NIST FIPS 204 name.
        self._backend = payload.get("backend", self._backend)
        stored_algo = payload.get("algorithm", self.algorithm)
        if stored_algo in ("Dilithium3", "dilithium3"):
            stored_algo = "ML-DSA-65"
        self.algorithm = stored_algo
        if self._backend == "liboqs":
            self._oqs_algorithm = self.algorithm
        logger.info(f"Keys loaded from {key_file} (algorithm: {self.algorithm})")

    # ------------------------------------------------------------------
    # PEM export / import (for HSM and interoperability)
    # ------------------------------------------------------------------

    def export_public_key_pem(self) -> str:
        if not self._public_key:
            raise RuntimeError("No public key available")
        if self._backend == "rsa":
            return self._public_key.decode("ascii")
        import base64

        b64 = base64.b64encode(self._public_key).decode("ascii")
        return f"-----BEGIN {self.algorithm} PUBLIC KEY-----\n{b64}\n-----END {self.algorithm} PUBLIC KEY-----\n"

    def export_private_key_pem(self) -> str:
        if not self._private_key:
            raise RuntimeError("No private key available")
        if self._backend == "rsa":
            return self._private_key.decode("ascii")
        import base64

        b64 = base64.b64encode(self._private_key).decode("ascii")
        return f"-----BEGIN {self.algorithm} PRIVATE KEY-----\n{b64}\n-----END {self.algorithm} PRIVATE KEY-----\n"

    @staticmethod
    def _pem_algorithm_label(pem_data: str) -> str:
        """
        Algorithm label from a PEM BEGIN line; '' for a standard (RSA) PEM.

        export_*_pem writes liboqs keys as '-----BEGIN ML-DSA-65 PUBLIC KEY-----',
        so the key material states its own algorithm. RSA keys use the ordinary
        '-----BEGIN PUBLIC KEY-----' / '-----BEGIN RSA PRIVATE KEY-----' forms.
        """
        for line in pem_data.strip().splitlines():
            line = line.strip()
            if line.startswith("-----BEGIN ") and line.endswith("-----"):
                inner = line[len("-----BEGIN ") : -len("-----")].strip()
                for suffix in ("PRIVATE KEY", "PUBLIC KEY"):
                    if inner.endswith(suffix):
                        return inner[: -len(suffix)].strip()
                return inner
        return ""

    def _adopt_pem_algorithm(self, pem_data: str) -> None:
        """
        Switch this signer to the algorithm the key material declares.

        Previously the import methods branched only on self._backend, which is
        fixed at construction, and ignored the PEM header entirely. On a
        liboqs-enabled build a default signer is ML-DSA-65, so importing an
        RSA key base64-decoded the RSA body as raw post-quantum key material —
        producing a signer that silently failed every verification. The bug was
        invisible while RSA was the only backend available anywhere.
        """
        label = self._pem_algorithm_label(pem_data).upper()
        norm = label.replace("-", "").replace("_", "")

        if norm in {"", "RSA", "RSA4096", "ENCRYPTED"}:
            self._backend = "rsa"
            self._oqs_algorithm = None
            self.algorithm = "RSA-4096"
            return

        if norm in {"MLDSA65", "MLDSA", "DILITHIUM3", "DILITHIUM"}:
            if not OQS_AVAILABLE:
                raise KeyValidationError(
                    f"Key material declares {label}, but liboqs is not available "
                    "in this environment, so the key cannot be loaded. Install "
                    "liboqs-python and the liboqs C library, or use an RSA key."
                )
            self._backend = "liboqs"
            self._oqs_algorithm = "ML-DSA-65"
            self.algorithm = "ML-DSA-65"
            return

        raise KeyValidationError(f"Unrecognised key algorithm '{label}' in PEM header.")

    def import_public_key_pem(self, pem_data: str) -> None:
        self._adopt_pem_algorithm(pem_data)
        if self._backend == "rsa":
            self._public_key = pem_data.encode("ascii")
        else:
            import base64

            lines = [
                line
                for line in pem_data.strip().splitlines()
                if not line.startswith("-----")
            ]
            self._public_key = base64.b64decode("".join(lines))

    def import_private_key_pem(self, pem_data: str) -> None:
        self._adopt_pem_algorithm(pem_data)
        if self._backend == "rsa":
            self._private_key = pem_data.encode("ascii")
        else:
            import base64

            lines = [
                line
                for line in pem_data.strip().splitlines()
                if not line.startswith("-----")
            ]
            self._private_key = base64.b64decode("".join(lines))

    def get_public_key(self) -> bytes:
        if self._public_key is None:
            raise KeyStoreError("No public key available")
        return self._public_key

    def _decode_liboqs_pem(self, key_data: bytes) -> bytes:
        """Return raw key bytes from either raw bytes or a PEM-wrapped liboqs key."""
        import base64

        if isinstance(key_data, bytes) and key_data.startswith(b"-----BEGIN"):
            pem_str = key_data.decode("ascii", errors="replace")
            b64 = "".join(
                ln for ln in pem_str.strip().splitlines() if not ln.startswith("-----")
            )
            return base64.b64decode(b64)
        return key_data

    # ------------------------------------------------------------------
    # Internal utilities
    # ------------------------------------------------------------------

    def _derive_key(self, password: str, salt: bytes) -> bytes:
        """
        Derive a 256-bit AES key from password + salt using Scrypt.
        Parameters per OWASP 2024: N=16384, r=8, p=1.
        """
        kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
        return kdf.derive(password.encode("utf-8"))

    def _zeroize(self, data: bytearray) -> None:
        """Securely overwrite sensitive memory."""
        try:
            import nacl.utils  # type: ignore

            nacl.utils.sodium_memzero(data)
        except ImportError:
            ctypes.memset((ctypes.c_char * len(data)).from_buffer(data), 0, len(data))

    def get_available_algorithms(self) -> list:
        """Return list of available signature algorithms on this system."""
        algorithms = []
        if OQS_AVAILABLE:
            algorithms.extend(["ml-dsa-65", "falcon-512", "falcon-1024"])
        algorithms.append("rsa-4096")
        return algorithms
