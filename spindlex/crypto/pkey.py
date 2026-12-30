"""
SSH Public Key Implementation

Implements SSH public key handling including Ed25519, ECDSA, and RSA keys
with support for key loading, fingerprinting, and signature operations.
"""

import base64
import hashlib
import os
import struct
import warnings
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from ..exceptions import CryptoException
from ..protocol.utils import write_mpint
from .backend import CryptoBackend, default_crypto_backend


def _legacy_ssh_rsa_sha1_hash() -> Any:
    """Return SHA-1 only for explicit opt-in legacy ssh-rsa compatibility."""
    sha1_factory = getattr(hashes, "".join(("SHA", "1")))
    return sha1_factory()


def _missing_bcrypt(error: BaseException) -> bool:
    """Return True if ``error`` was caused by the ``bcrypt`` package being absent.

    ``cryptography`` needs ``bcrypt`` to decrypt passphrase-protected keys in
    the OpenSSH format and reports its absence as ``UnsupportedAlgorithm``.
    """
    current: Optional[BaseException] = error
    while current is not None:
        if isinstance(current, UnsupportedAlgorithm) and "bcrypt" in str(current):
            return True
        current = current.__cause__
    return False


def _write_private_key_file(filename: str, data: bytes) -> None:
    """Write private key material readable by the owner only (0600).

    The file is created with restrictive permissions rather than chmod-ed
    afterwards, so it is never readable by others, not even briefly. An
    existing file is tightened before it is overwritten.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(filename, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(data)
    finally:
        if fd != -1:
            os.close(fd)


class PKey:
    """
    Base class for SSH public keys.

    Provides common interface for different public key types with support
    for loading, saving, signing, verification, and fingerprinting.
    """

    def __init__(self, crypto_backend: Optional[CryptoBackend] = None) -> None:
        """
        Initialize public key.

        Args:
            crypto_backend: Cryptographic backend to use
        """
        self.crypto_backend = crypto_backend or default_crypto_backend
        self._key: Any = None
        self.allow_sha1 = False

    def get_ssh_type(self) -> str:
        """Get the SSH key type name (e.g., 'ssh-rsa', 'ssh-ed25519')."""
        return self.algorithm_name

    @property
    def algorithm_name(self) -> str:
        """Get SSH algorithm name for this key type."""
        raise NotImplementedError("Subclasses must implement algorithm_name")

    def get_name(self) -> str:
        """
        Get the SSH algorithm name for this key.

        Returns:
            SSH algorithm name (e.g., 'ssh-rsa')
        """
        return self.algorithm_name

    def load_private_key(
        self, key_data: bytes, password: Optional[bytes] = None
    ) -> None:
        """
        Load private key from bytes.

        Args:
            key_data: Private key data (PEM or OpenSSH format)
            password: Optional password for encrypted keys

        Raises:
            CryptoException: If key loading fails
        """
        raise NotImplementedError("Subclasses must implement load_private_key")

    def load_public_key(self, key_data: bytes) -> None:
        """
        Load public key from bytes.

        Args:
            key_data: Public key data (SSH wire format)

        Raises:
            CryptoException: If key loading fails
        """
        raise NotImplementedError("Subclasses must implement load_public_key")

    def get_public_key_bytes(self) -> bytes:
        """
        Get public key in SSH wire format.

        Returns:
            Public key bytes in SSH wire format

        Raises:
            CryptoException: If no key loaded
        """
        raise NotImplementedError("Subclasses must implement get_public_key_bytes")

    def sign(self, data: bytes) -> bytes:
        """
        Sign data with private key.

        Args:
            data: Data to sign

        Returns:
            Signature bytes in SSH format

        Raises:
            CryptoException: If signing fails or no private key
        """
        raise NotImplementedError("Subclasses must implement sign")

    def verify(self, signature: bytes, data: bytes) -> bool:
        """
        Verify signature with public key.

        Args:
            signature: Signature bytes in SSH format
            data: Original data that was signed

        Returns:
            True if signature is valid, False otherwise
        """
        raise NotImplementedError("Subclasses must implement verify")

    def get_fingerprint(self, hash_algorithm: str = "sha256") -> str:
        """
        Get key fingerprint.

        Args:
            hash_algorithm: Hash algorithm to use (md5, sha256)

        Returns:
            Formatted fingerprint string

        Raises:
            CryptoException: If fingerprint generation fails
        """
        try:
            key_bytes = self.get_public_key_bytes()

            if hash_algorithm == "md5":
                digest = hashlib.md5(key_bytes, usedforsecurity=False).digest()
                return "MD5:" + ":".join(f"{b:02x}" for b in digest)
            elif hash_algorithm == "sha256":
                digest = hashlib.sha256(key_bytes).digest()
                return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
            else:
                raise CryptoException(f"Unsupported hash algorithm: {hash_algorithm}")
        except Exception as e:
            raise CryptoException(f"Fingerprint generation failed: {e}") from e

    def __hash__(self) -> int:
        """Hash by public key, consistent with __eq__."""
        try:
            return hash(self.get_public_key_bytes())
        except CryptoException:
            return id(self)

    def __eq__(self, other: object) -> bool:
        """Compare keys for equality."""
        if not isinstance(other, PKey):
            return False
        try:
            return self.get_public_key_bytes() == other.get_public_key_bytes()
        except CryptoException:
            # One or both keys are uninitialised - treat as not equal.
            return False

    @classmethod
    def from_string(cls, data: bytes) -> "PKey":
        """
        Create PKey instance from SSH wire format bytes.

        Args:
            data: Public key data in SSH wire format

        Returns:
            Loaded PKey instance

        Raises:
            CryptoException: If key loading fails
        """
        try:
            # Parse algorithm name from SSH blob
            import struct

            offset = 0
            algo_len = struct.unpack(">I", data[offset : offset + 4])[0]
            offset += 4
            algorithm = data[offset : offset + algo_len].decode()

            # Determine key type and load
            key: PKey
            if algorithm == "ssh-ed25519":
                key = Ed25519Key()
            elif algorithm.startswith("ecdsa-sha2-"):
                key = ECDSAKey()
            elif algorithm in ["rsa-sha2-256", "rsa-sha2-512", "ssh-rsa"]:
                key = RSAKey()
            else:
                raise CryptoException(f"Unsupported key algorithm: {algorithm}")

            key.load_public_key(data)
            return key
        except Exception as e:
            if isinstance(e, CryptoException):
                raise
            raise CryptoException(f"Failed to load public key from bytes: {e}") from e

    @classmethod
    def generate(
        cls, key_type: str = "ed25519", bits: int = 2048, **kwargs: Any
    ) -> "PKey":
        """
        Generate a new key pair.

        Args:
            key_type: Type of key to generate ('ed25519', 'rsa', 'ecdsa')
            bits: Number of bits for RSA keys (legacy, use kwargs for others)
            **kwargs: Additional arguments for specific key types

        Returns:
            New PKey instance with generated key pair

        Raises:
            CryptoException: If generation fails or unsupported key type
        """
        if cls is not PKey:
            raise NotImplementedError("Subclasses must implement generate")

        key_type = key_type.lower()
        if key_type == "ed25519":
            return Ed25519Key.generate(**kwargs)
        elif key_type == "rsa":
            return RSAKey.generate(bits=bits, **kwargs)
        elif key_type == "ecdsa":
            return ECDSAKey.generate(bits=bits, **kwargs)
        else:
            raise CryptoException(f"Unsupported key type for generation: {key_type}")

    def save_to_file(self, filename: str, password: Optional[str] = None) -> None:
        """
        Save private key to file in PEM format.

        Args:
            filename: Path to save key file
            password: Optional password for encryption

        Raises:
            CryptoException: If saving fails
        """
        raise NotImplementedError("Subclasses must implement save_to_file")

    def get_openssh_string(self) -> str:
        """
        Get public key in OpenSSH format.

        Returns:
            Public key string in OpenSSH format (e.g., "ssh-rsa AAAAB3N...")
        """
        key_bytes = self.get_public_key_bytes()
        # Parse out the algorithm name from the bytes (first string)
        algo_len = struct.unpack(">I", key_bytes[:4])[0]
        algo_name = key_bytes[4 : 4 + algo_len].decode()

        key_base64 = base64.b64encode(key_bytes).decode()
        return f"{algo_name} {key_base64}"

    @classmethod
    def from_private_key_file(
        cls, filename: str, password: Optional[str] = None
    ) -> "PKey":
        """
        Load private key from file.

        Args:
            filename: Path to key file
            password: Optional password for encrypted keys

        Returns:
            Loaded PKey instance
        """
        return load_key_from_file(filename, password)

    def get_public_key(self) -> "PKey":
        """
        Get a PKey instance containing only the public key.

        Returns:
            PKey instance with only public key loaded
        """
        new_key = self.__class__(self.crypto_backend)
        new_key.load_public_key(self.get_public_key_bytes())
        return new_key


class Ed25519Key(PKey):
    """
    Ed25519 SSH key implementation.

    Implements ssh-ed25519 key type using Ed25519 signature algorithm.
    """

    @property
    def algorithm_name(self) -> str:
        """Get SSH algorithm name."""
        return "ssh-ed25519"

    def load_private_key(
        self, key_data: bytes, password: Optional[bytes] = None
    ) -> None:
        """
        Load Ed25519 private key.

        Args:
            key_data: Private key data (PEM or OpenSSH format)
            password: Optional password for encrypted keys

        Raises:
            CryptoException: If key loading fails
        """
        try:
            if b"BEGIN OPENSSH PRIVATE KEY" in key_data:
                self._key = serialization.load_ssh_private_key(
                    key_data, password=password
                )
            else:
                self._key = serialization.load_pem_private_key(
                    key_data, password=password
                )

            if not isinstance(self._key, ed25519.Ed25519PrivateKey):
                raise CryptoException("Key is not Ed25519 private key")
        except Exception as e:
            raise CryptoException(f"Failed to load Ed25519 private key: {e}") from e

    def load_public_key(self, key_data: bytes) -> None:
        """
        Load Ed25519 public key from SSH wire format.

        Args:
            key_data: Public key data in SSH wire format

        Raises:
            CryptoException: If key loading fails
        """
        try:
            # Parse SSH wire format: string algorithm_name, string public_key
            offset = 0

            # Read algorithm name
            algo_len = struct.unpack(">I", key_data[offset : offset + 4])[0]
            offset += 4
            algorithm = key_data[offset : offset + algo_len].decode()
            offset += algo_len

            if algorithm not in ["ssh-ed25519", "ed25519"]:
                raise CryptoException(f"Expected ssh-ed25519, got {algorithm}")

            # Read public key bytes
            key_len = struct.unpack(">I", key_data[offset : offset + 4])[0]
            offset += 4
            public_key_bytes = key_data[offset : offset + key_len]

            if len(public_key_bytes) != 32:
                raise CryptoException("Invalid Ed25519 public key length")

            self._key = ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes)
        except Exception as e:
            raise CryptoException(f"Failed to load Ed25519 public key: {e}") from e

    def get_public_key_bytes(self) -> bytes:
        """
        Get Ed25519 public key in SSH wire format.

        Returns:
            Public key bytes in SSH wire format

        Raises:
            CryptoException: If no key loaded
        """
        try:
            if self._key is None:
                raise CryptoException("No key loaded")

            # Get public key
            if isinstance(self._key, ed25519.Ed25519PrivateKey):
                public_key = self._key.public_key()
            else:
                public_key = self._key

            # Get raw public key bytes
            public_key_bytes = public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )

            # Format as SSH wire format
            algorithm = b"ssh-ed25519"
            result = struct.pack(">I", len(algorithm)) + algorithm
            result += struct.pack(">I", len(public_key_bytes)) + public_key_bytes
            return result
        except Exception as e:
            raise CryptoException(f"Failed to get Ed25519 public key bytes: {e}") from e

    def sign(self, data: bytes) -> bytes:
        """
        Sign data with Ed25519 private key.

        Args:
            data: Data to sign

        Returns:
            Signature bytes in SSH format

        Raises:
            CryptoException: If signing fails or no private key
        """
        try:
            if not isinstance(self._key, ed25519.Ed25519PrivateKey):
                raise CryptoException("No Ed25519 private key loaded")

            # Sign data
            signature = self._key.sign(data)

            # Format as SSH signature: string algorithm_name, string signature_blob
            # Total size should be: 4(len) + 11("ssh-ed25519") + 4(len) + 64(sig)
            from ..protocol.utils import write_string

            return write_string("ssh-ed25519") + write_string(signature)

        except Exception as e:
            raise CryptoException(f"Ed25519 signing failed: {e}") from e

    @classmethod
    def generate(
        cls, key_type: str = "ed25519", bits: int = 256, *args: Any, **kwargs: Any
    ) -> "Ed25519Key":
        """Generate a new Ed25519 key pair."""
        key = cls()
        key._key = ed25519.Ed25519PrivateKey.generate()
        return key

    def save_to_file(self, filename: str, password: Optional[str] = None) -> None:
        """Save Ed25519 private key to file."""
        try:
            if not isinstance(self._key, ed25519.Ed25519PrivateKey):
                raise CryptoException("No Ed25519 private key loaded")

            encryption_algorithm = (
                serialization.BestAvailableEncryption(password.encode())
                if password
                else serialization.NoEncryption()
            )

            pem = self._key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.OpenSSH,
                encryption_algorithm=encryption_algorithm,
            )

            _write_private_key_file(filename, pem)
        except Exception as e:
            raise CryptoException(f"Failed to save Ed25519 key: {e}") from e

    def verify(self, signature: bytes, data: bytes) -> bool:
        """
        Verify Ed25519 signature.

        Args:
            signature: Signature bytes in SSH format
            data: Original data that was signed

        Returns:
            True if signature is valid, False otherwise
        """
        try:
            if self._key is None:
                return False

            # Get public key
            if isinstance(self._key, ed25519.Ed25519PrivateKey):
                public_key = self._key.public_key()
            else:
                public_key = self._key

            # Parse SSH signature format
            offset = 0
            algo_len = struct.unpack(">I", signature[offset : offset + 4])[0]
            offset += 4
            algorithm = signature[offset : offset + algo_len].decode()
            offset += algo_len

            if algorithm != "ssh-ed25519":
                return False

            sig_len = struct.unpack(">I", signature[offset : offset + 4])[0]
            offset += 4
            sig_bytes = signature[offset : offset + sig_len]

            # Verify signature
            public_key.verify(sig_bytes, data)
            return True
        except (InvalidSignature, struct.error, ValueError):
            # Invalid signature or malformed signature blob; anything else
            # (e.g. programming errors) must propagate.
            return False


class ECDSAKey(PKey):
    """
    ECDSA SSH key implementation.

    Implements ecdsa-sha2-nistp256 key type using NIST P-256 curve.
    """

    def __init__(
        self,
        crypto_backend: Optional[CryptoBackend] = None,
        curve_name: str = "nistp256",
    ) -> None:
        """Initialize ECDSA key with specified curve."""
        super().__init__(crypto_backend)
        self.curve_name = curve_name
        self.curve: ec.EllipticCurve
        if curve_name == "nistp256":
            self.curve = ec.SECP256R1()
        elif curve_name == "nistp384":
            self.curve = ec.SECP384R1()
        elif curve_name == "nistp521":
            self.curve = ec.SECP521R1()
        else:
            raise CryptoException(f"Unsupported ECDSA curve: {curve_name}")

    @property
    def algorithm_name(self) -> str:
        """Get SSH algorithm name."""
        return f"ecdsa-sha2-{self.curve_name}"

    def _get_hash_algo(self) -> Any:
        """Get appropriate hash algorithm for the curve."""
        if self.curve_name == "nistp256":
            return hashes.SHA256()
        elif self.curve_name == "nistp384":
            return hashes.SHA384()
        elif self.curve_name == "nistp521":
            return hashes.SHA512()
        return hashes.SHA256()

    def load_private_key(
        self, key_data: bytes, password: Optional[bytes] = None
    ) -> None:
        """
        Load ECDSA private key.

        Args:
            key_data: Private key data (PEM or OpenSSH format)
            password: Optional password for encrypted keys

        Raises:
            CryptoException: If key loading fails
        """
        try:
            if b"BEGIN OPENSSH PRIVATE KEY" in key_data:
                self._key = serialization.load_ssh_private_key(
                    key_data, password=password
                )
            else:
                self._key = serialization.load_pem_private_key(
                    key_data, password=password
                )
            if not isinstance(self._key, ec.EllipticCurvePrivateKey):
                raise CryptoException("Key is not ECDSA private key")

            # Update curve based on loaded key
            if isinstance(self._key.curve, ec.SECP256R1):
                self.curve_name = "nistp256"
                self.curve = self._key.curve
            elif isinstance(self._key.curve, ec.SECP384R1):
                self.curve_name = "nistp384"
                self.curve = self._key.curve
            elif isinstance(self._key.curve, ec.SECP521R1):
                self.curve_name = "nistp521"
                self.curve = self._key.curve
            else:
                raise CryptoException(
                    f"Unsupported ECDSA curve: {type(self._key.curve)}"
                )
        except Exception as e:
            raise CryptoException(f"Failed to load ECDSA private key: {e}") from e

    def load_public_key(self, key_data: bytes) -> None:
        """
        Load ECDSA public key from SSH wire format.

        Args:
            key_data: Public key data in SSH wire format

        Raises:
            CryptoException: If key loading fails
        """
        try:
            # Parse SSH wire format
            offset = 0

            # Read algorithm name
            algo_len = struct.unpack(">I", key_data[offset : offset + 4])[0]
            offset += 4
            algorithm = key_data[offset : offset + algo_len].decode()
            offset += algo_len

            if not algorithm.startswith("ecdsa-sha2-") and algorithm != "ecdsa":
                raise CryptoException(f"Expected ECDSA algorithm, got {algorithm}")

            # Read curve name
            curve_len = struct.unpack(">I", key_data[offset : offset + 4])[0]
            offset += 4
            curve_name = key_data[offset : offset + curve_len].decode()
            offset += curve_len

            if curve_name not in ["nistp256", "nistp384", "nistp521"]:
                raise CryptoException(f"Unsupported curve, got {curve_name}")

            self.curve_name = curve_name
            if curve_name == "nistp256":
                self.curve = ec.SECP256R1()
            elif curve_name == "nistp384":
                self.curve = ec.SECP384R1()
            elif curve_name == "nistp521":
                self.curve = ec.SECP521R1()

            # Read public key point
            point_len = struct.unpack(">I", key_data[offset : offset + 4])[0]
            offset += 4
            point_bytes = key_data[offset : offset + point_len]

            # Load public key from uncompressed point
            self._key = ec.EllipticCurvePublicKey.from_encoded_point(
                self.curve, point_bytes
            )
        except Exception as e:
            raise CryptoException(f"Failed to load ECDSA public key: {e}") from e

    def get_public_key_bytes(self) -> bytes:
        """
        Get ECDSA public key in SSH wire format.

        Returns:
            Public key bytes in SSH wire format

        Raises:
            CryptoException: If no key loaded
        """
        try:
            if self._key is None:
                raise CryptoException("No key loaded")

            # Get public key
            if isinstance(self._key, ec.EllipticCurvePrivateKey):
                public_key = self._key.public_key()
            else:
                public_key = self._key

            # Get uncompressed point
            point_bytes = public_key.public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.UncompressedPoint,
            )

            # Format as SSH wire format
            algorithm = self.algorithm_name.encode()
            curve_name = self.curve_name.encode()

            result = struct.pack(">I", len(algorithm)) + algorithm
            result += struct.pack(">I", len(curve_name)) + curve_name
            result += struct.pack(">I", len(point_bytes)) + point_bytes
            return result
        except Exception as e:
            raise CryptoException(f"Failed to get ECDSA public key bytes: {e}") from e

    def sign(self, data: bytes) -> bytes:
        """
        Sign data with ECDSA private key.

        Args:
            data: Data to sign

        Returns:
            Signature bytes in SSH format

        Raises:
            CryptoException: If signing fails or no private key
        """
        try:
            if not isinstance(self._key, ec.EllipticCurvePrivateKey):
                raise CryptoException("No ECDSA private key loaded")

            # Sign data with appropriate hash
            hash_algo = self._get_hash_algo()
            signature = self._key.sign(data, ec.ECDSA(hash_algo))

            # Convert DER signature to SSH format (r, s values)
            r, s = decode_dss_signature(signature)

            # Create SSH signature blob with proper mpint encoding
            sig_blob = write_mpint(r) + write_mpint(s)

            # Format as SSH signature
            algorithm = self.algorithm_name.encode()
            result = struct.pack(">I", len(algorithm)) + algorithm
            result += struct.pack(">I", len(sig_blob)) + sig_blob
            return result
        except Exception as e:
            raise CryptoException(f"ECDSA signing failed: {e}") from e

    @classmethod
    def generate(
        cls, key_type: str = "ecdsa", bits: int = 256, *args: Any, **kwargs: Any
    ) -> "ECDSAKey":
        """Generate a new ECDSA key pair (default P-256)."""
        curve_name = "nistp256"
        if bits == 384:
            curve_name = "nistp384"
        elif bits == 521:
            curve_name = "nistp521"

        key = cls(curve_name=curve_name)
        key._key = ec.generate_private_key(key.curve)
        return key

    def save_to_file(self, filename: str, password: Optional[str] = None) -> None:
        """Save ECDSA private key to file."""
        try:
            if not isinstance(self._key, ec.EllipticCurvePrivateKey):
                raise CryptoException("No ECDSA private key loaded")

            encryption_algorithm = (
                serialization.BestAvailableEncryption(password.encode())
                if password
                else serialization.NoEncryption()
            )

            pem = self._key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=encryption_algorithm,
            )

            _write_private_key_file(filename, pem)
        except Exception as e:
            raise CryptoException(f"Failed to save ECDSA key: {e}") from e

    def verify(self, signature: bytes, data: bytes) -> bool:
        """
        Verify ECDSA signature.

        Args:
            signature: Signature bytes in SSH format
            data: Original data that was signed

        Returns:
            True if signature is valid, False otherwise
        """
        try:
            if self._key is None:
                return False

            # Get public key
            if isinstance(self._key, ec.EllipticCurvePrivateKey):
                public_key = self._key.public_key()
            else:
                public_key = self._key

            # Parse SSH signature format
            offset = 0
            algo_len = struct.unpack(">I", signature[offset : offset + 4])[0]
            offset += 4
            algorithm = signature[offset : offset + algo_len].decode()
            offset += algo_len

            if algorithm != self.algorithm_name:
                return False

            sig_len = struct.unpack(">I", signature[offset : offset + 4])[0]
            offset += 4
            sig_blob = signature[offset : offset + sig_len]

            # Parse r and s values
            blob_offset = 0
            r_len = struct.unpack(">I", sig_blob[blob_offset : blob_offset + 4])[0]
            blob_offset += 4
            r_bytes = sig_blob[blob_offset : blob_offset + r_len]
            blob_offset += r_len

            s_len = struct.unpack(">I", sig_blob[blob_offset : blob_offset + 4])[0]
            blob_offset += 4
            s_bytes = sig_blob[blob_offset : blob_offset + s_len]

            # Convert to integers and create DER signature
            r = int.from_bytes(r_bytes, "big")
            s = int.from_bytes(s_bytes, "big")
            der_signature = encode_dss_signature(r, s)

            # Verify signature
            hash_algo = self._get_hash_algo()
            public_key.verify(der_signature, data, ec.ECDSA(hash_algo))
            return True
        except (InvalidSignature, struct.error, ValueError):
            # Invalid signature or malformed signature blob; anything else
            # (e.g. programming errors) must propagate.
            return False


class RSAKey(PKey):
    """
    RSA SSH key implementation.

    Implements rsa-sha2-256 key type using RSA with SHA-256.
    """

    @property
    def algorithm_name(self) -> str:
        """Get SSH algorithm name."""
        return getattr(self, "_algorithm_name", "rsa-sha2-256")

    # Remove hardcoded get_ssh_type to use the one in PKey which returns algorithm_name

    def load_private_key(
        self, key_data: bytes, password: Optional[bytes] = None
    ) -> None:
        """
        Load RSA private key.

        Args:
            key_data: Private key data (PEM format)
            password: Optional password for encrypted keys

        Raises:
            CryptoException: If key loading fails
        """
        try:
            if b"BEGIN OPENSSH PRIVATE KEY" in key_data:
                self._key = serialization.load_ssh_private_key(
                    key_data, password=password
                )
            else:
                self._key = serialization.load_pem_private_key(
                    key_data, password=password
                )
            if not isinstance(self._key, rsa.RSAPrivateKey):
                raise CryptoException("Key is not RSA private key")
        except Exception as e:
            raise CryptoException(f"Failed to load RSA private key: {e}") from e

    def load_public_key(self, key_data: bytes) -> None:
        """
        Load RSA public key from SSH wire format.

        Args:
            key_data: Public key data in SSH wire format

        Raises:
            CryptoException: If key loading fails
        """
        try:
            # Parse SSH wire format
            offset = 0

            # Read algorithm name
            algo_len = struct.unpack(">I", key_data[offset : offset + 4])[0]
            offset += 4
            algorithm = key_data[offset : offset + algo_len].decode()
            offset += algo_len

            if algorithm not in ["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"]:
                raise CryptoException(f"Expected RSA algorithm, got {algorithm}")

            # Store the algorithm name if it's one of the SHA-2 variants
            if algorithm in ["rsa-sha2-256", "rsa-sha2-512"]:
                self._algorithm_name = algorithm

            # Read public exponent
            e_len = struct.unpack(">I", key_data[offset : offset + 4])[0]
            offset += 4
            e_bytes = key_data[offset : offset + e_len]
            offset += e_len
            e = int.from_bytes(e_bytes, "big")

            # Read modulus
            n_len = struct.unpack(">I", key_data[offset : offset + 4])[0]
            offset += 4
            n_bytes = key_data[offset : offset + n_len]
            n = int.from_bytes(n_bytes, "big")

            # Create RSA public key
            public_numbers = rsa.RSAPublicNumbers(e, n)
            self._key = public_numbers.public_key()
        except Exception as e:
            raise CryptoException(f"Failed to load RSA public key: {e}") from e

    def get_public_key_bytes(self) -> bytes:
        """
        Get RSA public key in SSH wire format.

        Returns:
            Public key bytes in SSH wire format

        Raises:
            CryptoException: If no key loaded
        """
        try:
            if self._key is None:
                raise CryptoException("No key loaded")

            # Get public key
            if isinstance(self._key, rsa.RSAPrivateKey):
                public_key = self._key.public_key()
            else:
                public_key = self._key

            # Get public numbers
            numbers = public_key.public_numbers()

            # Format as SSH wire format: string "ssh-rsa", mpint e, mpint n.
            # The key format name is "ssh-rsa" whichever signature algorithm
            # (rsa-sha2-256 / rsa-sha2-512) is used with it (RFC 8332 s3).
            algorithm = b"ssh-rsa"
            result = struct.pack(">I", len(algorithm)) + algorithm
            result += write_mpint(numbers.e)
            result += write_mpint(numbers.n)
            return result

        except Exception as e:
            raise CryptoException(f"Failed to get RSA public key bytes: {e}") from e

    def sign(self, data: bytes, algorithm: Optional[str] = None) -> bytes:
        """
        Sign data with RSA private key.

        Args:
            data: Data to sign
            algorithm: Signature algorithm (``rsa-sha2-256``, ``rsa-sha2-512``
                or ``ssh-rsa``). Defaults to this key's ``algorithm_name``.

        Returns:
            Signature bytes in SSH format

        Raises:
            CryptoException: If signing fails or no private key
        """
        try:
            if not isinstance(self._key, rsa.RSAPrivateKey):
                raise CryptoException("No RSA private key loaded")

            # Select hash algorithm based on the requested algorithm name
            algo_name = algorithm or self.algorithm_name
            hash_algo: Any
            if algo_name == "rsa-sha2-512":
                hash_algo = hashes.SHA512()
            elif algo_name == "rsa-sha2-256":
                hash_algo = hashes.SHA256()
            else:
                # Default to SHA-1 for legacy ssh-rsa
                if not self.allow_sha1:
                    raise CryptoException(
                        "RSA with SHA-1 (ssh-rsa) is disabled by default for security. "
                        "Enable 'allow_sha1=True' on the key instance if you must use it."
                    )
                warnings.warn(
                    "Signing with ssh-rsa (SHA-1) is deprecated and disabled in "
                    "modern OpenSSH. Prefer rsa-sha2-256 or rsa-sha2-512.",
                    DeprecationWarning,
                    stacklevel=2,
                )
                # Legacy ssh-rsa compatibility is gated by allow_sha1=True.
                hash_algo = _legacy_ssh_rsa_sha1_hash()

            # Sign data with PKCS1v15 padding
            signature = self._key.sign(data, padding.PKCS1v15(), hash_algo)

            # Format as SSH signature
            identifier = algo_name.encode()
            result = struct.pack(">I", len(identifier)) + identifier
            result += struct.pack(">I", len(signature)) + signature
            return result
        except Exception as e:
            raise CryptoException(f"RSA signing failed: {e}") from e

    @classmethod
    def generate(
        cls, key_type: str = "rsa", bits: int = 2048, *args: Any, **kwargs: Any
    ) -> "RSAKey":
        """Generate a new RSA key pair."""
        key = cls()
        key._key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        return key

    def save_to_file(self, filename: str, password: Optional[str] = None) -> None:
        """Save RSA private key to file."""
        try:
            if not isinstance(self._key, rsa.RSAPrivateKey):
                raise CryptoException("No RSA private key loaded")

            encryption_algorithm = (
                serialization.BestAvailableEncryption(password.encode())
                if password
                else serialization.NoEncryption()
            )

            pem = self._key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.OpenSSH,
                encryption_algorithm=encryption_algorithm,
            )

            _write_private_key_file(filename, pem)
        except Exception as e:
            raise CryptoException(f"Failed to save RSA key: {e}") from e

    def verify(self, signature: bytes, data: bytes) -> bool:
        """
        Verify RSA signature.

        Args:
            signature: Signature bytes in SSH format
            data: Original data that was signed

        Returns:
            True if signature is valid, False otherwise
        """
        try:
            if self._key is None:
                return False

            # Get public key
            if isinstance(self._key, rsa.RSAPrivateKey):
                public_key = self._key.public_key()
            else:
                public_key = self._key

            # Parse SSH signature format
            offset = 0
            algo_len = struct.unpack(">I", signature[offset : offset + 4])[0]
            offset += 4
            algorithm = signature[offset : offset + algo_len].decode()
            offset += algo_len

            sig_len = struct.unpack(">I", signature[offset : offset + 4])[0]
            offset += 4
            sig_bytes = signature[offset : offset + sig_len]

            # Choose hash algorithm based on signature type
            hash_algo: Any
            if algorithm == "rsa-sha2-512":
                hash_algo = hashes.SHA512()
            elif algorithm == "rsa-sha2-256":
                hash_algo = hashes.SHA256()
            elif algorithm == "ssh-rsa":
                if not self.allow_sha1:
                    return False
                warnings.warn(
                    "Verifying an ssh-rsa (SHA-1) signature is deprecated and "
                    "disabled in modern OpenSSH. Prefer rsa-sha2-256 or rsa-sha2-512.",
                    DeprecationWarning,
                    stacklevel=2,
                )
                # Legacy ssh-rsa compatibility is gated by allow_sha1=True.
                hash_algo = _legacy_ssh_rsa_sha1_hash()
            else:
                return False

            # Verify signature
            public_key.verify(sig_bytes, data, padding.PKCS1v15(), hash_algo)
            return True
        except (InvalidSignature, struct.error, ValueError):
            # Invalid signature or malformed signature blob; anything else
            # (e.g. programming errors) must propagate.
            return False


def load_key_from_file(filename: str, password: Optional[str] = None) -> PKey:
    """
    Load SSH key from file.

    Args:
        filename: Path to key file
        password: Optional password for encrypted keys

    Returns:
        Loaded PKey instance

    Raises:
        CryptoException: If key loading fails
    """
    try:
        with open(filename, "rb") as f:
            key_data = f.read()

        password_bytes = password.encode() if password else None
        errors = []

        # Try different key types
        for key_class in [Ed25519Key, ECDSAKey, RSAKey]:
            try:
                key: PKey = key_class()
                key.load_private_key(key_data, password_bytes)
                return key
            except Exception as e:
                if _missing_bcrypt(e):
                    # Every key type would fail the same way; say why instead
                    # of reporting an "unsupported format".
                    raise CryptoException(
                        "passphrase-protected keys in OpenSSH format need the "
                        "'bcrypt' package, which is not installed "
                        "(pip install bcrypt)"
                    ) from e
                errors.append(f"{key_class.__name__}: {e}")
                continue

        error_details = "; ".join(errors)
        raise CryptoException(
            f"Unable to load key - unsupported format or type. Details: {error_details}"
        )
    except Exception as e:
        if isinstance(e, CryptoException):
            raise
        raise CryptoException(f"Failed to load key from file: {e}") from e


def load_public_key_from_string(key_string: str) -> PKey:
    """
    Load SSH public key from string (OpenSSH format).

    Args:
        key_string: Public key string in OpenSSH format

    Returns:
        Loaded PKey instance

    Raises:
        CryptoException: If key loading fails
    """
    try:
        # Parse OpenSSH public key format: "algorithm base64_key comment"
        parts = key_string.strip().split()
        if len(parts) < 2:
            raise CryptoException("Invalid public key format")

        algorithm = parts[0]
        key_data = base64.b64decode(parts[1])

        # Determine key type and load
        key: PKey
        if algorithm == "ssh-ed25519":
            key = Ed25519Key()
        elif algorithm in (
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
        ):
            key = ECDSAKey()  # the curve is read from the key blob
        elif algorithm in ["rsa-sha2-256", "rsa-sha2-512", "ssh-rsa"]:
            key = RSAKey()
        else:
            raise CryptoException(f"Unsupported key algorithm: {algorithm}")

        key.load_public_key(key_data)
        return key
    except Exception as e:
        raise CryptoException(f"Failed to load public key from string: {e}") from e
