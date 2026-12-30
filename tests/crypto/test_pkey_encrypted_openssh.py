"""
Passphrase-protected private keys in OpenSSH format (the ssh-keygen default).

cryptography needs the ``bcrypt`` package to decrypt them; SpindleX depends on
``cryptography[ssh]`` so it is installed, and names it when it is missing.
"""

from __future__ import annotations

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import ssh as crypto_ssh

from spindlex.crypto.pkey import Ed25519Key, PKey, RSAKey
from spindlex.exceptions import CryptoException

pytest.importorskip("bcrypt")


def _missing_bcrypt_kdf(*args, **kwargs):
    # What cryptography raises when ``bcrypt`` is not importable.
    raise UnsupportedAlgorithm("Need bcrypt module")


@pytest.mark.parametrize("key_class", [Ed25519Key, RSAKey])
def test_encrypted_openssh_key_loads_with_passphrase(tmp_path, key_class):
    key = key_class.generate()
    path = tmp_path / "id_key"
    key.save_to_file(str(path), password="s3cret-pass")
    assert path.read_bytes().startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----")

    loaded = PKey.from_private_key_file(str(path), "s3cret-pass")

    assert loaded.get_public_key_bytes() == key.get_public_key_bytes()


def test_missing_bcrypt_is_named_in_the_error(tmp_path, monkeypatch):
    path = tmp_path / "id_ed25519"
    Ed25519Key.generate().save_to_file(str(path), password="s3cret-pass")
    monkeypatch.setattr(crypto_ssh, "_bcrypt_kdf", _missing_bcrypt_kdf)

    with pytest.raises(CryptoException, match=r"'bcrypt' package") as excinfo:
        PKey.from_private_key_file(str(path), "s3cret-pass")

    # Not reported as an unsupported key format.
    assert "unsupported format" not in str(excinfo.value)
    assert isinstance(excinfo.value.__cause__, CryptoException)


def test_wrong_passphrase_is_not_reported_as_missing_bcrypt(tmp_path):
    path = tmp_path / "id_ed25519"
    Ed25519Key.generate().save_to_file(str(path), password="s3cret-pass")

    with pytest.raises(CryptoException) as excinfo:
        PKey.from_private_key_file(str(path), "wrong-pass")

    assert "bcrypt" not in str(excinfo.value)
