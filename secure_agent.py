"""Authenticated file and message encryption for the local secure-vault agent."""

from __future__ import annotations

import base64
import binascii
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"TAENC1\x00"
SALT_LENGTH = 16
NONCE_LENGTH = 12
KEY_LENGTH = 32
MIN_PASSPHRASE_LENGTH = 12
MAX_PASSPHRASE_BYTES = 1024
MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_MESSAGE_BYTES = 1024 * 1024
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
TEXT_PREFIX = "TAENC1:"
ENVELOPE_OVERHEAD = len(MAGIC) + SALT_LENGTH + NONCE_LENGTH + 16


class EncryptionError(ValueError):
    """Raised when an encryption request or encrypted payload is invalid."""


@dataclass(frozen=True)
class AgentResult:
    """Result metadata returned by a successful agent workflow."""

    action: str
    data: bytes
    summary: str


def _validate_passphrase(passphrase: str) -> bytes:
    if not isinstance(passphrase, str):
        raise EncryptionError("Passphrase must be text.")
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise EncryptionError(
            f"Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters."
        )
    encoded = passphrase.encode("utf-8")
    if len(encoded) > MAX_PASSPHRASE_BYTES:
        raise EncryptionError("Passphrase is too long.")
    return encoded


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    password = _validate_passphrase(passphrase)
    return Scrypt(
        salt=salt,
        length=KEY_LENGTH,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
    ).derive(password)


def encrypt_bytes(data: bytes, passphrase: str) -> bytes:
    """Encrypt bytes into a versioned AES-256-GCM envelope."""
    if not isinstance(data, bytes):
        raise EncryptionError("File content must be bytes.")
    if len(data) > MAX_FILE_BYTES:
        raise EncryptionError("File is too large; maximum size is 25 MiB.")
    salt = secrets.token_bytes(SALT_LENGTH)
    nonce = secrets.token_bytes(NONCE_LENGTH)
    key = _derive_key(passphrase, salt)
    ciphertext = AESGCM(key).encrypt(nonce, data, MAGIC)
    return MAGIC + salt + nonce + ciphertext


def decrypt_bytes(envelope: bytes, passphrase: str) -> bytes:
    """Decrypt and authenticate an envelope; reject invalid or altered data."""
    if not isinstance(envelope, bytes):
        raise EncryptionError("Encrypted content must be bytes.")
    if (
        len(envelope) < ENVELOPE_OVERHEAD
        or len(envelope) > MAX_FILE_BYTES + ENVELOPE_OVERHEAD
        or not envelope.startswith(MAGIC)
    ):
        raise EncryptionError("This is not a supported encrypted file.")

    offset = len(MAGIC)
    salt = envelope[offset : offset + SALT_LENGTH]
    offset += SALT_LENGTH
    nonce = envelope[offset : offset + NONCE_LENGTH]
    ciphertext = envelope[offset + NONCE_LENGTH :]
    key = _derive_key(passphrase, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, MAGIC)
    except InvalidTag as error:
        raise EncryptionError(
            "Decryption failed: the passphrase is incorrect or the data was changed."
        ) from error


def encrypt_message(message: str, passphrase: str) -> str:
    """Encrypt a UTF-8 message and encode its envelope as portable Base64 text."""
    if not isinstance(message, str):
        raise EncryptionError("Message must be text.")
    message_bytes = message.encode("utf-8")
    if len(message_bytes) > MAX_MESSAGE_BYTES:
        raise EncryptionError("Message is too large; maximum size is 1 MiB.")
    envelope = encrypt_bytes(message_bytes, passphrase)
    return TEXT_PREFIX + base64.urlsafe_b64encode(envelope).decode("ascii")


def decrypt_message(token: str, passphrase: str) -> str:
    """Decode and decrypt a message token produced by :func:`encrypt_message`."""
    if not isinstance(token, str) or not token.startswith(TEXT_PREFIX):
        raise EncryptionError("Message token must start with TAENC1:.")
    encoded = token[len(TEXT_PREFIX) :]
    max_encoded_length = 4 * (
        (MAX_MESSAGE_BYTES + ENVELOPE_OVERHEAD + 2) // 3
    )
    if len(encoded) > max_encoded_length:
        raise EncryptionError("Message token is too large.")
    try:
        envelope = base64.b64decode(encoded, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as error:
        raise EncryptionError("Message token is not valid Base64.") from error
    if len(envelope) > MAX_MESSAGE_BYTES + ENVELOPE_OVERHEAD:
        raise EncryptionError("Message token is too large.")
    try:
        return decrypt_bytes(envelope, passphrase).decode("utf-8")
    except UnicodeDecodeError as error:
        raise EncryptionError("Decrypted message is not valid UTF-8 text.") from error


class SecureVaultAgent:
    """Run explicit local encryption/decryption workflows without an AI service."""

    def encrypt_file(self, data: bytes, passphrase: str) -> AgentResult:
        encrypted = encrypt_bytes(data, passphrase)
        return AgentResult(
            action="encrypt_file",
            data=encrypted,
            summary="File encrypted and authenticated with AES-256-GCM.",
        )

    def decrypt_file(self, data: bytes, passphrase: str) -> AgentResult:
        decrypted = decrypt_bytes(data, passphrase)
        return AgentResult(
            action="decrypt_file",
            data=decrypted,
            summary="File authenticated and decrypted successfully.",
        )

    def encrypt_message(self, message: str, passphrase: str) -> AgentResult:
        encrypted = encrypt_message(message, passphrase).encode("ascii")
        return AgentResult(
            action="encrypt_message",
            data=encrypted,
            summary="Message encrypted; share the token and passphrase separately.",
        )

    def decrypt_message(self, token: str, passphrase: str) -> AgentResult:
        decrypted = decrypt_message(token, passphrase).encode("utf-8")
        return AgentResult(
            action="decrypt_message",
            data=decrypted,
            summary="Message authenticated and decrypted successfully.",
        )
