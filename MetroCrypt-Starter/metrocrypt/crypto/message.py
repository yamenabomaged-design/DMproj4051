import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey


MESSAGE_ID_BYTES = 16
NONCE_BYTES = 12
TAG_BYTES = 16
KEY_BYTES = 32


class MessageError(ValueError):
    """The encrypted message cannot be authenticated or decoded."""


class MessageTextError(MessageError):
    """The authenticated plaintext violates the message text format."""


def derive_key(my_private: X25519PrivateKey, peer_public: X25519PublicKey, msg_id: bytes) -> bytes:
    if len(msg_id) != MESSAGE_ID_BYTES:
        raise ValueError("msg_id must be 16 bytes")
    shared = my_private.exchange(peer_public)
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=msg_id,
                info=b"MetroCrypt/v1").derive(shared)


def associated_data(msg_id: bytes, a: int, b: int) -> bytes:
    if len(msg_id) != MESSAGE_ID_BYTES:
        raise ValueError("msg_id must be 16 bytes")
    return msg_id + struct.pack(">HH", a, b)


def seal(key: bytes, message: str, aad: bytes) -> tuple[bytes, bytes, bytes]:
    nonce = os.urandom(NONCE_BYTES)  # نانس تازه برای هر پیام
    sealed = AESGCM(key).encrypt(nonce, message.encode("utf-8"), aad)
    return nonce, sealed[:-TAG_BYTES], sealed[-TAG_BYTES:]


def open_message(key: bytes, nonce: bytes, c: bytes, tag: bytes, aad: bytes) -> str:
    if len(key) != KEY_BYTES or len(nonce) != NONCE_BYTES or len(tag) != TAG_BYTES:
        raise MessageError("invalid field length")
    try:
        plain = AESGCM(key).decrypt(nonce, c + tag, aad)
    except InvalidTag as error:
        raise MessageError("authentication failed") from error
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError as error:
        raise MessageTextError("message is not valid UTF-8") from error
