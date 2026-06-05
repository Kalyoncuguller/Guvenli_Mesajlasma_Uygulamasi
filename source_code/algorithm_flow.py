import base64
import hashlib
import hmac
import os
import uuid
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


@dataclass
class SecurePacket:
    protocol_version: str
    message_id: str
    sender_id: str
    receiver_id: str
    timestamp: str
    iv: str
    encrypted_session_keys: str
    ciphertext: str
    hmac_value: str
    signature: str

    def to_dict(self) -> dict:
        return asdict(self)


def generate_rsa_key_pair(key_size: int = 3072) -> tuple[bytes, bytes]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def public_key_fingerprint(public_key_pem: bytes) -> str:
    return hashlib.sha256(public_key_pem).hexdigest()


def _generate_session_keys() -> tuple[bytes, bytes, bytes]:
    aes_key = os.urandom(32)
    mac_key = os.urandom(32)
    iv = os.urandom(16)
    return aes_key, mac_key, iv


def _build_mac_input(
    message_id: str,
    sender_id: str,
    receiver_id: str,
    timestamp: str,
    iv: bytes,
    ciphertext: bytes,
) -> bytes:
    return "|".join(
        [
            message_id,
            sender_id,
            receiver_id,
            timestamp,
            base64.b64encode(iv).decode("ascii"),
            base64.b64encode(ciphertext).decode("ascii"),
        ]
    ).encode("utf-8")


def _build_signature_input(
    protocol_version: str,
    message_id: str,
    sender_id: str,
    receiver_id: str,
    timestamp: str,
    iv: bytes,
    encrypted_session_keys: bytes,
    ciphertext: bytes,
    hmac_value: bytes,
) -> bytes:
    return "|".join(
        [
            protocol_version,
            message_id,
            sender_id,
            receiver_id,
            timestamp,
            base64.b64encode(iv).decode("ascii"),
            base64.b64encode(encrypted_session_keys).decode("ascii"),
            base64.b64encode(ciphertext).decode("ascii"),
            base64.b64encode(hmac_value).decode("ascii"),
        ]
    ).encode("utf-8")


def _aes_encrypt(plaintext: str, aes_key: bytes, iv: bytes) -> bytes:
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()

    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def _aes_decrypt(ciphertext: bytes, aes_key: bytes, iv: bytes) -> str:
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    return plaintext.decode("utf-8")


def _compute_hmac(
    mac_key: bytes,
    message_id: str,
    sender_id: str,
    receiver_id: str,
    timestamp: str,
    iv: bytes,
    ciphertext: bytes,
) -> bytes:
    mac_input = _build_mac_input(message_id, sender_id, receiver_id, timestamp, iv, ciphertext)
    return hmac.new(mac_key, mac_input, hashlib.sha256).digest()


def _encrypt_session_keys(receiver_public_pem: bytes, aes_key: bytes, mac_key: bytes) -> bytes:
    public_key = serialization.load_pem_public_key(receiver_public_pem)
    session_blob = aes_key + mac_key
    return public_key.encrypt(
        session_blob,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def _decrypt_session_keys(receiver_private_pem: bytes, encrypted_session_keys: bytes) -> tuple[bytes, bytes]:
    private_key = serialization.load_pem_private_key(receiver_private_pem, password=None)
    session_blob = private_key.decrypt(
        encrypted_session_keys,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return session_blob[:32], session_blob[32:64]


def _sign_packet(sender_private_pem: bytes, signature_input: bytes) -> bytes:
    private_key = serialization.load_pem_private_key(sender_private_pem, password=None)
    return private_key.sign(
        signature_input,
        asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def _verify_packet_signature(sender_public_pem: bytes, signature_input: bytes, signature: bytes) -> None:
    public_key = serialization.load_pem_public_key(sender_public_pem)
    try:
        public_key.verify(
            signature,
            signature_input,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    except InvalidSignature as exc:
        raise ValueError("Gonderici imzasi dogrulanamadi.") from exc


def _validate_timestamp(timestamp: str, max_clock_skew_seconds: int) -> None:
    try:
        packet_time = datetime.fromisoformat(timestamp)
    except ValueError as exc:
        raise ValueError("Gecersiz zaman damgasi formati.") from exc

    now = datetime.now(timezone.utc)
    if packet_time.tzinfo is None:
        packet_time = packet_time.replace(tzinfo=timezone.utc)
    else:
        packet_time = packet_time.astimezone(timezone.utc)

    if abs(now - packet_time) > timedelta(seconds=max_clock_skew_seconds):
        raise ValueError("Mesaj zaman damgasi kabul edilen araligin disinda.")


def send_secure_message(
    sender_id: str,
    receiver_id: str,
    plaintext: str,
    sender_private_pem: bytes,
    receiver_public_pem: bytes,
    expected_fingerprint: str | None = None,
) -> SecurePacket:
    protocol_version = "1.1"
    current_fingerprint = public_key_fingerprint(receiver_public_pem)
    if expected_fingerprint and current_fingerprint != expected_fingerprint:
        raise ValueError("Public key fingerprint mismatch. MITM suphelenildi.")

    aes_key, mac_key, iv = _generate_session_keys()
    timestamp = datetime.now(timezone.utc).isoformat()
    message_id = str(uuid.uuid4())

    ciphertext = _aes_encrypt(plaintext, aes_key, iv)
    hmac_value = _compute_hmac(mac_key, message_id, sender_id, receiver_id, timestamp, iv, ciphertext)
    encrypted_session_keys = _encrypt_session_keys(receiver_public_pem, aes_key, mac_key)
    signature_input = _build_signature_input(
        protocol_version,
        message_id,
        sender_id,
        receiver_id,
        timestamp,
        iv,
        encrypted_session_keys,
        ciphertext,
        hmac_value,
    )
    signature = _sign_packet(sender_private_pem, signature_input)

    return SecurePacket(
        protocol_version=protocol_version,
        message_id=message_id,
        sender_id=sender_id,
        receiver_id=receiver_id,
        timestamp=timestamp,
        iv=base64.b64encode(iv).decode("ascii"),
        encrypted_session_keys=base64.b64encode(encrypted_session_keys).decode("ascii"),
        ciphertext=base64.b64encode(ciphertext).decode("ascii"),
        hmac_value=base64.b64encode(hmac_value).decode("ascii"),
        signature=base64.b64encode(signature).decode("ascii"),
    )


def receive_secure_message(
    packet: SecurePacket | dict,
    receiver_private_pem: bytes,
    sender_public_pem: bytes,
    expected_receiver_id: str | None = None,
    seen_message_ids: set[str] | None = None,
    max_clock_skew_seconds: int = 300,
) -> str:
    if isinstance(packet, dict):
        packet = SecurePacket(**packet)

    if expected_receiver_id and packet.receiver_id != expected_receiver_id:
        raise ValueError("Mesaj beklenen aliciya ait degil.")

    _validate_timestamp(packet.timestamp, max_clock_skew_seconds)

    if seen_message_ids is not None and packet.message_id in seen_message_ids:
        raise ValueError("Replay attack suspected. Mesaj kimligi daha once goruldu.")

    iv = base64.b64decode(packet.iv)
    encrypted_session_keys = base64.b64decode(packet.encrypted_session_keys)
    ciphertext = base64.b64decode(packet.ciphertext)
    incoming_hmac = base64.b64decode(packet.hmac_value)
    signature = base64.b64decode(packet.signature)

    signature_input = _build_signature_input(
        packet.protocol_version,
        packet.message_id,
        packet.sender_id,
        packet.receiver_id,
        packet.timestamp,
        iv,
        encrypted_session_keys,
        ciphertext,
        incoming_hmac,
    )
    _verify_packet_signature(sender_public_pem, signature_input, signature)

    aes_key, mac_key = _decrypt_session_keys(receiver_private_pem, encrypted_session_keys)
    calculated_hmac = _compute_hmac(
        mac_key,
        packet.message_id,
        packet.sender_id,
        packet.receiver_id,
        packet.timestamp,
        iv,
        ciphertext,
    )

    if not hmac.compare_digest(incoming_hmac, calculated_hmac):
        raise ValueError("Mesaj butunlugu bozulmus. HMAC dogrulamasi basarisiz.")

    if seen_message_ids is not None:
        seen_message_ids.add(packet.message_id)

    return _aes_decrypt(ciphertext, aes_key, iv)


if __name__ == "__main__":
    sender_private_key, sender_public_key = generate_rsa_key_pair()
    receiver_private_key, receiver_public_key = generate_rsa_key_pair()
    receiver_fingerprint = public_key_fingerprint(receiver_public_key)
    seen_message_ids = set()

    packet = send_secure_message(
        sender_id="alice",
        receiver_id="bob",
        plaintext="Merhaba Bob, bu mesaj guvenli sekilde gonderildi.",
        sender_private_pem=sender_private_key,
        receiver_public_pem=receiver_public_key,
        expected_fingerprint=receiver_fingerprint,
    )

    decrypted_message = receive_secure_message(
        packet,
        receiver_private_key,
        sender_public_key,
        expected_receiver_id="bob",
        seen_message_ids=seen_message_ids,
    )

    print("Mesaj basariyla sifrelendi ve cozuldu.")
    print("Cozulen mesaj:", decrypted_message)
