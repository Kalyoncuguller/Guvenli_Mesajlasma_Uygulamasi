import base64
import hashlib
import hmac
import json
import os
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


@dataclass
class SecurePacket:
    protocol_version: str
    selected_methods: list
    message_id: str
    sender_id: str
    receiver_id: str
    timestamp: str
    iv: str
    encrypted_session_keys: str
    ciphertext: str
    message_hash: str
    hmac_value: str
    signature: str

    def to_dict(self):
        return asdict(self)


def generate_rsa_key_pair(key_size=3072):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    return private_pem, public_pem


def public_key_fingerprint(public_key_pem):
    return hashlib.sha256(public_key_pem).hexdigest()


def sha256_hash(data: bytes):
    return hashlib.sha256(data).hexdigest()


def generate_session_keys():
    aes_key = os.urandom(32)
    hmac_key = os.urandom(32)
    iv = os.urandom(16)
    return aes_key, hmac_key, iv


def aes_encrypt(plaintext, aes_key, iv):
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()

    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    encryptor = cipher.encryptor()

    return encryptor.update(padded) + encryptor.finalize()


def aes_decrypt(ciphertext, aes_key, iv):
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    decryptor = cipher.decryptor()

    padded = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()

    return plaintext.decode("utf-8")


def rsa_encrypt_session_keys(receiver_public_pem, aes_key, hmac_key):
    public_key = serialization.load_pem_public_key(receiver_public_pem)
    session_blob = aes_key + hmac_key

    return public_key.encrypt(
        session_blob,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def rsa_decrypt_session_keys(receiver_private_pem, encrypted_session_keys):
    private_key = serialization.load_pem_private_key(receiver_private_pem, password=None)

    session_blob = private_key.decrypt(
        encrypted_session_keys,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    aes_key = session_blob[:32]
    hmac_key = session_blob[32:64]
    return aes_key, hmac_key


def build_hmac_input(message_id, sender_id, receiver_id, timestamp, iv, ciphertext):
    return "|".join([
        message_id,
        sender_id,
        receiver_id,
        timestamp,
        base64.b64encode(iv).decode(),
        base64.b64encode(ciphertext).decode()
    ]).encode("utf-8")


def compute_hmac(hmac_key, message_id, sender_id, receiver_id, timestamp, iv, ciphertext):
    data = build_hmac_input(message_id, sender_id, receiver_id, timestamp, iv, ciphertext)
    return hmac.new(hmac_key, data, hashlib.sha256).digest()


def build_signature_input(packet_without_signature):
    return json.dumps(packet_without_signature, sort_keys=True).encode("utf-8")


def sign_data(sender_private_pem, data):
    private_key = serialization.load_pem_private_key(sender_private_pem, password=None)

    return private_key.sign(
        data,
        asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )


def verify_signature(sender_public_pem, data, signature):
    public_key = serialization.load_pem_public_key(sender_public_pem)

    try:
        public_key.verify(
            signature,
            data,
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False


def validate_timestamp(timestamp, max_seconds=300):
    packet_time = datetime.fromisoformat(timestamp)
    now = datetime.now(timezone.utc)

    if packet_time.tzinfo is None:
        packet_time = packet_time.replace(tzinfo=timezone.utc)

    difference = abs(now - packet_time)

    if difference > timedelta(seconds=max_seconds):
        raise ValueError("Timestamp suresi gecti. Mesaj cok eski veya gecersiz.")


def create_secure_packet(
    sender_id,
    receiver_id,
    plaintext,
    sender_private_key,
    receiver_public_key,
    selected_methods,
    expected_fingerprint=None
):
    if expected_fingerprint:
        current_fingerprint = public_key_fingerprint(receiver_public_key)

        if current_fingerprint != expected_fingerprint:
            raise ValueError("MITM suphesi: Public key fingerprint uyusmuyor.")

    protocol_version = "1.0"
    message_id = str(uuid.uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()

    aes_key, hmac_key, iv = generate_session_keys()
    ciphertext = aes_encrypt(plaintext, aes_key, iv)

    message_hash = ""
    hmac_value = ""
    signature = ""

    encrypted_session_keys = rsa_encrypt_session_keys(receiver_public_key, aes_key, hmac_key)

    if "SHA-256 Hash" in selected_methods:
        message_hash = sha256_hash(ciphertext)

    if "HMAC-SHA256" in selected_methods:
        hmac_raw = compute_hmac(
            hmac_key,
            message_id,
            sender_id,
            receiver_id,
            timestamp,
            iv,
            ciphertext
        )
        hmac_value = base64.b64encode(hmac_raw).decode()

    packet_dict = {
        "protocol_version": protocol_version,
        "selected_methods": selected_methods,
        "message_id": message_id,
        "sender_id": sender_id,
        "receiver_id": receiver_id,
        "timestamp": timestamp,
        "iv": base64.b64encode(iv).decode(),
        "encrypted_session_keys": base64.b64encode(encrypted_session_keys).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "message_hash": message_hash,
        "hmac_value": hmac_value
    }

    if "Dijital Imza" in selected_methods or "Dijital İmza" in selected_methods:
        sign_input = build_signature_input(packet_dict)
        signature_raw = sign_data(sender_private_key, sign_input)
        signature = base64.b64encode(signature_raw).decode()

    return SecurePacket(
        protocol_version=protocol_version,
        selected_methods=selected_methods,
        message_id=message_id,
        sender_id=sender_id,
        receiver_id=receiver_id,
        timestamp=timestamp,
        iv=packet_dict["iv"],
        encrypted_session_keys=packet_dict["encrypted_session_keys"],
        ciphertext=packet_dict["ciphertext"],
        message_hash=message_hash,
        hmac_value=hmac_value,
        signature=signature
    )


def receive_secure_packet(
    packet,
    receiver_private_key,
    sender_public_key,
    expected_receiver_id,
    seen_ids,
    max_clock_skew=300
):
    if isinstance(packet, dict):
        packet = SecurePacket(**packet)

    if packet.receiver_id != expected_receiver_id:
        raise ValueError("Alici kimligi hatali. Bu mesaj beklenen aliciya ait degil.")

    validate_timestamp(packet.timestamp, max_clock_skew)

    if packet.message_id in seen_ids:
        raise ValueError("Replay attack tespit edildi. Bu mesaj daha once alinmis.")

    iv = base64.b64decode(packet.iv)
    encrypted_session_keys = base64.b64decode(packet.encrypted_session_keys)
    ciphertext = base64.b64decode(packet.ciphertext)

    check_dict = packet.to_dict()
    signature_value = check_dict.pop("signature")

    if "Dijital Imza" in packet.selected_methods or "Dijital İmza" in packet.selected_methods:
        sign_input = build_signature_input(check_dict)
        signature_raw = base64.b64decode(signature_value)

        if not verify_signature(sender_public_key, sign_input, signature_raw):
            raise ValueError("Dijital imza dogrulanamadi. Gonderici kimligi guvenilir degil.")

    if "SHA-256 Hash" in packet.selected_methods:
        calculated_hash = sha256_hash(ciphertext)

        if calculated_hash != packet.message_hash:
            raise ValueError("Hash dogrulamasi basarisiz. Mesaj degistirilmis olabilir.")

    aes_key, hmac_key = rsa_decrypt_session_keys(receiver_private_key, encrypted_session_keys)

    if "HMAC-SHA256" in packet.selected_methods:
        calculated_hmac = compute_hmac(
            hmac_key,
            packet.message_id,
            packet.sender_id,
            packet.receiver_id,
            packet.timestamp,
            iv,
            ciphertext
        )

        incoming_hmac = base64.b64decode(packet.hmac_value)

        if not hmac.compare_digest(calculated_hmac, incoming_hmac):
            raise ValueError("HMAC dogrulamasi basarisiz. Mesaj butunlugu bozulmus.")

    plaintext = aes_decrypt(ciphertext, aes_key, iv)
    seen_ids.add(packet.message_id)

    return plaintext
