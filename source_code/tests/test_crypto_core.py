from datetime import datetime, timedelta, timezone

import pytest

from crypto_core import (
    aes_decrypt,
    aes_encrypt,
    create_secure_packet,
    generate_rsa_key_pair,
    generate_session_keys,
    public_key_fingerprint,
    receive_secure_packet,
    rsa_decrypt_session_keys,
    rsa_encrypt_session_keys,
)


ALL_METHODS = [
    "AES-256-CBC Sifreleme",
    "RSA-OAEP Anahtar Aktarimi",
    "SHA-256 Hash",
    "HMAC-SHA256",
    "Dijital Imza",
    "Timestamp Kontrolu",
    "Replay Attack Kontrolu",
]


@pytest.fixture(scope="module")
def key_bundle():
    sender_private, sender_public = generate_rsa_key_pair(key_size=2048)
    receiver_private, receiver_public = generate_rsa_key_pair(key_size=2048)
    return sender_private, sender_public, receiver_private, receiver_public


@pytest.fixture()
def secure_packet(key_bundle):
    sender_private, _, _, receiver_public = key_bundle
    return create_secure_packet(
        sender_id="alice",
        receiver_id="bob",
        plaintext="Merhaba Bob, bu mesaj guvenli sekilde gonderildi.",
        sender_private_key=sender_private,
        receiver_public_key=receiver_public,
        selected_methods=ALL_METHODS,
        expected_fingerprint=public_key_fingerprint(receiver_public),
    )


def test_aes_encrypt_decrypt_roundtrip():
    aes_key, _, iv = generate_session_keys()
    plaintext = "AES gizlilik testi"

    ciphertext = aes_encrypt(plaintext, aes_key, iv)

    assert ciphertext != plaintext.encode("utf-8")
    assert aes_decrypt(ciphertext, aes_key, iv) == plaintext


def test_rsa_session_key_exchange_roundtrip(key_bundle):
    _, _, receiver_private, receiver_public = key_bundle
    aes_key, hmac_key, _ = generate_session_keys()

    encrypted_keys = rsa_encrypt_session_keys(receiver_public, aes_key, hmac_key)
    decrypted_aes_key, decrypted_hmac_key = rsa_decrypt_session_keys(receiver_private, encrypted_keys)

    assert decrypted_aes_key == aes_key
    assert decrypted_hmac_key == hmac_key


def test_secure_packet_can_be_received_successfully(key_bundle, secure_packet):
    _, sender_public, receiver_private, _ = key_bundle

    plaintext = receive_secure_packet(
        secure_packet,
        receiver_private,
        sender_public,
        expected_receiver_id="bob",
        seen_ids=set(),
    )

    assert plaintext == "Merhaba Bob, bu mesaj guvenli sekilde gonderildi."


def test_mitm_fingerprint_mismatch_is_rejected(key_bundle):
    sender_private, _, _, receiver_public = key_bundle
    _, fake_public = generate_rsa_key_pair(key_size=2048)

    with pytest.raises(ValueError, match="MITM"):
        create_secure_packet(
            sender_id="alice",
            receiver_id="bob",
            plaintext="MITM testi",
            sender_private_key=sender_private,
            receiver_public_key=fake_public,
            selected_methods=ALL_METHODS,
            expected_fingerprint=public_key_fingerprint(receiver_public),
        )


def test_receiver_identity_change_is_rejected(key_bundle, secure_packet):
    _, sender_public, receiver_private, _ = key_bundle
    attacked_packet = secure_packet.to_dict()
    attacked_packet["receiver_id"] = "mallory"

    with pytest.raises(ValueError, match="Alici kimligi"):
        receive_secure_packet(attacked_packet, receiver_private, sender_public, "bob", set())


def test_replay_attack_is_rejected(key_bundle, secure_packet):
    _, sender_public, receiver_private, _ = key_bundle
    seen_ids = set()

    receive_secure_packet(secure_packet, receiver_private, sender_public, "bob", seen_ids)

    with pytest.raises(ValueError, match="Replay attack"):
        receive_secure_packet(secure_packet, receiver_private, sender_public, "bob", seen_ids)


def test_old_timestamp_is_rejected(key_bundle, secure_packet):
    _, sender_public, receiver_private, _ = key_bundle
    attacked_packet = secure_packet.to_dict()
    attacked_packet["timestamp"] = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()

    with pytest.raises(ValueError, match="Timestamp"):
        receive_secure_packet(attacked_packet, receiver_private, sender_public, "bob", set())


def test_ciphertext_tampering_is_rejected(key_bundle, secure_packet):
    _, sender_public, receiver_private, _ = key_bundle
    attacked_packet = secure_packet.to_dict()
    attacked_packet["ciphertext"] = attacked_packet["ciphertext"][:-5] + "AAAAA"

    with pytest.raises(ValueError):
        receive_secure_packet(attacked_packet, receiver_private, sender_public, "bob", set())


def test_signature_tampering_is_rejected(key_bundle, secure_packet):
    _, sender_public, receiver_private, _ = key_bundle
    attacked_packet = secure_packet.to_dict()
    attacked_packet["signature"] = attacked_packet["signature"][:-8] + "ABCDEFGH"

    with pytest.raises(ValueError, match="Dijital imza"):
        receive_secure_packet(attacked_packet, receiver_private, sender_public, "bob", set())


def test_hmac_tampering_is_rejected_without_signature(key_bundle):
    sender_private, sender_public, receiver_private, receiver_public = key_bundle
    packet = create_secure_packet(
        "alice",
        "bob",
        "HMAC saldiri testi",
        sender_private,
        receiver_public,
        ["AES-256-CBC Sifreleme", "RSA-OAEP Anahtar Aktarimi", "HMAC-SHA256"],
    )
    attacked_packet = packet.to_dict()
    attacked_packet["hmac_value"] = attacked_packet["hmac_value"][:-4] + "AAAA"

    with pytest.raises(ValueError, match="HMAC"):
        receive_secure_packet(attacked_packet, receiver_private, sender_public, "bob", set())


def test_hash_tampering_is_rejected_without_signature(key_bundle):
    sender_private, sender_public, receiver_private, receiver_public = key_bundle
    packet = create_secure_packet(
        "alice",
        "bob",
        "Hash saldiri testi",
        sender_private,
        receiver_public,
        ["AES-256-CBC Sifreleme", "RSA-OAEP Anahtar Aktarimi", "SHA-256 Hash"],
    )
    attacked_packet = packet.to_dict()
    attacked_packet["message_hash"] = "0" * 64

    with pytest.raises(ValueError, match="Hash"):
        receive_secure_packet(attacked_packet, receiver_private, sender_public, "bob", set())


def test_wrong_sender_public_key_is_rejected(key_bundle, secure_packet):
    _, _, receiver_private, _ = key_bundle
    _, wrong_sender_public = generate_rsa_key_pair(key_size=2048)

    with pytest.raises(ValueError, match="Dijital imza"):
        receive_secure_packet(secure_packet, receiver_private, wrong_sender_public, "bob", set())
