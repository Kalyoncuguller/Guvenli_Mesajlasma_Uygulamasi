from datetime import datetime, timedelta, timezone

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


def _keys():
    sender_private, sender_public = generate_rsa_key_pair(key_size=2048)
    receiver_private, receiver_public = generate_rsa_key_pair(key_size=2048)
    return sender_private, sender_public, receiver_private, receiver_public


def _packet(keys, plaintext="Merhaba Bob, bu mesaj guvenli sekilde gonderildi."):
    sender_private, _, _, receiver_public = keys
    return create_secure_packet(
        "alice",
        "bob",
        plaintext,
        sender_private,
        receiver_public,
        ALL_METHODS,
        expected_fingerprint=public_key_fingerprint(receiver_public),
    )


def _result(no, name, category, expected, passed, detail):
    return {
        "No": no,
        "Senaryo": name,
        "Tur": category,
        "Beklenen": expected,
        "Sonuc": "PASS" if passed else "FAIL",
        "Detay": detail,
    }


def _expect_success(no, name, category, expected, action, check=lambda value: True):
    try:
        value = action()
        passed = check(value)
        detail = "Beklenen basarili sonuc alindi." if passed else f"Beklenmeyen sonuc: {value}"
        return _result(no, name, category, expected, passed, detail)
    except Exception as exc:
        return _result(no, name, category, expected, False, f"Beklenmeyen hata: {exc}")


def _expect_error(no, name, category, expected, action, contains=None):
    try:
        action()
        return _result(no, name, category, expected, False, "Hata bekleniyordu ama islem basarili oldu.")
    except Exception as exc:
        message = str(exc)
        passed = contains is None or contains in message
        detail = f"Beklenen hata yakalandi: {message}" if passed else f"Farkli hata yakalandi: {message}"
        return _result(no, name, category, expected, passed, detail)


def run_security_scenarios():
    results = []

    def next_no():
        return len(results) + 1

    results.append(_expect_success(
        next_no(),
        "AES sifreleme ve cozme",
        "Normal Test",
        "Sifrelenen mesaj dogru anahtarla cozulmeli.",
        lambda: _aes_roundtrip(),
        lambda value: value is True,
    ))

    results.append(_expect_success(
        next_no(),
        "RSA oturum anahtari aktarimi",
        "Normal Test",
        "AES ve HMAC anahtarlari RSA ile dogru aktarilmali.",
        lambda: _rsa_roundtrip(),
        lambda value: value is True,
    ))

    keys = _keys()
    sender_private, sender_public, receiver_private, receiver_public = keys

    results.append(_expect_success(
        next_no(),
        "Guvenli mesaj gonderme/alma",
        "Normal Test",
        "Paket dogrulanip orijinal mesaj cozulmeli.",
        lambda: receive_secure_packet(_packet(keys), receiver_private, sender_public, "bob", set()),
        lambda value: value == "Merhaba Bob, bu mesaj guvenli sekilde gonderildi.",
    ))

    results.append(_expect_error(
        next_no(),
        "MITM fingerprint uyusmazligi",
        "Saldiri Testi",
        "Yanlis public key reddedilmeli.",
        lambda: _mitm_attack(sender_private, receiver_public),
        "MITM",
    ))

    results.append(_expect_error(
        next_no(),
        "Alici kimligi degistirme",
        "Saldiri Testi",
        "receiver_id degisirse paket reddedilmeli.",
        lambda: _receiver_id_attack(keys),
        "Alici kimligi",
    ))

    results.append(_expect_error(
        next_no(),
        "Replay attack",
        "Saldiri Testi",
        "Ayni message_id ikinci kez kabul edilmemeli.",
        lambda: _replay_attack(keys),
        "Replay attack",
    ))

    results.append(_expect_error(
        next_no(),
        "Eski timestamp",
        "Hata Testi",
        "Suresi dolmus mesaj reddedilmeli.",
        lambda: _old_timestamp_attack(keys),
        "Timestamp",
    ))

    results.append(_expect_error(
        next_no(),
        "Ciphertext degistirme",
        "Saldiri Testi",
        "Sifreli metin degisirse dogrulama basarisiz olmali.",
        lambda: _ciphertext_attack(keys),
    ))

    results.append(_expect_error(
        next_no(),
        "Dijital imza bozma",
        "Saldiri Testi",
        "Imza degisirse paket reddedilmeli.",
        lambda: _signature_attack(keys),
        "Dijital imza",
    ))

    results.append(_expect_error(
        next_no(),
        "HMAC bozma",
        "Saldiri Testi",
        "HMAC degeri degisirse paket reddedilmeli.",
        lambda: _hmac_attack(keys),
        "HMAC",
    ))

    results.append(_expect_error(
        next_no(),
        "Hash bozma",
        "Saldiri Testi",
        "Hash degeri degisirse paket reddedilmeli.",
        lambda: _hash_attack(keys),
        "Hash",
    ))

    results.append(_expect_error(
        next_no(),
        "Yanlis gonderici public key",
        "Saldiri Testi",
        "Mesaj farkli public key ile dogrulanamamali.",
        lambda: _wrong_sender_key_attack(keys),
        "Dijital imza",
    ))

    return results


def _aes_roundtrip():
    aes_key, _, iv = generate_session_keys()
    plaintext = "AES gizlilik testi"
    ciphertext = aes_encrypt(plaintext, aes_key, iv)
    return ciphertext != plaintext.encode("utf-8") and aes_decrypt(ciphertext, aes_key, iv) == plaintext


def _rsa_roundtrip():
    _, _, receiver_private, receiver_public = _keys()
    aes_key, hmac_key, _ = generate_session_keys()
    encrypted_keys = rsa_encrypt_session_keys(receiver_public, aes_key, hmac_key)
    decrypted_aes_key, decrypted_hmac_key = rsa_decrypt_session_keys(receiver_private, encrypted_keys)
    return decrypted_aes_key == aes_key and decrypted_hmac_key == hmac_key


def _mitm_attack(sender_private, receiver_public):
    _, fake_public = generate_rsa_key_pair(key_size=2048)
    return create_secure_packet(
        "alice",
        "bob",
        "MITM testi",
        sender_private,
        fake_public,
        ALL_METHODS,
        expected_fingerprint=public_key_fingerprint(receiver_public),
    )


def _receiver_id_attack(keys):
    _, sender_public, receiver_private, _ = keys
    attacked_packet = _packet(keys).to_dict()
    attacked_packet["receiver_id"] = "mallory"
    return receive_secure_packet(attacked_packet, receiver_private, sender_public, "bob", set())


def _replay_attack(keys):
    _, sender_public, receiver_private, _ = keys
    packet = _packet(keys)
    seen_ids = set()
    receive_secure_packet(packet, receiver_private, sender_public, "bob", seen_ids)
    return receive_secure_packet(packet, receiver_private, sender_public, "bob", seen_ids)


def _old_timestamp_attack(keys):
    _, sender_public, receiver_private, _ = keys
    attacked_packet = _packet(keys).to_dict()
    attacked_packet["timestamp"] = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    return receive_secure_packet(attacked_packet, receiver_private, sender_public, "bob", set())


def _ciphertext_attack(keys):
    _, sender_public, receiver_private, _ = keys
    attacked_packet = _packet(keys).to_dict()
    attacked_packet["ciphertext"] = attacked_packet["ciphertext"][:-5] + "AAAAA"
    return receive_secure_packet(attacked_packet, receiver_private, sender_public, "bob", set())


def _signature_attack(keys):
    _, sender_public, receiver_private, _ = keys
    attacked_packet = _packet(keys).to_dict()
    attacked_packet["signature"] = attacked_packet["signature"][:-8] + "ABCDEFGH"
    return receive_secure_packet(attacked_packet, receiver_private, sender_public, "bob", set())


def _hmac_attack(keys):
    sender_private, sender_public, receiver_private, receiver_public = keys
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
    return receive_secure_packet(attacked_packet, receiver_private, sender_public, "bob", set())


def _hash_attack(keys):
    sender_private, sender_public, receiver_private, receiver_public = keys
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
    return receive_secure_packet(attacked_packet, receiver_private, sender_public, "bob", set())


def _wrong_sender_key_attack(keys):
    _, _, receiver_private, _ = keys
    _, wrong_sender_public = generate_rsa_key_pair(key_size=2048)
    return receive_secure_packet(_packet(keys), receiver_private, wrong_sender_public, "bob", set())
