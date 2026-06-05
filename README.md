# Secure Messaging Homework Application

This project is a Streamlit-based secure messaging simulation developed for a Data Security course. It demonstrates how confidentiality, integrity, authentication, key exchange, replay attack prevention, timestamp validation, and MITM awareness can be applied to a message sent between two users.

The app does not run a real network service. Instead, it simulates the secure message lifecycle in one interface: key generation, secure packet creation, packet verification, decryption, and attack scenario testing.

## Features

- RSA key pair generation
- Receiver public key fingerprint check for MITM awareness
- Random AES and HMAC session keys for every message
- AES-256-CBC message encryption
- RSA-OAEP-SHA256 session key exchange
- SHA-256 ciphertext hash validation
- HMAC-SHA256 integrity verification
- RSA-PSS digital signature creation and verification
- Timestamp validation for stale packet rejection
- `message_id` tracking for replay attack detection
- Streamlit interface for secure packet creation, verification, and attack testing
- Pytest-based automated security tests

## Project Structure

```text
.
├── source_code/
│   ├── app.py
│   ├── crypto_core.py
│   ├── scenario_runner.py
│   ├── algorithm_flow.py
│   ├── algorithm_flow.js
│   ├── algorithm_and_architecture_design.md
│   ├── pseudocode.txt
│   ├── requirements.txt
│   └── tests/
│       └── test_crypto_core.py
└── README.md
```

## Installation

Recommended Python version: Python 3.10 or newer.

```bash
cd secure-messaging-homework-application
cd source_code
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows activation command:

```bash
.venv\Scripts\activate
```

## Run the App

Run this command from the `source_code` directory:

```bash
streamlit run app.py
```

Streamlit will usually serve the app at one of these local addresses:

```text
http://localhost:8501
http://127.0.0.1:8501
```

## Run Tests

Run this command from the `source_code` directory:

```bash
python3 -m pytest
```

## Cryptographic Flow

### Sender Side

1. Generate RSA key pairs for sender and receiver.
2. Calculate the receiver public key fingerprint.
3. Compare the active receiver public key fingerprint with the expected fingerprint.
4. Create a unique `message_id` and `timestamp`.
5. Generate random AES key, HMAC key, and IV.
6. Encrypt the message with AES-256-CBC.
7. Calculate the SHA-256 hash of the ciphertext.
8. Calculate HMAC-SHA256 over the message context.
9. Encrypt AES and HMAC session keys with RSA-OAEP.
10. Sign packet fields with RSA-PSS.
11. Create the `SecurePacket`.

### Receiver Side

1. Check whether `receiver_id` matches the expected receiver.
2. Validate the timestamp against the allowed clock skew.
3. Reject the packet if its `message_id` was already processed.
4. Verify the sender digital signature.
5. Recalculate and compare the SHA-256 ciphertext hash.
6. Decrypt AES and HMAC session keys with RSA-OAEP.
7. Recalculate and verify HMAC-SHA256.
8. Decrypt the ciphertext with AES-256-CBC.
9. Store the `message_id` after successful processing.

## Secure Packet Format

Packets are represented by the `SecurePacket` data structure in `source_code/crypto_core.py`.

```text
protocol_version
selected_methods
message_id
sender_id
receiver_id
timestamp
iv
encrypted_session_keys
ciphertext
message_hash
hmac_value
signature
```

## Attack and Error Scenarios

The Streamlit interface and automated tests demonstrate these scenarios:

| Scenario | Expected behavior |
| --- | --- |
| Ciphertext tampering | Hash, HMAC, or signature verification fails |
| Receiver identity tampering | Packet is rejected because it is not addressed to the expected receiver |
| Replay attack | The same `message_id` is rejected on second use |
| MITM fingerprint mismatch | Packet creation fails when a fake public key is detected |
| Old timestamp | Expired packet is rejected |
| Signature tampering | Sender authentication fails |
| HMAC tampering | Message integrity verification fails |
| Hash tampering | Ciphertext hash validation fails |
| Wrong sender public key | Digital signature verification fails |

## GitHub Notes

Suggested repository name: `secure-messaging-homework-application`.

Only the application source code and project README are intended for the public repository. Reports, presentations, screenshots, demo videos, and group/task distribution files are kept out of Git with `.gitignore`.

## Security Notes

This is an educational demonstration, not a production-ready messaging system.

- AES-CBC requires correct padding, IV management, and integrity protection.
- This project uses HMAC and digital signatures for integrity; modern AEAD algorithms should also be considered in production systems.
- Private keys should be stored in secure key vaults in production.
- Replay tracking should be persistent and user-specific in a real system.
- Timestamp validation depends on reliable clock synchronization.
- Public key fingerprints should be verified through a trusted channel.
- Real networking, user management, session management, and persistent storage are outside the project scope.
