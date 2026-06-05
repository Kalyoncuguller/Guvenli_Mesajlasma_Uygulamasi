const crypto = require("crypto");

function generateRsaKeyPair() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

function fingerprintPublicKey(publicKeyPem) {
  return crypto.createHash("sha256").update(publicKeyPem).digest("hex");
}

function generateSessionKeys() {
  return {
    aesKey: crypto.randomBytes(32),
    macKey: crypto.randomBytes(32),
    iv: crypto.randomBytes(16),
  };
}

function aesEncrypt(plaintext, aesKey, iv) {
  const cipher = crypto.createCipheriv("aes-256-cbc", aesKey, iv);
  return Buffer.concat([cipher.update(Buffer.from(plaintext, "utf8")), cipher.final()]);
}

function aesDecrypt(ciphertext, aesKey, iv) {
  const decipher = crypto.createDecipheriv("aes-256-cbc", aesKey, iv);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
}

function computeHmac(macKey, senderId, receiverId, timestamp, iv, ciphertext) {
  const macInput = Buffer.from(
    [
      senderId,
      receiverId,
      timestamp,
      iv.toString("base64"),
      ciphertext.toString("base64"),
    ].join("|"),
    "utf8"
  );

  return crypto.createHmac("sha256", macKey).update(macInput).digest();
}

function encryptSessionKeys(receiverPublicKeyPem, aesKey, macKey) {
  const sessionBlob = Buffer.concat([aesKey, macKey]);

  return crypto.publicEncrypt(
    {
      key: receiverPublicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    sessionBlob
  );
}

function decryptSessionKeys(receiverPrivateKeyPem, encryptedSessionKeys) {
  const sessionBlob = crypto.privateDecrypt(
    {
      key: receiverPrivateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    encryptedSessionKeys
  );

  return {
    aesKey: sessionBlob.subarray(0, 32),
    macKey: sessionBlob.subarray(32, 64),
  };
}

function sendSecureMessage(senderId, receiverId, plaintext, receiverPublicKeyPem, expectedFingerprint) {
  const currentFingerprint = fingerprintPublicKey(receiverPublicKeyPem);

  if (expectedFingerprint && currentFingerprint !== expectedFingerprint) {
    throw new Error("Public key fingerprint mismatch. MITM suphelenildi.");
  }

  const { aesKey, macKey, iv } = generateSessionKeys();
  const timestamp = new Date().toISOString();
  const messageId = crypto.randomUUID();

  const ciphertext = aesEncrypt(plaintext, aesKey, iv);
  const hmac = computeHmac(macKey, senderId, receiverId, timestamp, iv, ciphertext);
  const encryptedSessionKeys = encryptSessionKeys(receiverPublicKeyPem, aesKey, macKey);

  return {
    messageId,
    senderId,
    receiverId,
    timestamp,
    iv: iv.toString("base64"),
    encryptedSessionKeys: encryptedSessionKeys.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    hmac: hmac.toString("base64"),
  };
}

function receiveSecureMessage(packet, receiverPrivateKeyPem) {
  const iv = Buffer.from(packet.iv, "base64");
  const encryptedSessionKeys = Buffer.from(packet.encryptedSessionKeys, "base64");
  const ciphertext = Buffer.from(packet.ciphertext, "base64");
  const incomingHmac = Buffer.from(packet.hmac, "base64");

  const { aesKey, macKey } = decryptSessionKeys(receiverPrivateKeyPem, encryptedSessionKeys);
  const calculatedHmac = computeHmac(
    macKey,
    packet.senderId,
    packet.receiverId,
    packet.timestamp,
    iv,
    ciphertext
  );

  if (
    incomingHmac.length !== calculatedHmac.length ||
    !crypto.timingSafeEqual(incomingHmac, calculatedHmac)
  ) {
    throw new Error("Mesaj butunlugu bozulmus. HMAC dogrulamasi basarisiz.");
  }

  return aesDecrypt(ciphertext, aesKey, iv);
}

module.exports = {
  generateRsaKeyPair,
  fingerprintPublicKey,
  sendSecureMessage,
  receiveSecureMessage,
};
