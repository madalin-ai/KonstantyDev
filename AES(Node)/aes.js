import crypto from 'node:crypto';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const KEY_LENGTH = 32;
const SALT_LENGTH = 16;
const PBKDF2_ITERATIONS = 100000;
const PBKDF2_DIGEST = 'sha256';

/**
 * Derive a 32-byte key from a password using PBKDF2.
 * @param {string} password - Raw password
 * @param {Buffer} [salt] - Optional salt (generated if omitted)
 * @returns {{ key: Buffer, salt: Buffer }}
 */
export function deriveKey(password, salt = crypto.randomBytes(SALT_LENGTH)) {
  const key = crypto.pbkdf2Sync(
    password,
    salt,
    PBKDF2_ITERATIONS,
    KEY_LENGTH,
    PBKDF2_DIGEST
  );
  return { key, salt };
}

/**
 * Encode (encrypt) plaintext with AES-256-GCM.
 * @param {string} plaintext - Data to encrypt
 * @param {Buffer|string} keyOrPassword - 32-byte key Buffer, or password string (use with usePassword=true)
 * @param {Object} [options]
 * @param {boolean} [options.usePassword=false] - If true, keyOrPassword is a password; key is derived via PBKDF2
 * @param {string} [options.inputEncoding='utf8']
 * @param {string} [options.outputEncoding='base64']
 * @returns {string} Encrypted string (IV + authTag + ciphertext, encoded)
 */
export function encode(plaintext, keyOrPassword, options = {}) {
  const {
    usePassword = false,
    inputEncoding = 'utf8',
    outputEncoding = 'base64',
  } = options;

  let key = keyOrPassword;
  let salt;

  if (usePassword && typeof keyOrPassword === 'string') {
    const derived = deriveKey(keyOrPassword);
    key = derived.key;
    salt = derived.salt;
  } else if (Buffer.isBuffer(keyOrPassword)) {
    key = keyOrPassword;
  } else if (typeof keyOrPassword === 'string') {
    // Assume base64-encoded key when not using password
    key = Buffer.from(keyOrPassword, 'base64');
  }

  if (!Buffer.isBuffer(key) || key.length !== KEY_LENGTH) {
    throw new Error(
      `Key must be a ${KEY_LENGTH}-byte Buffer (or base64 string). Use usePassword: true for password-based encryption.`
    );
  }

  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);

  const chunks = [
    cipher.update(plaintext, inputEncoding),
    cipher.final(),
  ];
  const ciphertext = Buffer.concat(chunks);
  const authTag = cipher.getAuthTag();

  const parts = salt ? [salt, iv, authTag, ciphertext] : [iv, authTag, ciphertext];
  return Buffer.concat(parts).toString(outputEncoding);
}

/**
 * Decode (decrypt) ciphertext encrypted with encode().
 * @param {string} encrypted - Output from encode()
 * @param {Buffer|string} keyOrPassword - Same key or password used for encoding
 * @param {Object} [options]
 * @param {boolean} [options.usePassword=false] - If true, keyOrPassword is password; salt is read from payload
 * @param {string} [options.inputEncoding='base64']
 * @param {string} [options.outputEncoding='utf8']
 * @returns {string} Decrypted plaintext
 */
export function decode(encrypted, keyOrPassword, options = {}) {
  const {
    usePassword = false,
    inputEncoding = 'base64',
    outputEncoding = 'utf8',
  } = options;

  const data = Buffer.from(encrypted, inputEncoding);

  let key = keyOrPassword;
  let offset = 0;

  if (usePassword && typeof keyOrPassword === 'string') {
    const salt = data.subarray(0, SALT_LENGTH);
    offset = SALT_LENGTH;
    const derived = deriveKey(keyOrPassword, salt);
    key = derived.key;
  } else if (Buffer.isBuffer(keyOrPassword)) {
    key = keyOrPassword;
  } else if (typeof keyOrPassword === 'string') {
    key = Buffer.from(keyOrPassword, 'base64');
  }

  if (!Buffer.isBuffer(key) || key.length !== KEY_LENGTH) {
    throw new Error(
      `Key must be a ${KEY_LENGTH}-byte Buffer (or base64 string). Use usePassword: true for password-based decryption.`
    );
  }

  const iv = data.subarray(offset, offset + IV_LENGTH);
  offset += IV_LENGTH;
  const authTag = data.subarray(offset, offset + AUTH_TAG_LENGTH);
  offset += AUTH_TAG_LENGTH;
  const ciphertext = data.subarray(offset);

  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);

  return (
    decipher.update(ciphertext, undefined, outputEncoding) +
    decipher.final(outputEncoding)
  );
}

/**
 * Generate a random 32-byte key suitable for AES-256.
 * @param {string} [encoding='base64'] - Output encoding for the key
 * @returns {string|Buffer} Key as string if encoding given, else Buffer
 */
export function generateKey(encoding = 'base64') {
  const key = crypto.randomBytes(KEY_LENGTH);
  return encoding ? key.toString(encoding) : key;
}
