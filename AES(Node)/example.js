import { encode, decode, generateKey } from './src/aes.js';

// --- 1. Using a raw key (32 bytes) ---
const key = generateKey(); // base64 string, or use generateKey(null) for Buffer
const plaintext = 'Hello, AES! Secret message.';

console.log('=== AES-256-GCM (raw key) ===');
console.log('Plaintext:', plaintext);
console.log('Key (base64):', key);

const encrypted = encode(plaintext, key);
console.log('Encrypted:', encrypted);

const decrypted = decode(encrypted, key);
console.log('Decrypted:', decrypted);
console.log('Match:', plaintext === decrypted);

// --- 2. Using a password (key derived with PBKDF2) ---
const password = 'my-secret-password';
console.log('\n=== AES-256-GCM (password) ===');
console.log('Password:', password);

const encryptedWithPassword = encode(plaintext, password, { usePassword: true });
console.log('Encrypted:', encryptedWithPassword);

const decryptedWithPassword = decode(encryptedWithPassword, password, {
  usePassword: true,
});
console.log('Decrypted:', decryptedWithPassword);
console.log('Match:', plaintext === decryptedWithPassword);
