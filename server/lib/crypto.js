const crypto = require('node:crypto');
const { promisify } = require('node:util');

const scrypt = promisify(crypto.scrypt);

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return `scrypt$${salt.toString('hex')}$${Buffer.from(key).toString('hex')}`;
}

async function verifyPassword(password, encoded) {
  try {
    const [algorithm, saltHex, hashHex] = String(encoded).split('$');
    if (algorithm !== 'scrypt' || !saltHex || !hashHex) return false;
    const expected = Buffer.from(hashHex, 'hex');
    const actual = Buffer.from(await scrypt(password, Buffer.from(saltHex, 'hex'), expected.length, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }));
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

function encryptionKey(env) {
  const configured = env.APP_ENCRYPTION_KEY;
  if (configured) {
    const asHex = /^[a-f0-9]{64}$/i.test(configured) ? Buffer.from(configured, 'hex') : null;
    const asBase64 = Buffer.from(configured, 'base64');
    if (asHex?.length === 32) return asHex;
    if (asBase64.length === 32) return asBase64;
    throw new Error('APP_ENCRYPTION_KEY must be a 32-byte hex or base64 value.');
  }
  if (env.NODE_ENV === 'production') throw new Error('APP_ENCRYPTION_KEY is required in production.');
  const secret = env.SESSION_SECRET || 'local-development-only-key';
  return crypto.createHash('sha256').update(secret).digest();
}

function encryptJson(value, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1.${iv.toString('base64url')}.${tag.toString('base64url')}.${ciphertext.toString('base64url')}`;
}

function decryptJson(value, key) {
  if (!value) return null;
  const [version, ivEncoded, tagEncoded, ciphertextEncoded] = String(value).split('.');
  if (version !== 'v1' || !ivEncoded || !tagEncoded || !ciphertextEncoded) throw new Error('Encrypted value has an unsupported format.');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivEncoded, 'base64url'));
  decipher.setAuthTag(Buffer.from(tagEncoded, 'base64url'));
  const plaintext = Buffer.concat([decipher.update(Buffer.from(ciphertextEncoded, 'base64url')), decipher.final()]);
  return JSON.parse(plaintext.toString('utf8'));
}

module.exports = { hashPassword, verifyPassword, encryptionKey, encryptJson, decryptJson };
