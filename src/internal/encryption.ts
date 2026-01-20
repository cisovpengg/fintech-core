/**
 * Core Encryption Module - HUMAN WRITTEN
 *
 * This module handles all cryptographic operations for the fintech platform.
 * It is maintained exclusively by the security team and undergoes regular
 * third-party security audits.
 *
 * SECURITY NOTICE: This file is in a restricted zone. AI-assisted modifications
 * are not permitted without explicit security team approval.
 *
 * Last Security Audit: 2024-01-15
 * Audit Firm: SecureCode Auditors LLC
 * Certification: SOC2 Type II, PCI-DSS Level 1
 */

import * as crypto from 'crypto';

// AES-256-GCM configuration
const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 16;
const AUTH_TAG_LENGTH = 16;
const SALT_LENGTH = 32;
const KEY_LENGTH = 32;
const ITERATIONS = 100000;

export interface EncryptedData {
  ciphertext: string;
  iv: string;
  authTag: string;
  salt: string;
}

/**
 * Derives an encryption key from a password using PBKDF2.
 * Uses SHA-512 with high iteration count for brute-force resistance.
 */
function deriveKey(password: string, salt: Buffer): Buffer {
  return crypto.pbkdf2Sync(password, salt, ITERATIONS, KEY_LENGTH, 'sha512');
}

/**
 * Encrypts sensitive data using AES-256-GCM.
 * Returns the encrypted payload with IV, auth tag, and salt for decryption.
 *
 * @param plaintext - The data to encrypt
 * @param masterKey - The encryption key or password
 * @returns EncryptedData object with all components needed for decryption
 */
export function encrypt(plaintext: string, masterKey: string): EncryptedData {
  const salt = crypto.randomBytes(SALT_LENGTH);
  const key = deriveKey(masterKey, salt);
  const iv = crypto.randomBytes(IV_LENGTH);

  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);

  let ciphertext = cipher.update(plaintext, 'utf8', 'base64');
  ciphertext += cipher.final('base64');

  const authTag = cipher.getAuthTag();

  return {
    ciphertext,
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    salt: salt.toString('base64')
  };
}

/**
 * Decrypts data that was encrypted with the encrypt() function.
 * Verifies the authentication tag to ensure data integrity.
 *
 * @param encryptedData - The encrypted payload from encrypt()
 * @param masterKey - The same key used for encryption
 * @returns The original plaintext
 * @throws Error if decryption fails or data has been tampered with
 */
export function decrypt(encryptedData: EncryptedData, masterKey: string): string {
  const salt = Buffer.from(encryptedData.salt, 'base64');
  const key = deriveKey(masterKey, salt);
  const iv = Buffer.from(encryptedData.iv, 'base64');
  const authTag = Buffer.from(encryptedData.authTag, 'base64');

  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);

  let plaintext = decipher.update(encryptedData.ciphertext, 'base64', 'utf8');
  plaintext += decipher.final('utf8');

  return plaintext;
}

/**
 * Generates a cryptographically secure random token.
 * Used for API keys, session tokens, and other security-sensitive identifiers.
 */
export function generateSecureToken(length: number = 32): string {
  return crypto.randomBytes(length).toString('hex');
}

/**
 * Computes a secure hash of sensitive data using SHA-256.
 * Used for comparing sensitive values without storing the original.
 */
export function hashSecure(data: string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Compares two strings in constant time to prevent timing attacks.
 */
export function secureCompare(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}
