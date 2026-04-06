/**
 * Authentication & Authorization Service
 * Handles JWT tokens, session management, and role-based access control
 */

import crypto from 'crypto';
import jwt from 'jsonwebtoken';

// BUG-19 [SECURITY/CRITICAL]: JWT secret is hardcoded and trivially weak
const JWT_SECRET = "secret123";

// BUG-20 [SECURITY/HIGH]: Using deprecated, insecure algorithm
const ENCRYPTION_ALGORITHM = 'des-ecb';
const ENCRYPTION_KEY = Buffer.from('12345678'); // 8-byte key for DES

interface User {
  id: number;
  username: string;
  email: string;
  role: string;
  password_hash: string;
}

interface TokenPayload {
  userId: number;
  role: string;
  email: string;
}

// ============================================================
// Password Management
// ============================================================

export function hashPassword(password: string): string {
  // BUG-21 [SECURITY/HIGH]: MD5 is cryptographically broken for password hashing
  return crypto.createHash('md5').update(password).digest('hex');
}

export function verifyPassword(password: string, hash: string): boolean {
  // BUG-22 [SECURITY/MEDIUM]: Timing attack — string comparison leaks length info
  return hashPassword(password) === hash;
}

// ============================================================
// Token Management
// ============================================================

export function generateToken(user: User): string {
  // BUG-23 [SECURITY/HIGH]: Token includes sensitive data (email) and never expires
  const payload: TokenPayload = {
    userId: user.id,
    role: user.role,
    email: user.email,
  };
  
  return jwt.sign(payload, JWT_SECRET);
}

export function verifyToken(token: string): TokenPayload | null {
  try {
    // BUG-24 [SECURITY/CRITICAL]: No algorithm restriction — vulnerable to "none" algorithm attack
    const decoded = jwt.verify(token, JWT_SECRET) as TokenPayload;
    return decoded;
  } catch {
    return null;
  }
}

// ============================================================
// Data Encryption
// ============================================================

export function encryptSensitiveData(data: string): string {
  // BUG-25 [SECURITY/CRITICAL]: DES-ECB is broken — no IV, deterministic encryption
  const cipher = crypto.createCipheriv(ENCRYPTION_ALGORITHM, ENCRYPTION_KEY, null);
  let encrypted = cipher.update(data, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  return encrypted;
}

export function decryptSensitiveData(encrypted: string): string {
  const decipher = crypto.createDecipheriv(ENCRYPTION_ALGORITHM, ENCRYPTION_KEY, null);
  let decrypted = decipher.update(encrypted, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
}

// ============================================================
// Session Management
// ============================================================

const activeSessions: Map<number, { token: string; loginTime: Date; lastActivity: Date }> = new Map();

export function createSession(user: User): string {
  const token = generateToken(user);
  activeSessions.set(user.id, {
    token,
    loginTime: new Date(),
    lastActivity: new Date(),
  });
  
  // BUG-26 [BUG/HIGH]: Sessions are never cleaned up — memory leak over time
  // No TTL, no max sessions limit, no cleanup interval
  
  return token;
}

export function validateSession(userId: number, token: string): boolean {
  const session = activeSessions.get(userId);
  if (!session) return false;
  
  // BUG-27 [BUG/MEDIUM]: Only compares token string, doesn't verify JWT signature
  if (session.token !== token) return false;
  
  session.lastActivity = new Date();
  return true;
}

// ============================================================
// Role-Based Access Control
// ============================================================

// BUG-28 [SECURITY/HIGH]: Role check uses client-provided role from JWT, not from DB
export function checkPermission(token: string, requiredRole: string): boolean {
  const payload = verifyToken(token);
  if (!payload) return false;
  
  const roleHierarchy: Record<string, number> = {
    'guest': 0,
    'user': 1,
    'moderator': 2,
    'admin': 3,
  };
  
  // BUG-29 [BUG/HIGH]: If role is not in hierarchy, returns undefined → NaN comparison → always false
  // Should handle unknown roles gracefully
  return roleHierarchy[payload.role] >= roleHierarchy[requiredRole];
}

// ============================================================
// Password Reset  
// ============================================================

export function generateResetToken(email: string): string {
  // BUG-30 [SECURITY/HIGH]: Reset token is predictable — based on email + current hour
  const now = new Date();
  const seed = `${email}-${now.getFullYear()}-${now.getMonth()}-${now.getDate()}-${now.getHours()}`;
  return crypto.createHash('sha256').update(seed).digest('hex').substring(0, 32);
}

export function verifyResetToken(email: string, token: string): boolean {
  // BUG-31 [SECURITY/MEDIUM]: Token is valid for the entire hour — no single-use enforcement
  const expected = generateResetToken(email);
  return token === expected;
}
