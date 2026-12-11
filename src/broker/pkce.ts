/**
 * RFC 7636 PKCE (Proof Key for Code Exchange), S256 only.
 *
 * - code_verifier: 43-128 characters of [A-Z a-z 0-9 - . _ ~], generated from
 *   32+ bytes of CSPRNG output (base64url, 256 bits of entropy by default).
 * - code_challenge = BASE64URL(SHA256(ASCII(code_verifier))).
 * The "plain" method is deliberately not supported (it offers no protection
 * against an intercepted authorization request).
 */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const PKCE_METHOD = "S256";
const VERIFIER_PATTERN = /^[A-Za-z0-9\-._~]{43,128}$/;
const CHALLENGE_PATTERN = /^[A-Za-z0-9\-_]{43}$/;

export class PkceError extends Error {
  override readonly name = "PkceError";
}

/** A fresh code_verifier. `bytes` of randomness (32-96) -> 43-128 base64url characters. */
export function generateCodeVerifier(bytes = 32): string {
  if (!Number.isInteger(bytes) || bytes < 32 || bytes > 96) throw new PkceError("code_verifier entropy must be 32-96 bytes");
  return randomBytes(bytes).toString("base64url");
}

export function isValidCodeVerifier(verifier: string): boolean {
  return VERIFIER_PATTERN.test(verifier);
}

/** S256 code_challenge of a verifier. Throws PkceError for a malformed verifier. */
export function computeCodeChallenge(verifier: string): string {
  if (!isValidCodeVerifier(verifier)) throw new PkceError("code_verifier must be 43-128 characters of [A-Za-z0-9-._~] (RFC 7636 4.1)");
  return createHash("sha256").update(verifier, "ascii").digest("base64url");
}

/** Constant-time check that `challenge` is the S256 challenge of `verifier`. Never throws. */
export function verifyCodeChallenge(verifier: string, challenge: string, method: string = PKCE_METHOD): boolean {
  if (method !== PKCE_METHOD || !isValidCodeVerifier(verifier) || !CHALLENGE_PATTERN.test(challenge)) return false;
  const expected = Buffer.from(computeCodeChallenge(verifier), "ascii");
  const actual = Buffer.from(challenge, "ascii");
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export interface PkcePair {
  readonly codeVerifier: string;
  readonly codeChallenge: string;
  readonly codeChallengeMethod: typeof PKCE_METHOD;
}

export function createPkcePair(bytes = 32): PkcePair {
  const codeVerifier = generateCodeVerifier(bytes);
  return { codeVerifier, codeChallenge: computeCodeChallenge(codeVerifier), codeChallengeMethod: PKCE_METHOD };
}
