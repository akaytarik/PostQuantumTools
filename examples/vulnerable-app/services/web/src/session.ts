import crypto from "node:crypto";
import jwt from "jsonwebtoken";

// ECDH session establishment with the mobile client.
export function handshake(peerKey: Buffer): Buffer {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  return ecdh.computeSecret(peerKey);
}

export function issueToken(userId: string, privateKey: string): string {
  return jwt.sign({ sub: userId }, privateKey, { algorithm: "RS256" });
}

export function etag(body: string): string {
  return crypto.createHash("md5").update(body).digest("hex");
}

export const tlsOptions = { minVersion: "TLSv1" as const };
