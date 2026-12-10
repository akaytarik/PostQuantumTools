// Passkey registration options
import { generateRegistrationOptions } from "@simplewebauthn/server";

export const options = await generateRegistrationOptions({
  rpName: "Example",
  rpID: "example.com",
  userName: "alice",
  supportedAlgorithmIDs: [-7, -8, -257],
});

export const pubKeyCredParams = [
  { type: "public-key", alg: -7 },
  { type: "public-key", alg: -257 },
  { type: "public-key", alg: -49 },
];
