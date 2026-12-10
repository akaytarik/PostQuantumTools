import { secp256k1 } from '@noble/curves/secp256k1';
import { bls12_381 } from '@noble/curves/bls12-381';
import { ethers } from 'ethers';

export function check(message: string, signature: string): string {
  return ethers.verifyMessage(message, signature);
}

export const pub = secp256k1.getPublicKey(secp256k1.utils.randomPrivateKey());
export const bls = bls12_381.G1;
