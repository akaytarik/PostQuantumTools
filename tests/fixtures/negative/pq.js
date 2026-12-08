import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
const key = await crypto.subtle.generateKey({ name: 'ML-KEM-768' }, true, ['encapsulateKey']);
const digest = await crypto.subtle.digest('SHA-256', data);
