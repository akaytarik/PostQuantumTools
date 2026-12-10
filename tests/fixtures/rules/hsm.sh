#!/bin/sh
# Provision signing keys on the HSM
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --keypairgen --key-type rsa:2048 --label signing
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --keypairgen --key-type EC:secp384r1 --label ecdsa
