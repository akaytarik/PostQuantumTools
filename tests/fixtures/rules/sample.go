package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/des"
	"github.com/golang-jwt/jwt/v5"
	_ "github.com/cloudflare/circl/kem/xwing"
)

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa.EncryptOAEP(nil, rand.Reader, &k.PublicKey, nil, nil)
	rsa.SignPSS(rand.Reader, k, 0, nil, nil)
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecdh.P256()
	ecdh.X25519()
	md5.Sum(nil)
	des.NewTripleDESCipher(nil)
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, MinVersion: tls.VersionTLS10}
	_ = &tls.Config{MaxVersion: tls.VersionTLS12}
	_ = jwt.SigningMethodRS256
	mlkem.GenerateKey768()
	_ = tls.X25519MLKEM768
}
