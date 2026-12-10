package wallet

import (
	"github.com/ethereum/go-ethereum/crypto"
)

func Sign(hash []byte) ([]byte, error) {
	key, err := crypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	var sig [65]byte
	out, err := crypto.Sign(hash, key)
	copy(sig[:], out)
	return out, err
}
