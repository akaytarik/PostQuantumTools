// One positive example per Go rule (see tests/rule_fixtures.rs).
package coverage

import (
	"crypto/dsa"
	"crypto/ed25519"

	"github.com/cloudflare/circl/kem/hybrid"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/ssh"
)



func all() {
	shared, _ := curve25519.X25519(priv, pub)
	bpub, bpriv, _ := box.GenerateKey(rand.Reader)
	epub, epriv, _ := ed25519.GenerateKey(nil)
	_ = dsa.GenerateParameters(&params, rand.Reader, dsa.L1024N160)
	_ = ssh.KeyAlgoECDSA256
	_ = hybrid.X25519MLKEM768()
	os.Setenv("GODEBUG", "tlsmlkem=0")
}
