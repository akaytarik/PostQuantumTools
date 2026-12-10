// go run . server <port> <bytes> <pq|classic>  |  go run . client <port> <sni> <pq|classic>
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
)

func curves(mode string) []tls.CurveID {
	if mode == "classic" {
		return []tls.CurveID{tls.X25519, tls.CurveP256}
	}
	return nil // Go 1.24 default: X25519MLKEM768 first
}

func selfSigned() tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "quic.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"quic.test", "h3.test"}}
	der, _ := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func main() {
	ctx := context.Background()
	switch os.Args[1] {
	case "server":
		size, _ := strconv.Atoi(os.Args[3])
		body := bytes.Repeat([]byte("q"), size)
		conf := &tls.Config{Certificates: []tls.Certificate{selfSigned()}, NextProtos: []string{"pq-test"}, CurvePreferences: curves(os.Args[4])}
		ln, err := quic.ListenAddr("127.0.0.1:"+os.Args[2], conf, nil)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("quic server listening", os.Args[2], os.Args[4])
		for {
			c, err := ln.Accept(ctx)
			if err != nil {
				continue
			}
			go func() {
				s, err := c.AcceptStream(ctx)
				if err != nil {
					return
				}
				buf := make([]byte, 512)
				s.Read(buf)
				s.Write(body)
				s.Close()
				time.Sleep(300 * time.Millisecond)
				c.CloseWithError(0, "bye")
			}()
		}
	case "client":
		conf := &tls.Config{ServerName: os.Args[3], InsecureSkipVerify: true, NextProtos: []string{"pq-test"}, CurvePreferences: curves(os.Args[4])}
		c, err := quic.DialAddr(ctx, "127.0.0.1:"+os.Args[2], conf, nil)
		if err != nil {
			fmt.Println("error", err)
			return
		}
		s, err := c.OpenStreamSync(ctx)
		if err != nil {
			fmt.Println("error", err)
			return
		}
		s.Write([]byte("GET /\r\n"))
		s.Close()
		n, _ := io.Copy(io.Discard, s)
		st := c.ConnectionState().TLS
		fmt.Printf("quic client: port=%s sni=%s version=%x cipher=%s bytes=%d\n", os.Args[2], os.Args[3], st.Version, tls.CipherSuiteName(st.CipherSuite), n)
		c.CloseWithError(0, "done")
	}
}
