// go run . server <port> <cert> <key> <bytes>  |  go run . client <port> <sni>
package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
)

func main() {
	switch os.Args[1] {
	case "server":
		cert, err := tls.LoadX509KeyPair(os.Args[3], os.Args[4])
		if err != nil {
			log.Fatal(err)
		}
		size, _ := strconv.Atoi(os.Args[5])
		body := bytes.Repeat([]byte("g"), size)
		l, err := tls.Listen("tcp", "127.0.0.1:"+os.Args[2], &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("go server listening", os.Args[2])
		for {
			c, err := l.Accept()
			if err != nil {
				continue
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 512)
				if _, err := c.Read(buf); err != nil {
					return
				}
				c.Write(body)
			}()
		}
	case "client":
		c, err := tls.Dial("tcp", "127.0.0.1:"+os.Args[2], &tls.Config{ServerName: os.Args[3], InsecureSkipVerify: true})
		if err != nil {
			fmt.Println("error", err)
			return
		}
		c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		n, _ := io.Copy(io.Discard, c)
		st := c.ConnectionState()
		fmt.Printf("go client: port=%s version=%x cipher=%s bytes=%d\n", os.Args[2], st.Version, tls.CipherSuiteName(st.CipherSuite), n)
	}
}
