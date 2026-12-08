#!/bin/sh
openssl genrsa -out key.pem 2048
openssl req -new -newkey rsa:4096 -nodes -keyout k.pem -out r.csr
openssl ecparam -name prime256v1 -genkey
openssl dhparam -out dh.pem 2048
openssl req -x509 -sha1 -key k.pem -out c.pem
ssh-keygen -t rsa -b 4096 -f id
keytool -genkeypair -keyalg RSA -keysize 2048 -alias x
certbot certonly --key-type rsa --rsa-key-size 2048
openssl enc -des3 -in a -out b
echo "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7aBcDeFgHiJkLmNoPqRsTuV user@host"
