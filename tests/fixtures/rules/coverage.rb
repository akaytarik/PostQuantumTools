# One positive example per Ruby rule (see tests/rule_fixtures.rs).
require "openssl"
require "rbnacl"

dh = OpenSSL::PKey::DH.new(2048)
ec = OpenSSL::PKey.generate_key("EC", ec_paramgen_curve: "prime256v1")
rsa = OpenSSL::PKey::RSA.new(2048)
ct = rsa.public_encrypt(data)
ctx = OpenSSL::SSL::SSLContext.new
ctx.min_version = :TLS1_1
box = RbNaCl::Box.new(public_key, private_key)
signer = RbNaCl::SigningKey.generate
