require "openssl"
key = OpenSSL::PKey::RSA.new(2048)
ec = OpenSSL::PKey::EC.generate("prime256v1")
d = Digest::SHA1.hexdigest("x")
c = OpenSSL::Cipher.new("des-ede3-cbc")
token = JWT.encode(payload, key, "RS256")
