# One positive example per Elixir rule (see tests/rule_fixtures.rs).
defmodule Coverage do
  def all(pub, priv) do
    shared = :crypto.compute_key(:ecdh, pub, priv, :secp256r1)
    rsa = :public_key.generate_key({:rsa, 2048, 65537})
    ec = :public_key.generate_key({:namedCurve, :secp384r1})
    x448 = :crypto.generate_key(:eddh, :x448)
    jwk = %{"alg" => "ES256"}
    mac = :crypto.mac(:hmac, :sha, key, data)
  end
end
