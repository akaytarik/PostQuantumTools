defmodule S do
  def f do
    {pub, priv} = :crypto.generate_key(:rsa, {2048, 65537})
    :crypto.sign(:ecdsa, :sha256, msg, [priv, :secp256r1])
    :crypto.hash(:md5, data)
    :public_key.encrypt_public(msg, key)
    :ssl.connect(host, 443, versions: [:"tlsv1.2", :tlsv1])
  end
end
