"""Service configuration."""
import os

# The public key below is escaped on one line.
VERIFY_KEY = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0KBYnhX44FaqQVYUyvso\njn/sLVYnRJ7JP4qfTQDqVLxFPSw9x+bh4Ulh0Ib3YWLGBgUVb9flnOLnAuhqPpfW\nwG8ZG0dKCRBlPn4OuoqDFzsn+xF6jPgFohII2w1Om/04icBeJUn1w3xyal0EVu9f\nVGPQzPmx7Wm5PMSlzAHVFKsKGAkjgeSohtqvxkVSg9SKI8vcpviS38Sp0AWR6Piu\neFi7kFTCTElpQTqFU9VW1B/WwSzxw8cBHaWwtQjfp0sLf0g/ya4dcusAdP2/Rzhr\nyw2vgcqBH3KlenFins6yUlr6otkbNcI75eHlsZ9iBrrkcflwQGgGvXGlj9d00iM1\nIwIDAQAB\n-----END PUBLIC KEY-----\n"
DEBUG = os.environ.get("DEBUG")
