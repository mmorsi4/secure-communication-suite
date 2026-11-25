from asymmetric.rsa_cipher import RSACipher
from key_management.random_gen import SecureRandom


def main() -> None:
    rng = SecureRandom()
    rsa = RSACipher(rng=rng)

    keypair = rsa.generate_keypair(512)
    n, e = keypair["public_key"]
    _, d = keypair["private_key"]

    message = int.from_bytes(b"Hello, Secure Suite!", "big")
    ciphertext = rsa.encrypt(message, (n, e))
    decrypted = rsa.decrypt(ciphertext, (n, d))
    recovered = decrypted.to_bytes((decrypted.bit_length() + 7) // 8, "big")

    print(f"Generated {n.bit_length()}-bit RSA keypair.")
    print(f"Decrypted message: {recovered.decode('utf-8')}")


if __name__ == "__main__":
    main()
