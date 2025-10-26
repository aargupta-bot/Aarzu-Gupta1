from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
import os
import base64

# ---------- Bob generates keys ----------
def generate_bob_keys():
    key = RSA.generate(2048)
    with open("Bob_private.pem", "wb") as f:
        f.write(key.export_key())
    with open("Bob_public.pem", "wb") as f:
        f.write(key.publickey().export_key())
    print("Bob's keys generated!")

# ---------- Alice encrypts message for Bob ----------
def encrypt_message(message):
    # Read Bob's public key
    with open("Bob_public.pem", "rb") as f:
        bob_pub_key = RSA.import_key(f.read())

    # Generate AES session key
    aes_key = os.urandom(32)

    # Encrypt message using AES
    cipher_aes = AES.new(aes_key, AES.MODE_EAX)
    ciphertext, tag = cipher_aes.encrypt_and_digest(message.encode())

    # Encrypt AES key with Bob's public key
    cipher_rsa = PKCS1_OAEP.new(bob_pub_key)
    enc_aes_key = cipher_rsa.encrypt(aes_key)

    # Encode everything to base64 for easy sending
    enc_aes_key_b64 = base64.b64encode(enc_aes_key).decode()
    nonce_b64 = base64.b64encode(cipher_aes.nonce).decode()
    tag_b64 = base64.b64encode(tag).decode()
    ciphertext_b64 = base64.b64encode(ciphertext).decode()

    return enc_aes_key_b64, nonce_b64, tag_b64, ciphertext_b64

# ---------- Bob decrypts message ----------
def decrypt_message(enc_aes_key_b64, nonce_b64, tag_b64, ciphertext_b64):
    # Load Bob's private key
    with open("Bob_private.pem", "rb") as f:
        bob_priv_key = RSA.import_key(f.read())

    # Decode everything from base64
    enc_aes_key = base64.b64decode(enc_aes_key_b64)
    nonce = base64.b64decode(nonce_b64)
    tag = base64.b64decode(tag_b64)
    ciphertext = base64.b64decode(ciphertext_b64)

    # Decrypt AES key using Bob's private key
    cipher_rsa = PKCS1_OAEP.new(bob_priv_key)
    aes_key = cipher_rsa.decrypt(enc_aes_key)

    # Decrypt message
    cipher_aes = AES.new(aes_key, AES.MODE_EAX, nonce=nonce)
    message = cipher_aes.decrypt_and_verify(ciphertext, tag)

    return message.decode()

# ---------- MAIN ----------
def main():
    # Generate Bob keys (only first time)
    if not os.path.exists("Bob_private.pem") or not os.path.exists("Bob_public.pem"):
        generate_bob_keys()

    # Alice sends a message
    message = input("Alice: Type your message: ")
    enc_aes_key_b64, nonce_b64, tag_b64, ciphertext_b64 = encrypt_message(message)
    print("\nEncrypted message sent to Bob:")
    print(f"AES key: {enc_aes_key_b64}")
    print(f"Nonce: {nonce_b64}")
    print(f"Tag: {tag_b64}")
    print(f"Ciphertext: {ciphertext_b64}\n")

    # Bob receives and decrypts the message
    decrypted_message = decrypt_message(enc_aes_key_b64, nonce_b64, tag_b64, ciphertext_b64)
    print("Bob received and decrypted message:")
    print(decrypted_message)

if __name__ == "__main__":
    main()
