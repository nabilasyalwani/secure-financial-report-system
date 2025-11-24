# from Crypto.PublicKey import RSA
# from Crypto.Cipher import PKCS1_OAEP
# import base64

# def rsa_encrypt(public_key_path, raw_bytes):
#     public_key = RSA.import_key(open(public_key_path, "rb").read())
#     cipher = PKCS1_OAEP.new(public_key)
#     encrypted = cipher.encrypt(raw_bytes)
#     return base64.b64encode(encrypted).decode()


# def rsa_decrypt(private_key_path, encrypted_data_b64):
#     private_key = RSA.import_key(open(private_key_path, "rb").read())
#     cipher = PKCS1_OAEP.new(private_key)

#     encrypted_data = base64.b64decode(encrypted_data_b64)
#     decrypted = cipher.decrypt(encrypted_data)
#     return decrypted

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64
import os
from pymongo import MongoClient

mongo_client = MongoClient("mongodb://localhost:27017/")
mongo_db = mongo_client["security_keys_db"]
mongo_keys = mongo_db["private_keys"]

def load_encrypted_private_key_from_db(user_id):
    """
    Ambil encrypted private key dari MongoDB berdasarkan user_id
    """
    doc = mongo_keys.find_one({"user_id": user_id})
    if not doc:
        raise ValueError(f"Private key untuk user_id={user_id} tidak ditemukan di MongoDB")

    return base64.b64decode(doc["encrypted_private_key"])


def decrypt_private_key(encrypted_blob, password):
    """
    Decrypt private key yang sudah dienkripsi dengan AES-CBC
    """
    # Extract salt, iv, dan ciphertext
    salt = encrypted_blob[:16]
    iv = encrypted_blob[16:32]
    ciphertext = encrypted_blob[32:]
    
    # Derive AES key dari password
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
    )
    aes_key = kdf.derive(password.encode())
    
    # Decrypt private key
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_private_pem = decryptor.update(ciphertext) + decryptor.finalize()
    
    # Remove PKCS7 padding
    padding_len = padded_private_pem[-1]
    private_pem = padded_private_pem[:-padding_len]
    
    # Load private key
    private_key = serialization.load_pem_private_key(
        private_pem,
        password=None
    )
    
    return private_key


def rsa_encrypt_with_public_key(public_key_pem, raw_bytes):
    """
    Encrypt data dengan RSA public key
    Args:
        public_key_pem: String PEM format public key
        raw_bytes: bytes yang akan dienkripsi
    Returns:
        base64 encoded encrypted data
    """
    # Load public key dari PEM string
    if isinstance(public_key_pem, str):
        public_key_pem = public_key_pem.encode()
    
    public_key = serialization.load_pem_public_key(public_key_pem)
    
    # Encrypt dengan RSA-OAEP
    encrypted = public_key.encrypt(
        raw_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    return base64.b64encode(encrypted).decode()


def rsa_decrypt_with_private_key(user_id, password, encrypted_data_b64):
    """
    Decrypt data dengan RSA private key
    """
    # Decrypt private key dulu
    encrypted_blob = load_encrypted_private_key_from_db(user_id)
    private_key = decrypt_private_key(encrypted_blob, password)
    
    # Decrypt data
    encrypted_data = base64.b64decode(encrypted_data_b64)
    decrypted = private_key.decrypt(
        encrypted_data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    return decrypted


# Legacy functions untuk backward compatibility
def rsa_encrypt(public_key_path, raw_bytes):
    """
    DEPRECATED: Gunakan rsa_encrypt_with_public_key
    Encrypt dengan public key file
    """
    with open(public_key_path, "rb") as f:
        public_key_pem = f.read()
    
    return rsa_encrypt_with_public_key(public_key_pem, raw_bytes)


def rsa_decrypt(encrypted_key_path, encrypted_data_b64, password=""):
    """
    DEPRECATED: Gunakan rsa_decrypt_with_private_key
    """
    return rsa_decrypt_with_private_key(encrypted_key_path, password, encrypted_data_b64)