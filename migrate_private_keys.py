import os
import base64
from pymongo import MongoClient

# --- MongoDB connection ---
mongo_client = MongoClient("mongodb://localhost:27017/")
mongo_db = mongo_client["security_keys_db"]
mongo_keys = mongo_db["private_keys"]

PRIVATE_KEY_DIR = "private_keys"

def migrate_private_keys():
    files = os.listdir(PRIVATE_KEY_DIR)
    pem_files = [f for f in files if f.endswith(".pem.enc")]

    if not pem_files:
        print("Tidak ada file .pem.enc untuk dimigrasi.")
        return

    for filename in pem_files:
        user_id = filename.replace(".pem.enc", "")
        filepath = os.path.join(PRIVATE_KEY_DIR, filename)

        # Baca isi file
        with open(filepath, "rb") as f:
            encrypted_blob_b64 = f.read()

        # Decode dari base64 → bytes
        encrypted_blob = base64.b64decode(encrypted_blob_b64)

        # Masukkan ke database
        mongo_keys.update_one(
            {"user_id": int(user_id)},
            {"$set": {
                "encrypted_private_key": base64.b64encode(encrypted_blob).decode(),
            }},
            upsert=True
        )

        print(f"Migrated user_id={user_id}")

    print("=== Migration completed ===")

if __name__ == "__main__":
    migrate_private_keys()
