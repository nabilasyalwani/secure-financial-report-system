import json
import io
from typing import Dict
import pandas as pd

from db import get_db
from crypto_algorithms.aes_encryptor import aes_encrypt_bytes, aes_decrypt_bytes
from crypto_algorithms.des_encryptor import des_encrypt_bytes, des_decrypt_bytes
from crypto_algorithms.rc4_encryptor import rc4_encrypt_bytes, rc4_decrypt_bytes

def encrypt_columns_to_db(input_path: str, file_id: int, filename: str, algorithm: str, key: str):
    df = None
    with open(input_path, 'rb') as input_path:
        if filename.lower().endswith('.csv'):
            df = pd.read_csv(input_path)
        else:
            df = pd.read_excel(input_path)

    if algorithm == 'AES':
        enc_fn = aes_encrypt_bytes
    elif algorithm == 'DES':
        enc_fn = des_encrypt_bytes
    elif algorithm == 'RC4':
        enc_fn = rc4_encrypt_bytes
    else:
        raise ValueError('Unknown algorithm')

    conn = get_db()
    cur = conn.cursor()
    encryption_results: Dict[str, bytes] = {}
    try:
        for col in df.columns:
            values = df[col].where(pd.notna(df[col]), None).tolist()
            blob = json.dumps(values, ensure_ascii=False).encode('utf-8')

            if algorithm in ('AES', 'DES'):
                iv, ct, enc_time = enc_fn(blob, key)
                combined = ct
            else:
                ct, enc_time = enc_fn(blob, key)
                combined = ct

            encryption_results[col] = combined

        cur.execute(
            """
            INSERT INTO report_content (file_id, project_name, department, budget, expenditure, summary, date)
            VALUES (%s,%s,%s,%s,%s,%s,%s)
            """,
            (
                file_id,
                encryption_results.get('Project Name'),
                encryption_results.get('Department'),
                encryption_results.get('Budget'),
                encryption_results.get('Expenditure'),
                encryption_results.get('Summary'),
                encryption_results.get('Date'),
            ),
        )
        conn.commit()
    finally:
        cur.close(); conn.close()

    print(f"Inserted each column from report to database with {algorithm} encryption.")


def decrypt_columns_from_db(file_id: int, filename: str, algorithm: str, key: str, output_path: str):
    conn = get_db(); cur = conn.cursor()
    try:
        cur.execute(
            "SELECT file_id, project_name, department, budget, expenditure, summary, date FROM report_content WHERE file_id=%s",
            (file_id,)
        )
        row = cur.fetchone()
    finally:
        cur.close(); conn.close()

    if not row:
        raise ValueError('No encrypted columns found for given file_id')

    cols = {}
    mapping = {
        'project_name': row[2],
        'department': row[3],
        'budget': row[4],
        'expenditure': row[5],
        'summary': row[6],
        'date': row[7],
    }

    for column_name, combined in mapping.items():
        if combined is None:
            cols[column_name] = []
            continue
        if isinstance(combined, memoryview):
            combined = bytes(combined)

        if algorithm in ('AES', 'DES'):
            iv = combined[:16]
            ct = combined[16:]
            if algorithm == 'AES':
                pt_bytes, _ = aes_decrypt_bytes(ct, key, iv)
            else:
                pt_bytes, _ = des_decrypt_bytes(ct, key, iv)
        else:
            ct = combined
            pt_bytes, _ = rc4_decrypt_bytes(ct, key)

        values = json.loads(pt_bytes.decode('utf-8'))
        cols[column_name] = values

    final_output_path = output_path.split('.')
    final_output_path[0] = 'column_' + final_output_path[0]
    final_output_path = '.'.join(final_output_path)
    df = pd.DataFrame(cols)
    df.to_excel(final_output_path, index=False)
    print(f"Wrote {len(cols)} columns to {final_output_path}")