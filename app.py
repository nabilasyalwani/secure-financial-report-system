from db import get_db
from flask import Flask, render_template, request, send_from_directory, flash, redirect, url_for, session, send_file, abort, Response
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from crypto_algorithms.aes_encryptor import aes_encrypt_bytes, aes_decrypt_bytes
from crypto_algorithms.des_encryptor import des_encrypt_bytes, des_decrypt_bytes
from crypto_algorithms.rc4_encryptor import rc4_encrypt_bytes, rc4_decrypt_bytes
from crypto_algorithms.rsa_encryptor import rsa_encrypt, rsa_decrypt
from tools.report_db_encrypt import encrypt_columns_to_db
import os, io, time
import mysql.connector  
import pandas as pd
import base64
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID
from pymongo import MongoClient
from pyhanko.sign.general import load_cert_from_pemder, load_private_key_from_pemder
from pyhanko.sign.signers import SimpleSigner, PdfSigner, PdfSignatureMetadata
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko import stamp
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from asn1crypto import x509 as asn1_x509, keys as asn1_keys

mongo_client = MongoClient("mongodb://localhost:27017/")
mongo_db = mongo_client["security_keys_db"]
mongo_keys = mongo_db["private_keys"]

# -------------------------
# Folder setup
# -------------------------
ENCRYPTED_FOLDER = 'encrypted_files'
DECRYPTED_FOLDER = 'decrypted_files'
UPLOAD_FOLDER = 'uploads'
SIGNED_FOLDER = 'signed_files'

for folder in [ENCRYPTED_FOLDER, DECRYPTED_FOLDER, UPLOAD_FOLDER, SIGNED_FOLDER]:
    os.makedirs(folder, exist_ok=True)

app = Flask(__name__)
app.secret_key = "supersecretkey55"
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # max 50 MB

# -------------------------
# Auth routes
# -------------------------
@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        role = request.form.get('role')
        
        if not username or not password or not role:
            flash("Isi username, password, dan pilih role.")
            return redirect(url_for('register'))
        
        pw_hash = generate_password_hash(password)
        
        # 1. Generate RSA keypair
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        public_key = private_key.public_key()

        # Serialize public key
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()

        # 2. Encrypt private key using password
        # Generate salt
        salt = os.urandom(16)

        # Derive AES key
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=390000,
        )
        aes_key = kdf.derive(password.encode())

        # Serialize private key (plaintext first)
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        # AES-CBC encrypt
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
        encryptor = cipher.encryptor()

        # PKCS7 padding
        padding_len = 16 - (len(private_pem) % 16)
        private_pem += bytes([padding_len]) * padding_len

        encrypted_private_key = encryptor.update(private_pem) + encryptor.finalize()

        # Final stored format (salt + iv + ciphertext) as base64
        encrypted_blob = base64.b64encode(salt + iv + encrypted_private_key)
        
        conn = get_db()
        cur = conn.cursor()
        try:
            # Save user with public key
            cur.execute("INSERT INTO users (username, password_hash, role, public_key) VALUES (%s, %s, %s, %s)",
                (username, pw_hash, role, public_pem)
            )       
                
            user_id = cur.lastrowid

            # Save encrypted private key to file
            # with open(f"private_keys/{user_id}.pem.enc", "wb") as f:
            #     f.write(encrypted_blob) 
                
            conn.commit()
            
            # 🔐 Save encrypted private key into NoSQL (MongoDB)
            mongo_keys.insert_one({
                "user_id": user_id,
                "encrypted_private_key": encrypted_blob,
                "created_at": datetime.utcnow()
            })
            
            flash("Registrasi berhasil. Silakan login.")
            return redirect(url_for('login'))
        
        except mysql.connector.IntegrityError:
            flash("Username sudah dipakai.")
            return redirect(url_for('register'))
        
        finally:
            cur.close(); conn.close()
    return render_template('register.html')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        conn = get_db(); cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM users WHERE username=%s", (username,))
        user = cur.fetchone()
        cur.close(); conn.close()
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']   # <-- simpan role
            flash("Login berhasil.")
            # redirect berdasarkan role
            if user['role'] == "organization":
                return redirect(url_for('upload_report'))  # halaman khusus org
            elif user['role'] == "consultant":
                return redirect(url_for('request_access'))  # konsult dashboard
        else:
            flash("Login gagal.")
            return redirect(url_for('login'))
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash("Logged out.")
    return redirect(url_for('login'))

# helper: require login
def login_required(func):
    from functools import wraps
    @wraps(func)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            flash("Silakan login terlebih dahulu.")
            return redirect(url_for('login'))
        return func(*args, **kwargs)
    return wrapper

# -------------------------
#  Request Access page by Consult
# -------------------------
@app.route('/req-access')
@login_required
def request_access_page():
    user_id = session['user_id']
    conn = get_db()
    cur = conn.cursor(dictionary=True)

    # Ambil semua file
    cur.execute("""
        SELECT ef.id, ef.filename, ef.stored_filename, ef.algorithm, ef.created_at, ar.status AS access_status 
        FROM encrypted_files ef
        LEFT JOIN access_requests ar 
            ON ar.file_id = ef.id AND ar.requester_id = %s
        ORDER BY created_at DESC
    """, (user_id,))
    files = cur.fetchall()

    cur.close()
    conn.close()

    return render_template('req-access.html', files=files)


@app.route('/req-access', methods=['POST'])
@login_required
def request_access():
    file_id = request.form.get('file_id')
    consultant_id = session['user_id']

    conn = get_db()
    cur = conn.cursor(dictionary=True)

 # 1. Ambil owner_id dari file
    cur.execute("SELECT owner_id FROM encrypted_files WHERE id=%s", (file_id,))
    file_data = cur.fetchone()

    if not file_data:
        flash("File tidak ditemukan!", "danger")
        return redirect(url_for('request_access_page'))

    owner_id = file_data['owner_id']

    # 2. Masukkan ke tabel access_requests
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO access_requests (file_id, requester_id, owner_id, status)
        VALUES (%s, %s, %s, %s)
    """, (file_id, consultant_id, owner_id, 'pending'))

    conn.commit()
    cur.close()
    conn.close()

    flash("Request access berhasil dikirim!", "success")

    return redirect(url_for('request_access_page'))

    
    # conn = get_db(); cur = conn.cursor(dictionary=True)
    # # File yang dimiliki user (owner)
    # cur.execute("""
    #     SELECT id, filename, stored_filename, algorithm, created_at
    #     FROM encrypted_files 
        
    # """, )
    # owned_files = cur.fetchall()
    
    # # File yang dibagikan ke user (shared)
    # cur.execute("""
    #     SELECT ef.id, ef.filename, ef.stored_filename, ef.algorithm, ef.created_at, 'shared' as source
    #     FROM encrypted_files ef 
    #     JOIN shared_files sf ON ef.id = sf.file_id 
    #     WHERE sf.shared_user_id=%s
    # """, (session['user_id'],))
    # shared_files = cur.fetchall()
    
    # files = owned_files + shared_files
    # files.sort(key=lambda x: x['created_at'], reverse=True)
    # cur.execute("SELECT id, username FROM users WHERE id <> %s ORDER BY username ASC", (session['user_id'],))
    # users = cur.fetchall()
    # cur.close(); conn.close()
    # return render_template('req-access.html', files=files, users=users)

# -------------------------
#  Manage Request page by Org
# -------------------------
@app.route('/manage-req')
@login_required
def manage_request():
    owner_id = session['user_id']

    conn = get_db()
    cur = conn.cursor(dictionary=True)

    cur.execute("""
        SELECT 
            ar.id AS request_id,
            ar.file_id,
            ar.requester_id,
            ar.status,
            ar.request_time AS request_date,
            u.username AS requester_name,
            f.filename,
            f.algorithm,
            f.created_at AS file_created
        FROM access_requests ar
        JOIN encrypted_files f ON ar.file_id = f.id
        JOIN users u ON ar.requester_id = u.id
        WHERE ar.owner_id = %s
          AND ar.status = 'pending'
        ORDER BY ar.request_time DESC
    """, (owner_id,))

    pending_requests = cur.fetchall()

    cur.close()
    conn.close()

    return render_template(
        'manage-req.html',
        pending_requests=pending_requests
    )

# -------------------------
# APPROVE REQUEST - Fixed Version
# -------------------------
@app.route('/approve/<int:request_id>', methods=['POST'])
@login_required
def approve_request(request_id):
    conn = get_db()
    cur = conn.cursor(dictionary=True)

    try:
        # 1. Ambil data request
        cur.execute("""
            SELECT 
                ar.file_id, 
                ar.requester_id, 
                ar.owner_id,
                ef.symmetric_key_b64,
                ef.algorithm
            FROM access_requests ar
            JOIN encrypted_files ef ON ef.id = ar.file_id
            WHERE ar.id = %s
        """, (request_id,))
        req = cur.fetchone()

        if not req:
            flash("Request tidak ditemukan!", "danger")
            return redirect(url_for('manage_request'))
        
        # ✅ CEK APAKAH SYMMETRIC KEY ADA
        if not req['symmetric_key_b64']:
            flash(f"❌ File '{req['filename']}' tidak memiliki symmetric key! File ini diupload sebelum fitur RSA diimplementasikan.", "danger")
            return redirect(url_for('manage_request'))

        # Verifikasi bahwa yang approve adalah owner
        if req['owner_id'] != session['user_id']:
            flash("Anda tidak berhak menyetujui request ini!", "danger")
            return redirect(url_for('manage_request'))

        file_id = req['file_id']
        consultant_id = req['requester_id']
        encrypted_symmetric_key = req['symmetric_key_b64']
        
        # 2. Ambil public key consultant
        cur.execute("SELECT public_key FROM users WHERE id=%s", (consultant_id,))
        consultant = cur.fetchone()
        
        if not consultant:
            flash("Consultant tidak ditemukan!", "danger")
            return redirect(url_for('manage_request'))
        
        consultant_public_key = consultant['public_key']
        
        # 3. Decrypt symmetric key dengan private key organization
        from crypto_algorithms.rsa_encryptor import rsa_decrypt_with_private_key, rsa_encrypt_with_public_key
        
        # Path ke encrypted private key organization
        # org_private_key_path = f"private_keys/{session['user_id']}.pem.enc"
        
        # Decrypt symmetric key (perlu password organization)
        # CATATAN: Dalam implementasi nyata, minta password dari form
        # Untuk demo, kita ambil dari session atau request
        org_password = request.form.get('owner_password', '').strip()
        
        if not org_password:
            flash("Password diperlukan untuk decrypt symmetric key!", "warning")
            return redirect(url_for('manage_request'))
        
        try:
            # Decrypt symmetric key dengan private key organization
            symmetric_key_bytes = rsa_decrypt_with_private_key(
                session['user_id'],
                org_password,
                encrypted_symmetric_key
            )
            
                        
            # 4. Encrypt symmetric key dengan public key consultant
            encrypted_for_consultant = rsa_encrypt_with_public_key(
                consultant_public_key,
                symmetric_key_bytes
            )
            
            # 5. Update request status
            cur.execute("""
                UPDATE access_requests
                SET status='approved', 
                    consultant_aes_key=%s,
                    response_time=NOW()
                WHERE id=%s
            """, (encrypted_for_consultant, request_id))
            
            conn.commit()
            
            flash("✅ Access approved! Symmetric key berhasil di-share ke consultant.", "success")
            
        except ValueError as ve:
            flash(f"❌ Password salah atau terjadi kesalahan: {str(ve)}", "danger")
            return redirect(url_for('manage_request'))
        except Exception as e:
            flash(f"❌ Gagal decrypt/encrypt key: {str(e)}", "danger")
            return redirect(url_for('manage_request'))

    except Exception as e:
        conn.rollback()
        flash(f"❌ Error: {str(e)}", "danger")
    finally:
        cur.close()
        conn.close()

    return redirect(url_for('manage_request'))

# -------------------------
# REJECT REQUEST
# -------------------------
@app.route('/reject/<int:request_id>', methods=['POST'])
@login_required
def reject_request(request_id):
    conn = get_db()
    cur = conn.cursor()

    cur.execute("UPDATE access_requests SET status='rejected' WHERE id=%s", (request_id,))
    conn.commit()

    flash("Request rejected successfully.", "danger")
    return redirect(url_for('manage_request'))



# -------------------------
# Performance page
# -------------------------
@app.route('/performance')
@login_required
def performance():
    conn = get_db(); cur = conn.cursor(dictionary=True)
    # Ambil semua data encrypted files dengan logs
    cur.execute("""
        SELECT 
            ef.id, ef.filename, ef.file_type, ef.algorithm, 
            ef.ciphertext_size, ef.enc_time, ef.created_at,
            u.username AS owner_name,
            l.duration as dec_time
        FROM encrypted_files ef 
        JOIN users u ON ef.owner_id=u.id 
        LEFT JOIN logs l ON ef.id=l.file_id AND l.operation='decrypt'
        ORDER BY ef.created_at DESC
    """)
    rows = cur.fetchall()
    comparison_data = {}
    
    for row in rows:
        algo = row['algorithm']
        ftype = row['file_type'] or 'other'
        
        if algo not in comparison_data:
            comparison_data[algo] = {}
        
        if ftype not in comparison_data[algo]:
            comparison_data[algo][ftype] = {
                'count': 0,
                'total_enc_time': 0,
                'total_dec_time': 0,
                'total_size': 0,
                'avg_enc_time': 0,
                'avg_dec_time': 0,
                'avg_size': 0
            }
        
        comparison_data[algo][ftype]['count'] += 1
        comparison_data[algo][ftype]['total_enc_time'] += (row['enc_time'] or 0) * 1000  # convert to ms
        comparison_data[algo][ftype]['total_dec_time'] += (row['dec_time'] or 0) * 1000  # convert to ms
        comparison_data[algo][ftype]['total_size'] += row['ciphertext_size'] or 0
    
    for algo in comparison_data:
        for ftype in comparison_data[algo]:
            count = comparison_data[algo][ftype]['count']
            if count > 0:
                comparison_data[algo][ftype]['avg_enc_time'] = comparison_data[algo][ftype]['total_enc_time'] / count
                comparison_data[algo][ftype]['avg_dec_time'] = comparison_data[algo][ftype]['total_dec_time'] / count if comparison_data[algo][ftype]['total_dec_time'] > 0 else 0
                comparison_data[algo][ftype]['avg_size'] = comparison_data[algo][ftype]['total_size'] / count
    
    cur.close(); conn.close()
    return render_template('performance.html', rows=rows, comparison_data=comparison_data)

# -------------------------
# Profile Page
# -------------------------
@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    user = None
    profile_data = None
    
    if 'user_id' in session:
        conn = get_db(); cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, username, profile_file_id FROM users WHERE id=%s", (session['user_id'],))
        user = cur.fetchone()
        # Jika user punya profile_file_id, ambil info file-nya
        if user and user['profile_file_id']:
            cur.execute("SELECT algorithm FROM encrypted_files WHERE id=%s", (user['profile_file_id'],))
            profile_data = cur.fetchone()
        cur.close(); conn.close()

    if request.method == 'POST':
        image = request.files.get('profile_image')
        if image and image.filename:
            filename = secure_filename(image.filename)
            base_name, ext = os.path.splitext(filename)
            file_type = 'image'
            algos = request.form.getlist('algorithms')  # values: AES, DES, RC4
            if not algos:
                flash('Pilih minimal satu algoritma.')
                return redirect(url_for('profile'))
            
            # Pastikan setiap algoritma memiliki key
            missing = [a for a in algos if not (request.form.get(f'key_{a}') or '').strip()]
            if missing:
                flash('Key wajib diisi untuk: ' + ', '.join(missing))
                return redirect(url_for('profile'))
            
            data = image.read()
            conn = get_db(); cur = conn.cursor(dictionary=True)
            try:
                # Ambil RSA public key user
                cur.execute("SELECT public_key FROM users WHERE id=%s", (session['user_id'],))
                row = cur.fetchone()
                public_key_pem = row['public_key'].encode()
                public_key = load_pem_public_key(public_key_pem)

                for a in algos:
                    timestamp = int(time.time() * 1000) # milliseconds      
                    
                    if a == 'AES':
                        enc_fn = aes_encrypt_bytes
                    elif a == 'DES':
                        enc_fn = des_encrypt_bytes
                    elif a == 'RC4':
                        enc_fn = rc4_encrypt_bytes
                    else:
                        flash(f"Algoritma tidak dikenal: {a}")
                        continue

                    key_val = (request.form.get(f'key_{a}') or '').strip()
                    session[f'profile_key_{a}'] = key_val
                    iv = None
                    if a == 'DES' or a == 'AES':
                        iv, ciphertext, enc_time = enc_fn(data, key_val)
                        size = len(ciphertext) + len(iv)
                    else:
                        ciphertext, enc_time = enc_fn(data, key_val)
                        size = len(ciphertext)
                    
                    stored_name = f"{timestamp}_{base_name}_{a}{ext}"
                    encrypted_path = os.path.join(ENCRYPTED_FOLDER, stored_name)
                    with open(encrypted_path, 'wb') as ef:
                        if a == 'DES' or a == 'AES':
                            ef.write(iv)
                        ef.write(ciphertext)

                    # DB insert
                    encrypted_key = public_key.encrypt(
                        key_val.encode(),
                        padding.OAEP(
                            mgf=padding.MGF1(algorithm=hashes.SHA256()),
                            algorithm=hashes.SHA256(),
                            label=None
                        )
                    )

                    encrypted_key_b64 = base64.b64encode(encrypted_key).decode()                    
                    cur.execute(
                        """
                        INSERT INTO encrypted_files (owner_id, filename, stored_filename, algorithm, iv, ciphertext, ciphertext_size, enc_time, file_type, symmetric_key_b64)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                        """,
                        (session['user_id'], filename, stored_name, a, iv, ciphertext, size, enc_time, file_type, encrypted_key_b64),
                    )
                    file_id = cur.lastrowid
                    cur.execute(
                        "UPDATE users SET profile_file_id=%s WHERE id=%s",
                        (file_id, session['user_id']),
                    )
                    conn.commit()
                    
                    try:
                        cur.execute(
                            """
                            INSERT INTO logs (user_id, file_id, operation, algorithm, duration)
                            VALUES (%s,%s,%s,%s,%s)
                            """,
                            (session['user_id'], file_id, 'encrypt', a, enc_time)
                        )
                        conn.commit()
                    except Exception as log_error:
                        flash(f"Tidak dapat menyimpan log: {log_error}")
                        pass
                    
                if file_id:
                    flash(f"Berhasil mengenkripsi {len(algos)} varian file.")
                    flash('Gambar profil telah diunggah.')
                else:
                    flash('Tidak ada hasil enkripsi. Periksa pilihan algoritma Anda.')
            except Exception as e:
                flash(f"Gagal mengenkripsi file: {str(e)}")
            finally:
                cur.close(); conn.close()
        else:
            flash('Tidak ada gambar yang dipilih.')
        return redirect(url_for('profile'))
    
    return render_template('profile.html', user=user, profile_data=profile_data)

# -------------------------
# Upload Report Page 
# -------------------------
@app.route('/upload_report', methods=['GET', 'POST'])
@login_required
def upload_report():
    results = []
    if request.method == 'POST':
        report = request.files.get('report_file')
        algos = request.form.getlist('algorithms')  # values: AES, DES, RC4

        if not report:
            flash('Pilih file terlebih dahulu.')
            return redirect(url_for('upload_report'))
        if not algos:
            flash('Pilih minimal satu algoritma.')
            return redirect(url_for('upload_report'))

        missing = [a for a in algos if not (request.form.get(f'key_{a}') or '').strip()]
        if missing:
            flash('Key wajib diisi untuk: ' + ', '.join(missing))
            return redirect(url_for('upload_report'))

        filename = secure_filename(report.filename)
        base_name, ext = os.path.splitext(filename)
        ext_no_dot = ext.lower().lstrip('.')
        stored_name1 = f"{base_name}{ext}"
        upload_path = os.path.join(UPLOAD_FOLDER, stored_name1)
        
        data = report.read()
        report.seek(0)

        with open(upload_path, 'wb') as f:
            f.write(data)

        if ext_no_dot in ['png', 'jpg', 'jpeg', 'gif', 'bmp', 'tiff']:
            file_type = 'image'
        elif ext_no_dot in ['xlsx', 'xls', 'csv']:
            file_type = 'spreadsheet'
        elif ext_no_dot in ['txt', 'dat', 'num']:
            file_type = 'numerical'
        else:
            file_type = 'other'

        data = report.read()
        conn = get_db(); cur = conn.cursor(dictionary=True)
        try:
            cur.execute("SELECT public_key FROM users WHERE id=%s", (session['user_id'],))
            row = cur.fetchone()
            public_key_pem = row['public_key'].encode()            
            public_key = load_pem_public_key(public_key_pem)
            for a in algos:
                timestamp = int(time.time() * 1000) # milliseconds      
                
                if a == 'AES':
                    enc_fn = aes_encrypt_bytes
                elif a == 'DES':
                    enc_fn = des_encrypt_bytes
                elif a == 'RC4':
                    enc_fn = rc4_encrypt_bytes
                else:
                    flash(f"Algoritma tidak dikenal: {a}")
                    continue

                key_val = (request.form.get(f'key_{a}') or '').strip()
                session[f'profile_key_{a}'] = key_val
                iv = None
                if a == 'DES' or a == 'AES':
                    iv, ciphertext, enc_time = enc_fn(data, key_val)
                    size = len(ciphertext) + len(iv)
                else:
                    ciphertext, enc_time = enc_fn(data, key_val)
                    size = len(ciphertext)
                
                stored_name = f"{timestamp}_{base_name}_{a}{ext}"
                encrypted_path = os.path.join(ENCRYPTED_FOLDER, stored_name)
                with open(encrypted_path, 'wb') as ef:
                    if a == 'DES' or a == 'AES':
                        ef.write(iv)
                    ef.write(ciphertext)

                # DB insert
                encrypted_key = public_key.encrypt(
                    key_val.encode(),
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )

                encrypted_key_b64 = base64.b64encode(encrypted_key).decode()

                cur.execute(
                    """
                    INSERT INTO encrypted_files (owner_id, filename, stored_filename, algorithm, iv, ciphertext, ciphertext_size, enc_time, file_type, symmetric_key_b64)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    """,
                    (session['user_id'], filename, stored_name, a, iv, ciphertext, size, enc_time, file_type, encrypted_key_b64),
                )
                conn.commit()
                file_id = cur.lastrowid
                    
                if file_type == 'spreadsheet':
                    encrypt_columns_to_db(upload_path, file_id, filename, a, key_val)
                
                try:
                    cur.execute(
                        """
                        INSERT INTO logs (user_id, file_id, operation, algorithm, duration)
                        VALUES (%s,%s,%s,%s,%s)
                        """,
                        (session['user_id'], file_id, 'encrypt', a, enc_time)
                    )
                    conn.commit()
                except Exception as log_error:
                    flash(f"Tidak dapat menyimpan log: {log_error}")
                    pass  

                results.append({
                    'file': filename,
                    'algorithm': a,
                    'cipher_size': size,
                    'enc_time': f"{enc_time * 1000:.2f} ms",
                    'file_type': file_type,
                    'download_url': url_for('download_file', file_id=file_id) if file_id else None,
                })
            if results:
                flash(f"Berhasil mengenkripsi {len(results)} varian file.")
            else:
                flash('Tidak ada hasil enkripsi. Periksa pilihan algoritma Anda.')
        except Exception as e:
            flash(f"Gagal mengenkripsi file: {str(e)}")
        finally:
            cur.close(); conn.close()
        return render_template('upload_report.html', results=results)
    return render_template('upload_report.html', results=None)

# -------------------------
# Index route
# -------------------------
@app.route('/')
@login_required
def index():
    return render_template('index.html')

# -------------------------
# Files list 
# -------------------------
@app.route('/files')
@login_required
def files_list():
    conn = get_db(); cur = conn.cursor(dictionary=True)
    # File yang dimiliki user (owner)
    cur.execute("""
        SELECT id, filename, stored_filename, algorithm, created_at, 'owned' as source, verified, signed
        FROM encrypted_files 
        WHERE owner_id=%s
    """, (session['user_id'],))
    owned_files = cur.fetchall()
    
    # File yang dibagikan ke user (shared)
    cur.execute("""
        SELECT ef.id, ef.filename, ef.stored_filename, ef.algorithm, ef.created_at, 'shared' as source
        FROM encrypted_files ef 
        JOIN shared_files sf ON ef.id = sf.file_id 
        WHERE sf.shared_user_id=%s
    """, (session['user_id'],))
    shared_files = cur.fetchall()
    
    files = owned_files + shared_files
    files.sort(key=lambda x: x['created_at'], reverse=True)
    cur.execute("SELECT id, username FROM users WHERE id <> %s ORDER BY username ASC", (session['user_id'],))
    users = cur.fetchall()
    sign_details = session.pop('sign_details', None)
    cur.close(); conn.close()
    return render_template('files.html', files=files, users=users, sign_details=sign_details)

# -------------------------
# Consultant: View Approved Files
# -------------------------
@app.route('/my-access')
@login_required
def my_access():
    """Halaman untuk consultant melihat file yang sudah di-approve"""
    consultant_id = session['user_id']
    
    conn = get_db()
    cur = conn.cursor(dictionary=True)
    
    # Ambil semua request yang sudah approved
    cur.execute("""
        SELECT 
            ar.id AS request_id,
            ar.file_id,
            ar.consultant_aes_key,
            ar.response_time,
                        ef.filename,
                        ef.algorithm,
                        ef.stored_filename,
                        ef.file_type,
                        ef.created_at,
                        ef.verified,
            u.username AS owner_name
        FROM access_requests ar
        JOIN encrypted_files ef ON ar.file_id = ef.id
        JOIN users u ON ef.owner_id = u.id
        WHERE ar.requester_id = %s 
          AND ar.status = 'approved'
        ORDER BY ar.response_time DESC
    """, (consultant_id,))
    
    approved_files = cur.fetchall()
    
    cur.close()
    conn.close()
    
    return render_template('my_access.html', files=approved_files)

@app.route('/decrypt-shared/<int:file_id>', methods=['GET', 'POST'])
@login_required
def decrypt_shared_file(file_id):
    """Consultant decrypt file yang sudah di-share"""
    consultant_id = session['user_id']
    
    conn = get_db()
    cur = conn.cursor(dictionary=True)
    
    # Ambil data file + encrypted key untuk consultant
    cur.execute("""
        SELECT 
            ef.*,
            ar.consultant_aes_key
        FROM encrypted_files ef
        JOIN access_requests ar ON ar.file_id = ef.id
        WHERE ef.id = %s 
          AND ar.requester_id = %s 
          AND ar.status = 'approved'
    """, (file_id, consultant_id))
    
    f = cur.fetchone()
    cur.close()
    conn.close()
    
    if not f:
        flash('❌ Anda tidak memiliki akses ke file ini!', 'danger')
        return redirect(url_for('my_access'))
    
    if request.method == 'POST':
        # 1. Ambil password consultant dari form
        consultant_password = request.form.get('consultant_password', '').strip()
        
        if not consultant_password:
            flash('Password diperlukan untuk decrypt!', 'warning')
            return redirect(url_for('my_access'))
        
        try:
            from crypto_algorithms.rsa_encryptor import rsa_decrypt_with_private_key
            
            # 2. Decrypt symmetric key dengan private key consultant
            # consultant_private_key_path = f"private_keys/{consultant_id}.pem.enc"
            
            symmetric_key_bytes = rsa_decrypt_with_private_key(
                consultant_id,
                consultant_password,
                f['consultant_aes_key']  # Encrypted key dari organization
            )
            
            # Convert bytes ke string (karena key aslinya string)
            symmetric_key = symmetric_key_bytes.decode('utf-8')
            
            print(f"🔍 DEBUG - Decrypted symmetric key: {symmetric_key}")
            
            # 3. Decrypt file dengan symmetric key
            algorithm = f['algorithm']
            ciphertext = f['ciphertext']
            iv = f['iv']
            
            if algorithm == 'AES':
                plaintext, dec_time = aes_decrypt_bytes(ciphertext, symmetric_key, iv)
            elif algorithm == 'DES':
                plaintext, dec_time = des_decrypt_bytes(ciphertext, symmetric_key, iv)
            elif algorithm == 'RC4':
                plaintext, dec_time = rc4_decrypt_bytes(ciphertext, symmetric_key)
            else:
                flash('Algoritma tidak dikenal!', 'danger')
                return redirect(url_for('my_access'))
            
            # 4. Save decrypted file
            filename = f['filename']
            base_name, ext = os.path.splitext(filename)
            timestamp = int(time.time() * 1000)
            decrypted_filename = f"decrypted_{timestamp}_{base_name}{ext}"
            decrypted_path = os.path.join(DECRYPTED_FOLDER, decrypted_filename)
            
            with open(decrypted_path, 'wb') as df:
                df.write(plaintext)
            
            # 5. Log decrypt activity
            try:
                conn = get_db()
                cur = conn.cursor()
                cur.execute("""
                    INSERT INTO logs (user_id, file_id, operation, algorithm, duration)
                    VALUES (%s,%s,%s,%s,%s)
                """, (consultant_id, file_id, 'decrypt', algorithm, dec_time))
                
                cur.execute("""
                    INSERT INTO decrypted_files (encrypted_id, user_id, decrypted_filename, dec_time)
                    VALUES (%s,%s,%s,%s)
                """, (file_id, consultant_id, decrypted_filename, dec_time))
                
                conn.commit()
                cur.close()
                conn.close()
            except Exception as log_error:
                print(f"Warning: Could not save log: {log_error}")
            
            flash(f'✅ File berhasil didekripsi: {filename}', 'success')
            return send_from_directory(DECRYPTED_FOLDER, decrypted_filename, 
                                      as_attachment=True, download_name=filename)
            
        except ValueError as ve:
            flash(f'❌ Password salah: {str(ve)}', 'danger')
            return redirect(url_for('my_access'))
        except Exception as e:
            import traceback
            traceback.print_exc()
            flash(f'❌ Gagal decrypt file: {str(e)}', 'danger')
            return redirect(url_for('my_access'))
    
    # GET request - show decrypt form
    return render_template('decrypt_shared.html', file=f)

@app.route('/verify_shared/<int:file_id>', methods=['POST'])
@login_required
def verify_shared_file(file_id):
    """Verifikasi file atau informasi dari organisasi oleh consultant"""
    consultant_id = session['user_id']
    conn = get_db()
    cur = conn.cursor(dictionary=True)
    
    cur.execute("""
        SELECT 
            ef.verified,
            u.username AS requester_name
        FROM encrypted_files ef
        JOIN access_requests ar ON ar.file_id = ef.id
        JOIN users u ON ar.requester_id = u.id
        WHERE ef.id = %s and ar.requester_id = %s AND ar.status = 'approved'
    """, (file_id, consultant_id))

    f = cur.fetchone()
    is_verified = f['verified']
    verified_by = f['requester_name']
    cur.close()
    conn.close()
    
    if is_verified:
        flash(f'File ini sudah diverifikasi oleh konsultan {verified_by}.', 'success')
    else:
        try:
            conn = get_db()
            cur = conn.cursor()
            cur.execute("""
                UPDATE encrypted_files
                SET verified=1, verified_by_id=%s
                WHERE id=%s
            """, (consultant_id, file_id))
            conn.commit()
            cur.close()
            conn.close()
            flash('File berhasil diverifikasi.', 'success')
            is_verified = True
        except Exception as e:                  
            flash(f'Gagal memverifikasi file: {e}')

    return redirect(url_for('my_access'))

@app.route('/verify-sign/<int:file_id>')
@login_required
def verify_sign_file(file_id: int):
    conn = get_db(); cur = conn.cursor(dictionary=True)
    cur.execute("SELECT filename FROM encrypted_files WHERE id=%s", (file_id,))
    f = cur.fetchone()

    if not f:
        flash("File tidak ditemukan.", "danger")
        cur.close(); conn.close()
        return redirect(url_for('files_list'))

    sign_details = None
    file_path = "signed_" + f["filename"]
    try:
        pdf_path = os.path.join(SIGNED_FOLDER, file_path)

        if not os.path.exists(pdf_path):
            flash("File asli tidak ditemukan untuk verifikasi signature.", "danger")
            cur.close(); conn.close()
            return redirect(url_for('files_list'))

        with open(pdf_path, "rb") as infile:
            reader = PdfFileReader(infile, strict=False)
            sigs = getattr(reader, 'embedded_signatures', None)
            if not sigs or len(sigs) == 0:
                flash("PDF ini tidak memiliki digital signature.", "danger")
                cur.close(); conn.close()
                return redirect(url_for('files_list'))
            sig = sigs[-1]
            result = validate_pdf_signature(sig)

            # ---- STATUS VALIDASI ----
            is_valid = bool(getattr(result, 'intact', False) and getattr(result, 'valid', False) and getattr(result, 'docmdp_ok', False))

            if is_valid:
                flash("Signature PDF valid dan dokumen tidak diubah sejak ditandatangani.", "success")
            else:
                flash("Signature PDF TIDAK valid atau dokumen telah diubah sejak ditandatangani.", "danger")

            try:
                signer_cert_obj = getattr(result, 'signer_cert', None)
                signer_cert = None
                signer_cn = None

                if signer_cert_obj is not None:
                    try:
                        attrs = signer_cert_obj.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                        if attrs:
                            signer_cn = attrs[0].value
                        signer_cert = signer_cert_obj.subject.rfc4514_string()
                    except Exception:
                        try:
                            subj = None
                            if hasattr(signer_cert_obj, 'subject') and hasattr(signer_cert_obj.subject, 'native'):
                                subj = signer_cert_obj.subject.native
                            elif hasattr(signer_cert_obj, 'native') and isinstance(signer_cert_obj.native, dict):
                                subj = signer_cert_obj.native.get('subject')

                            if isinstance(subj, dict):
                                # subj may contain keys like 'common_name'
                                signer_cn = subj.get('common_name') or subj.get('cn')
                            elif isinstance(subj, list):
                                # list of rdns -> try to find common_name
                                for rdn in subj:
                                    if isinstance(rdn, dict):
                                        if 'common_name' in rdn:
                                            signer_cn = rdn.get('common_name')
                                            break
                            # fallback to string representation
                            signer_cert = str(signer_cert_obj)
                        except Exception:
                            signer_cert = str(signer_cert_obj)

                # fallback: try result.sign_by or signer_name
                if not signer_cn:
                    signer_cn = getattr(result, 'sign_by', None) or getattr(result, 'signer_name', None) or None

                # signing/time fields make JSON-safe
                signing_time = getattr(result, 'signing_time', None)
                if signing_time is not None:
                    try:
                        signing_time = signing_time.isoformat()
                    except Exception:
                        signing_time = str(signing_time)

                timestamp_validity = getattr(result, 'timestamp_validity', None)
                if timestamp_validity is not None:
                    try:
                        timestamp_validity = timestamp_validity.isoformat()
                    except Exception:
                        timestamp_validity = str(timestamp_validity)

                sign_details = {
                    'filename': f.get('filename'),
                    'is_valid': is_valid,
                    'intact': bool(getattr(result, 'intact', False)),
                    'docmdp_ok': bool(getattr(result, 'docmdp_ok', False)),
                    'modifications': str(getattr(result, 'modifications', None)),
                    'signer_cert': signer_cert,
                    'signer_common_name': signer_cn,
                    'signing_time': signing_time,
                    'timestamp_validity': timestamp_validity,
                }
            except Exception:
                sign_details = {'filename': f.get('filename'), 'error': 'Gagal mengurai hasil validasi.'}

    except Exception as e:
        flash(f"Gagal memverifikasi signature: {e}", "danger")

    finally:
        cur.close(); conn.close()
        if sign_details:
            session['sign_details'] = sign_details
        else:
            session.pop('sign_details', None)

    return redirect(url_for('files_list'))

@app.route('/sign-file/<int:file_id>', methods=['GET', 'POST'])
@login_required
def sign_file(file_id: int):
    owner_id = session['user_id']
    conn = get_db(); cur = conn.cursor(dictionary=True)
    cur.execute("SELECT id, owner_id, filename, signed FROM encrypted_files WHERE id=%s", (file_id,))
    f = cur.fetchone()
    if not f:
        flash('File tidak ditemukan.', 'danger')
        cur.close(); conn.close()
        return redirect(url_for('files_list'))

    if f['owner_id'] != owner_id:
        flash('Hanya owner file yang dapat menandatangani file ini.', 'danger')
        cur.close(); conn.close()
        return redirect(url_for('files_list'))
    
    if f['signed']:
        flash('File ini sudah ditandatangani sebelumnya.', 'warning')
        cur.close(); conn.close()
        return redirect(url_for('files_list'))

    original_path = os.path.join(UPLOAD_FOLDER, f['filename'])

    if request.method == 'POST':
        key_password = (request.form.get('key_password') or '').strip()

        if not key_password:
            flash('Passphrase untuk key privat diperlukan.', 'warning')
            cur.close(); conn.close()
            return redirect(url_for('files_list'))

        if not os.path.exists(original_path):
            flash('File asli tidak ditemukan di folder uploads. Tidak dapat menandatangani.', 'warning')
            cur.close(); conn.close()
            return redirect(url_for('files_list'))

        # Try to load encrypted private key blob from mongo_keys collection.
        try:
            cur.execute('SELECT username FROM users WHERE id=%s', (owner_id,))
            u = cur.fetchone()
            username = u['username'] if u else f'user{owner_id}'
        except Exception:
            username = f'user{owner_id}'

        private_key_obj = None
        cert = None

        doc = mongo_keys.find_one({"user_id": owner_id})
        if doc and doc.get('encrypted_private_key'):
            try:
                enc_blob_b64 = doc['encrypted_private_key']
                enc_blob = base64.b64decode(enc_blob_b64)
                salt = enc_blob[:16]
                iv = enc_blob[16:32]
                ciphertext = enc_blob[32:]

                kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=390000)
                aes_key = kdf.derive(key_password.encode())

                cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
                decryptor = cipher.decryptor()
                padded_private_pem = decryptor.update(ciphertext) + decryptor.finalize()
                padding_len = padded_private_pem[-1]
                private_pem = padded_private_pem[:-padding_len]

                private_key_obj = serialization.load_pem_private_key(private_pem, password=None)
                # create a self-signed cert (in-memory) for signing purposes
                subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, username)])
                cert = (
                    x509.CertificateBuilder()
                    .subject_name(subject)
                    .issuer_name(issuer)
                    .public_key(private_key_obj.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(datetime.utcnow() - timedelta(days=1))
                    .not_valid_after(datetime.utcnow() + timedelta(days=3650))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                    .sign(private_key_obj, hashes.SHA256())
                )
            except Exception as e:
                flash(f'Gagal decrypt private key dari database: {e}', 'danger')
                cur.close(); conn.close()
                return redirect(url_for('files_list'))
        else:
            # No key in DB — generate new keypair and store encrypted blob in mongo
            try:
                private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, username)])
                cert = (
                    x509.CertificateBuilder()
                    .subject_name(subject)
                    .issuer_name(issuer)
                    .public_key(private_key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(datetime.utcnow() - timedelta(days=1))
                    .not_valid_after(datetime.utcnow() + timedelta(days=3650))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                    .sign(private_key, hashes.SHA256())
                )

                # Serialize private pem and encrypt with passphrase-derived AES key
                private_pem = private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                )
                salt = os.urandom(16)
                kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=390000)
                aes_key = kdf.derive(key_password.encode())
                iv = os.urandom(16)
                cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
                encryptor = cipher.encryptor()
                padding_len = 16 - (len(private_pem) % 16)
                padded = private_pem + bytes([padding_len]) * padding_len
                ciphertext = encryptor.update(padded) + encryptor.finalize()
                encrypted_blob = base64.b64encode(salt + iv + ciphertext)

                mongo_keys.insert_one({
                    "user_id": owner_id,
                    "encrypted_private_key": encrypted_blob,
                    "created_at": datetime.utcnow()
                })

                private_key_obj = private_key
            except Exception as e:
                flash(f'Gagal membuat dan menyimpan keypair: {e}', 'danger')
                cur.close(); conn.close()
                return redirect(url_for('files_list'))
            
        try:
            timestamp = int(time.time() * 1000)
            signed_filename = f'signed_{f["filename"]}'
            signed_path = os.path.join(SIGNED_FOLDER, signed_filename)

            # --- CERT & PRIVATE KEY HARUS PEM, BUKAN DER ---
            cert_pem = cert.public_bytes(serialization.Encoding.PEM)
            key_pem = private_key_obj.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )

            cert_path = "temp_cert.pem"
            with open(cert_path, "wb") as f:
                f.write(cert_pem)

            # simpan private key PEM ke file sementara
            key_path = "temp_key.pem"
            with open(key_path, "wb") as f:
                f.write(key_pem)

            # Load PEM untuk pyhanko 0.26
            signing_cert = load_cert_from_pemder(cert_path)
            signing_key = load_private_key_from_pemder(key_path, passphrase=None)

            # SimpleSigner tanpa cert_registry
            signer = SimpleSigner(
                signing_cert=signing_cert,
                signing_key=signing_key,
                cert_registry=None,
            )

            # Metadata tanda tangan
            sig_meta = PdfSignatureMetadata(
                field_name='Signature1',
                reason='File signed by owner',
                location='Organization',
                name=username,
            )

            pdf_signer = PdfSigner(
                signature_meta=sig_meta,
                signer=signer
            )

            # Proses signing PDF
            with open(original_path, "rb") as inf, open(signed_path, "wb") as outf:
                writer = IncrementalPdfFileWriter(inf, strict=False)
                writer.enforce_xref_streams = False
                writer.allow_hybrid_xref = True
                pdf_signer.sign_pdf(writer, output=outf)

            flash(f'File berhasil ditandatangani: {signed_filename}', 'success')
            try:
                cur.execute("""
                    UPDATE encrypted_files
                    SET signed=1
                    WHERE id=%s
                """, (file_id,))
                conn.commit()
            except Exception as log_error:
                flash(f'Tidak dapat memperbarui status tanda tangan di database: {log_error}', 'warning')
                pass
            cur.close(); conn.close()
            return send_from_directory(SIGNED_FOLDER, signed_filename, as_attachment=True)

        except Exception as e:
            flash(f'Gagal menandatangani file: {e}', 'danger')
            cur.close(); conn.close()
            return redirect(url_for('files_list'))

    return render_template('sign_file.html', file=f)

@app.route('/cancel_verify/<int:file_id>', methods=['POST'])
@login_required
def cancel_verify_file(file_id):
    """Batalkan verifikasi file oleh consultant"""
    consultant_id = session['user_id']
    conn = get_db()
    cur = conn.cursor(dictionary=True)
    
    cur.execute("""
        SELECT 
            ef.verified,
            u.username AS requester_name
        FROM encrypted_files ef
        JOIN access_requests ar ON ar.file_id = ef.id
        JOIN users u ON ar.requester_id = u.id
        WHERE ef.id = %s and ar.requester_id = %s AND ar.status = 'approved'
    """, (file_id, consultant_id))

    f = cur.fetchone()
    is_verified = f['verified']
    verified_by = f['requester_name']
    cur.close()
    conn.close()
    
    if not is_verified:
        flash('File belum diverifikasi.', 'warning')
    else:
        try:
            conn = get_db()
            cur = conn.cursor()
            cur.execute("""
                UPDATE encrypted_files
                SET verified=0, verified_by_id=NULL
                WHERE id=%s
            """, (file_id,))
            conn.commit()
            cur.close()
            conn.close()
            flash('Verifikasi file dibatalkan.', 'success')
            is_verified = False
        except Exception as e:
            flash(f'Gagal membatalkan verifikasi file: {e}')

    return redirect(url_for('my_access'))

# -------------------------
# Share file
# -------------------------
@app.route('/share/<int:file_id>', methods=['POST'])
@login_required
def share_file(file_id: int):
    shared_user_id = request.form.get('shared_with_user_id', type=int)
    if not shared_user_id:
        flash('Pilih pengguna untuk berbagi file.')
        return redirect(url_for('files_list'))

    if shared_user_id == session['user_id']:
        flash('Tidak bisa berbagi file ke diri sendiri.')
        return redirect(url_for('files_list'))

    conn = get_db(); cur = conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT id, owner_id FROM encrypted_files WHERE id=%s", (file_id,))
        f = cur.fetchone()
        if not f:
            flash('File tidak ditemukan.')
            return redirect(url_for('files_list'))
        if f['owner_id'] != session['user_id']:
            flash('Anda tidak berhak membagikan file ini.')
            return redirect(url_for('files_list'))

        # Cek apakah sudah pernah dibagikan
        cur.execute("SELECT 1 FROM shared_files WHERE file_id=%s AND shared_user_id=%s", (file_id, shared_user_id))
        exists = cur.fetchone() is not None
        if exists:
            flash('File sudah dibagikan ke pengguna tersebut.')
            return redirect(url_for('files_list'))

        cur2 = conn.cursor()
        cur2.execute(
            "INSERT INTO shared_files (owner_id, file_id, shared_user_id) VALUES (%s,%s,%s)",
            (session['user_id'], file_id, shared_user_id)
        )
        conn.commit()
        cur2.close()
        flash('File berhasil dibagikan.')
    except Exception as e:
        flash(f'Gagal membagikan file: {e}')
    finally:
        cur.close(); conn.close()
    return redirect(url_for('files_list'))

@app.route('/download/<int:file_id>', methods=['GET', 'POST'])
@login_required
def download_file(file_id: int):
    conn = get_db(); cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM encrypted_files WHERE id=%s", (file_id,))
    f = cur.fetchone()
    if not f:
        cur.close(); conn.close()
        flash('File tidak ditemukan.')
        return redirect(url_for('files_list'))
    
    # Cek authorization
    allowed = (f['owner_id'] == session['user_id'])
    if not allowed:
        cur.execute("SELECT 1 FROM shared_files WHERE file_id=%s AND shared_user_id=%s", (file_id, session['user_id']))
        allowed = cur.fetchone() is not None

    cur.close(); conn.close()
    if not allowed:
        flash('Anda tidak memiliki akses ke file ini.')
        return redirect(url_for('files_list'))

    if request.method == 'POST':
        algorithm = f['algorithm']
        ciphertext = f['ciphertext']
        iv = f['iv']
        key = request.form.get('decrypt_key', '').strip()
        
        if not key:
            flash('Key dekripsi wajib diisi.')
            return redirect(url_for('files_list'))

        try:
            if algorithm == 'AES':
                plaintext, dec_time = aes_decrypt_bytes(ciphertext, key, iv)
            elif algorithm == 'DES':
                plaintext, dec_time = des_decrypt_bytes(ciphertext, key, iv)
            elif algorithm == 'RC4':
                plaintext, dec_time = rc4_decrypt_bytes(ciphertext, key)
            else:
                flash('Algoritma tidak dikenal.')
                return redirect(url_for('files_list'))
            
            try:
                conn = get_db(); cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO logs (user_id, file_id, operation, algorithm, duration)
                    VALUES (%s,%s,%s,%s,%s)
                    """,
                    (session['user_id'], file_id, 'decrypt', algorithm, dec_time)
                )
                conn.commit()
                cur.close(); conn.close()
            except Exception as log_error:
                print(f"Warning: Could not save decrypt log: {log_error}")
                pass
            
            filename = f['filename']
            base_name, ext = os.path.splitext(filename)
            timestamp = int(time.time() * 1000)
            decrypted_filename = f"decrypted_{timestamp}_{base_name}{ext}"
            decrypted_path = os.path.join(DECRYPTED_FOLDER, decrypted_filename)

            with open(decrypted_path, 'wb') as df:
                df.write(plaintext)
            
            try:
                conn = get_db(); cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO decrypted_files (encrypted_id, user_id, decrypted_filename, dec_time)
                    VALUES (%s,%s,%s,%s)
                    """,
                    (file_id, session['user_id'], decrypted_filename, dec_time)
                )
                conn.commit()
                cur.close(); conn.close()
            except Exception as db_error:
                flash(f"Tidak dapat menyimpan ke decrypted_files: {db_error}")
                pass
            
            flash(f'File berhasil didekripsi: {filename}')
            return send_from_directory(DECRYPTED_FOLDER, decrypted_filename, as_attachment=True, download_name=filename)
            
        except ValueError as ve:
            flash(f'Key salah atau file corrupt: {str(ve)}')
            return redirect(url_for('files_list'))
        except Exception as e:
            flash(f'Gagal mendekripsi file: {str(e)}')
            return redirect(url_for('files_list'))
    
    stored_name = f.get('stored_filename') or f.get('filename')
    return send_from_directory(ENCRYPTED_FOLDER, stored_name, as_attachment=True)

# -------------------------
# Profile Image Preview 
# -------------------------
@app.route('/profile_image_preview')
@login_required
def profile_image_preview():
    conn = get_db(); cur = conn.cursor(dictionary=True)    
    cur.execute("SELECT profile_file_id FROM users WHERE id=%s", (session['user_id'],))
    user = cur.fetchone()
    
    if not user or not user['profile_file_id']:
        cur.close(); conn.close()
        return redirect(url_for('profile'))
    
    # Ambil data file terenkripsi
    cur.execute("SELECT * FROM encrypted_files WHERE id=%s", (user['profile_file_id'],))
    encrypted_file = cur.fetchone()
    cur.close(); conn.close()
    if not encrypted_file:
        return redirect(url_for('profile'))

    algorithm = encrypted_file['algorithm']
    ciphertext = encrypted_file['ciphertext']
    iv = encrypted_file['iv']

    key = session.get(f'profile_key_{algorithm}')
    if not key:
        return redirect(url_for('profile'))
        
    try:
        if algorithm == 'AES':
            plaintext, dec_time = aes_decrypt_bytes(ciphertext, key, iv)
        elif algorithm == 'DES':
            plaintext, dec_time = des_decrypt_bytes(ciphertext, key, iv)
        elif algorithm == 'RC4':
            plaintext, dec_time = rc4_decrypt_bytes(ciphertext, key)
        else:
            return redirect(url_for('profile'))
        
        try:
            conn = get_db(); cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO logs (user_id, file_id, operation, algorithm, duration)
                VALUES (%s,%s,%s,%s,%s)
                """,
                (session['user_id'], user['profile_file_id'], 'decrypt', algorithm, dec_time)
            )
            conn.commit()
            cur.close(); conn.close()
        except Exception as log_error:
            flash(f"Tidak dapat menyimpan log: {log_error}")
            pass  

        filename = encrypted_file['filename']
        ext = os.path.splitext(filename)[1].lower()
        mime_types = {
            '.jpg': 'image/jpeg',
            '.jpeg': 'image/jpeg',
            '.png': 'image/png',
            '.gif': 'image/gif',
            '.webp': 'image/webp'
        }
        mime_type = mime_types.get(ext, 'image/jpeg')
        return Response(plaintext, mimetype=mime_type)
    except Exception as e:
        flash(f"Tidak dapat menampilkan gambar profil: {e}")
        return redirect(url_for('profile'))

if __name__ == '__main__':
    app.run(debug=True)
