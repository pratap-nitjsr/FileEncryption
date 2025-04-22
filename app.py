import os
import io
import json
import uuid
from pathlib import Path
from flask import Flask, request, render_template, send_file, redirect, url_for, flash
from werkzeug.utils import secure_filename
from crypto import generate_rsa_keypair, rsa_encrypt, rsa_decrypt, aes_encrypt, aes_decrypt, b64, ub64

BASE = Path(__file__).resolve().parent
STORAGE = BASE / 'storage'
STORAGE.mkdir(exist_ok=True)

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 200 * 1024 * 1024
app.secret_key = os.environ.get('FLASK_SECRET', 'dev-secret')


def send_file_attachment(path_or_file, download_name=None, **kwargs):
    """Compatibility wrapper for Flask/Werkzeug versions that use either
    `download_name` (newer) or `attachment_filename` (older) parameter names.
    """
    try:
        # Preferred name in modern Flask/Werkzeug
        return send_file(path_or_file, download_name=download_name, **kwargs)
    except TypeError:
        # Fallback for older versions
        return send_file(path_or_file, attachment_filename=download_name, **kwargs)


@app.route('/')
def index():
    return render_template('upload.html')


@app.route('/keys/generate', methods=['GET'])
def gen_keys():
    priv, pub = generate_rsa_keypair()
    return (priv, pub)


@app.route('/upload', methods=['POST'])
def upload():
    f = request.files.get('file')
    if not f:
        flash('No file')
        return redirect(url_for('index'))

    mode = request.form.get('mode')
    recipient_pub = request.files.get('recipient_pub')
    data = f.read()
    file_id = str(uuid.uuid4())
    filename = secure_filename(f.filename or 'file')

    key = os.urandom(32)
    nonce, ciphertext = aes_encrypt(key, data)

    meta = {
        'id': file_id,
        'filename': filename,
        'nonce': b64(nonce),
        'enc_key': None,
        'mode': mode or 'hybrid',
    }

    if recipient_pub and recipient_pub.filename:
        pub_pem = recipient_pub.read()
        enc_key = rsa_encrypt(pub_pem, key)
        meta['enc_key'] = b64(enc_key)
    else:
        meta['enc_key'] = b64(key)

    (STORAGE / f'{file_id}.dat').write_bytes(ciphertext)
    (STORAGE / f'{file_id}.meta').write_text(json.dumps(meta))

    return render_template('download.html', id=file_id, meta=meta)


@app.route('/files/<file_id>')
def get_file(file_id):
    p = STORAGE / f'{file_id}.dat'
    meta_p = STORAGE / f'{file_id}.meta'
    if not p.exists() or not meta_p.exists():
        return 'Not found', 404
    meta = json.loads(meta_p.read_text())
    return send_file_attachment(p, download_name=meta.get('filename', file_id), as_attachment=True)


@app.route('/key/<file_id>', methods=['GET', 'POST'])
def get_key(file_id):
    meta_p = STORAGE / f'{file_id}.meta'
    if not meta_p.exists():
        return 'Not found', 404
    meta = json.loads(meta_p.read_text())
    if request.method == 'GET':
        return json.dumps({'enc_key': meta['enc_key'], 'nonce': meta['nonce'], 'mode': meta['mode']})
    else:
        priv = request.files.get('private')
        if not priv or not priv.filename:
            return 'private key required', 400
        priv_pem = priv.read()
        if not priv_pem or len(priv_pem.strip()) == 0:
            return 'private key file is empty', 400
        enc_key = ub64(meta['enc_key'])
        try:
            key = rsa_decrypt(priv_pem, enc_key)
        except Exception as e:
            return f'decryption failed: {str(e)}', 400
        return send_file_attachment(io.BytesIO(key), download_name=f'{file_id}.key', as_attachment=True)


@app.route('/decrypt/<file_id>', methods=['GET', 'POST'])
def decrypt_file(file_id):
    p = STORAGE / f'{file_id}.dat'
    meta_p = STORAGE / f'{file_id}.meta'
    if not p.exists() or not meta_p.exists():
        return 'Not found', 404
    meta = json.loads(meta_p.read_text())

    if request.method == 'GET':
        return render_template('decrypt.html', id=file_id, meta=meta)

    # POST: attempt to obtain symmetric key either via provided private key or via provided base64 symmetric key
    try:
        priv = request.files.get('private')
        sym_key_b64 = request.form.get('sym_key')
        enc_key_b64 = meta.get('enc_key')

        if priv and priv.filename:
            priv_pem = priv.read()
            if not priv_pem or len(priv_pem.strip()) == 0:
                raise ValueError("Private key file is empty")
            enc_key = ub64(enc_key_b64)
            key = rsa_decrypt(priv_pem, enc_key)
        elif sym_key_b64 and sym_key_b64.strip():
            key = ub64(sym_key_b64.strip())
        else:
            # fallback: treat stored enc_key as the raw symmetric key (it will be b64 of the key when no recipient pub was provided)
            key = ub64(enc_key_b64)

        ciphertext = p.read_bytes()
        nonce = ub64(meta['nonce'])
        plaintext = aes_decrypt(key, nonce, ciphertext)

        return send_file_attachment(io.BytesIO(plaintext), download_name=meta.get('filename', file_id), as_attachment=True)
    except Exception as e:
        flash('Decryption failed: ' + str(e))
        return redirect(url_for('decrypt_file', file_id=file_id))


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
