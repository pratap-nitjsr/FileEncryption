# File Encryption and Decryption

Small demo that encrypts uploaded files with AES-GCM and optionally wraps the AES key using a recipient RSA public key (RSA-OAEP). This repository now includes a simple web UI for:
- uploading and encrypting files (`/`)
- downloading the encrypted blob (`/files/<id>`)
- decrypting and downloading the plaintext (`/decrypt/<id>`)
Quickstart

1. Create a virtualenv and install deps:
```powershell
python -m venv venv; .\venv\Scripts\Activate.ps1; pip install -r requirements.txt
```
2. Run the app:

```powershell
python app.py
```
3. Open http://127.0.0.1:5000/ and upload a file.

How it works

- Upload: the server generates a random 32-byte AES key, encrypts the file using AES-GCM, and stores the ciphertext in `storage/<uuid>.dat` with metadata in `storage/<uuid>.meta`.
- Key handling:
	- If you provide a recipient public key (PEM) when uploading, the AES key is wrapped with RSA-OAEP and the wrapped key (base64) is stored in the metadata as `enc_key`.
	- If you do not provide a recipient public key, the AES key is stored (base64) directly in `enc_key` in the metadata (this is less secure and intended for demo/testing).
Download and decrypt

- Download encrypted file: visit `/files/<id>` (there is a link on the upload result page).
- Decrypt & download plaintext: visit `/decrypt/<id>` (there is a "Decrypt" button on the upload result page). The decrypt page accepts either:
	- a private key file (PEM) uploaded via the form (this will RSA-unwrap the stored `enc_key`), or
	- a base64-encoded symmetric AES key pasted into the `sym_key` field.

If the upload used a recipient public key, you must provide the corresponding private key to unwrap the AES key. If the upload did not use a recipient public key, you can paste the base64 `enc_key` from the metadata into the `sym_key` field.
Files added

- `templates/decrypt.html` — page to submit a private key or paste a base64 key and trigger decryption.
- `static/style.css` — small stylesheet used by the UI.

Security notes

- This is an educational demo. Do NOT use as-is in production. At minimum:
	- Serve over HTTPS
	- Protect upload/download/decrypt endpoints with authentication and access controls
	- Do not expose raw symmetric keys in unprotected metadata
	- Add rate limiting and audit logging
