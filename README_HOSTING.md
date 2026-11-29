# Hosting the Secure File Encryption Tool

This bundle contains the Streamlit interface and deployment requirements.
Copy `app.py` into your existing repository's `src/` directory. Keep your
existing cryptographic modules alongside it.

## Required repository layout

file-text-encryption-tool/
├── requirements.txt
└── src/
    ├── app.py
    ├── files_crypto.py
    ├── files_crypto_gcm.py
    ├── aes.py
    ├── sha256.py
    ├── hmac_sha256.py
    ├── pbkdf2.py
    ├── modes.py
    └── aes_gcm.py


The exact CBC module dependencies should remain the same as in your tested
repository. Do not replace your cryptographic modules with files from this
hosting bundle.

## Run locally

From the repository root:


python3 -m pip install -r requirements.txt
streamlit run src/app.py


## Deploy on Streamlit Community Cloud

1. Push `requirements.txt` and `src/app.py` to your GitHub repository.
2. Open https://share.streamlit.io/ and sign in with GitHub.
3. Choose **Create app** and select your repository and branch.
4. Set the main file path to `src/app.py`.
5. Deploy.

## Security notes

- This is an educational, unaudited demo, not a production file-handling service.
- Use only non-sensitive test files in a public hosted demo.
- The app processes uploaded file bytes and passwords on the hosting server.
- Temporary working files are cleaned up after each operation, but that does not
  guarantee erasure from memory, logs, backups, or the hosting provider's systems.
- Do not log passwords or file contents.
- The app uses your existing CBC and GCM implementations; test both modes locally
  before publishing.
