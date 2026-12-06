# Secure Vault Agent

An open-source Gradio app that encrypts/decrypts files and secure text messages.
It is designed to launch from Google Colab and can also run locally.

## Security design

- AES-256-GCM authenticated encryption detects modifications and wrong keys.
- A fresh random salt and nonce are generated for every encryption.
- Passphrases derive keys locally with scrypt; no encryption key is stored.
- Files are limited to 25 MiB and messages to 1 MiB.
- Encrypted files use a versioned `.taenc` envelope. Encrypted messages use a
  `TAENC1:` Base64 token.
- The app does not call an AI model or send content to an AI provider. The
  "agent" is a transparent local workflow orchestrator, not a generative AI.
- Files are held in memory during processing, then returned as downloads.
  The app removes its temporary result files when the process exits. Gradio
  and the operating system may cache data during the session; do not treat
  this demo as secure storage.

**Public Colab warning:** the notebook creates an unauthenticated, temporary
Gradio share URL. Anyone with that URL may use the app, and inputs are sent to
the Colab runtime for processing. Use test data only through the public URL.
For sensitive material, run locally or deploy behind authentication in an
environment you control. Share the passphrase with the intended recipient
over a different trusted channel. Losing the passphrase makes recovery
impossible.

## Run in Google Colab

Open [the Colab notebook](notebooks/secure_vault_colab.ipynb), run its cells
in order, and open the temporary Gradio URL it prints. The URL is not a
permanent deployment.

## Run locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open the local URL printed by Gradio. The local app does not expose a public
link unless you explicitly add `share=True` to `launch()`.

## Verify

```powershell
python -m unittest discover -s tests -v
```

## Limitations

This is a demo, not a managed secrets platform. It does not provide user
accounts, key recovery, recipient identity verification, secure key exchange,
or a persistent encrypted vault. Do not reuse passphrases or paste them into
the same channel as the encrypted message.
