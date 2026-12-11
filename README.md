# CareerOS

Independent, local-first job-search workspace inspired by the public feature description of J.O.B.S. No ApplyAI dependency or upstream code copied.

## Run
Python 3.11+ recommended. No Docker.

```sh
python -m venv .venv
# macOS/Linux: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Enter a passphrase of at least 12 characters at the terminal, then open the printed local URL. Default data path is ~/.careeros/vault.sqlite3. Use a strong unique passphrase; there is no password recovery in V0.1.

V0.1 scope: AES-GCM encrypted job records, scrypt key derivation, employer Greenhouse/Lever ingestion, manual job entry, candidate-reviewed application pipeline, stage history, notes, follow-up drafts and CSV export. The SQLite schema and record identifiers are not encrypted. CSV exports are plaintext. Provider requests reveal the board slug and network metadata. No background polling, automatic submission or email sending. No cloud AI or desktop installer yet.

Reference: https://github.com/jobopportunitybuildersystem/jobs (public feature description only; independent implementation).
Tests: python -m unittest discover -s tests -v
