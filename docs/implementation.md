# Scope and evidence

V0.1: independent Python local browser application, encrypted record vault, explicit public employer fetch and preview, application tracking and history, pasted recruiter message review, follow-up draft, plaintext CSV export.

Source behavior reference: https://github.com/jobopportunitybuildersystem/jobs README. No upstream code copied. No ApplyAI dependencies.

Not implemented: scheduled ingestion, real mailbox connection, CV import/builder, interview practice, local/cloud AI, SQLCipher full database encryption, MFA, recovery key, native desktop shell, signed installers, localization. No parity claim.

Acceptance pending: actual CI and real public source access; cross-platform test; independent security review. User data is local; only explicitly selected employer board slug is sent to its provider. Encrypted payloads do not hide SQLite metadata. Back up the closed vault file and keep passphrase safe. Browser startup token is sensitive. Plaintext CSV is not encrypted.
