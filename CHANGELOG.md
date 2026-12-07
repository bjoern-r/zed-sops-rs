# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.0] - 2026-12-07

### Added

- Support for `*.sops.md` and `*.sops.txt` files (sops `binary` store). The file on disk is a JSON envelope and the decrypted buffer is the raw text, byte for byte. All existing features work on them: hover to decrypt, inline decrypted values, *Decrypt for editing*, re-encryption (keeps the data key and recipients), save protection, diagnostics (`decrypt-failed`, `malformed-ciphertext`, `plaintext-value`, `decrypted-buffer`) and the `.sops.yaml` creation-rule quick fix.
  - Detection is by file name only. Ordinary `.md` and `.txt` files are ignored.
  - An empty `"data": ""` (sops leaves empty files unencrypted) is not flagged as `plaintext-value`.
  - `extension.toml` now lists the `Markdown` and `Plain Text` languages, so Zed starts the server for them.
  - README: new "Markdown and text files" section and formatter examples for both languages.
  - 3 new unit tests and 19 new end-to-end checks (47 in total).
- `install.sh`: toolchain-free local installation from the Docker build output. It adds the `[lib]` section Zed needs and clears Zed's extension index cache.
- `CHANGELOG.md`, including a reconstruction of the 0.1.0 release.

### Fixed

- The Docker `artifacts` target now also exports `extension.toml`, so `install.sh` works on a fresh checkout.
- `install.sh` used a `dist/zed-sops-rs/` path that does not match the flat `dist/` layout.

## [0.1.0] - 2026-11-04

Initial release (never tagged or published).

### Added

- **Zed extension** (`zed-sops`, compiled to `wasm32-wasip2`): a thin launcher that finds `sops-ls` (`lsp.sops-ls.binary.path`, then `PATH`, then a release download), starts it with the user's shell environment and passes the settings through. The language server is registered for YAML, JSON, JSONC, INI and Env (dotenv).
- **Language server** (`sops-ls`, native Rust, LSP over stdio). It performs no cryptography: every operation shells out to the `sops` CLI (3.9 or newer), so age, PGP, cloud KMS, Azure Key Vault, HashiCorp Vault and key groups work as they do on the command line.
- **Formats:** YAML, JSON/JSONC, dotenv and INI, with position-aware key paths so every value maps to its entry in the decrypted tree. Format is detected from the language id, falling back to the file name.
- **Hover to decrypt:** shows the key path, the value type and the decrypted value of any `ENC[...]` token. Hovering the `sops` block shows the metadata: sops version, last-modified date, recipients per key type, encryption rules and a count of encrypted and plaintext values. Results are cached per content hash.
- **Inline decrypted values:** the code action *SOPS: Show decrypted values inline* toggles inlay hints (off by default, setting `inlayHints`).
- **Edit secrets in place:** *SOPS: Decrypt for editing*, *SOPS: Re-encrypt* and *SOPS: Discard changes*. Re-encryption drives `sops edit` non-interactively, so the data key, recipients and settings are kept, and no `.sops.yaml` or encryption-side key access is needed. Plaintext is validated (YAML, JSON) before sops is called, so invalid input cannot trap `sops edit` in its editor loop.
- **Save protection** in three layers, none of which writes plaintext through the server: a `textDocument/formatting` result (use `sops-ls` as the last formatter) or a `source.sops.encrypt` code action for `code_actions_on_format`, then `willSaveWaitUntil`, then a `didSave` fallback that re-encrypts the file on disk with an atomic rename. The last ciphertext of each file is remembered, so undoing back to plaintext is protected too.
- **Encrypt new files:** a plaintext file that matches a `creation_rules` `path_regex` in the nearest `.sops.yaml` gets a warning and the quick fix *SOPS: Encrypt file using .sops.yaml*. Catch-all rules are ignored on purpose.
- **Maintenance actions:** *SOPS: Update keys from .sops.yaml* (`sops updatekeys -y`) and *SOPS: Rotate data key* (`sops rotate -i`).
- **Diagnostics** (source `sops`): `decrypt-failed` (including MAC mismatch, surfaced on open with `verifyOnOpen`), `malformed-ciphertext`, `plaintext-value` (respects `unencrypted_suffix`, `encrypted_suffix`, `unencrypted_regex` and `encrypted_regex`), `decrypted-buffer` and `should-be-encrypted`.
- **Settings:** `sopsPath`, `hoverDecrypt`, `inlayHints`, `encryptOnSave`, `verifyOnOpen`, `timeoutSecs` and `env`, read from `initializationOptions` or `didChangeConfiguration`, bare or under a `sops` key.
- **Safety properties:** sops calls are serialised so at most one PIN prompt appears, every call has a timeout and is killed on drop, plaintext only travels through pipes, and plaintext is never logged or shown in messages. The negotiated position encoding (UTF-8 or UTF-16) is respected.
- **Tests:** unit tests for the scanner, rule matching and position mapping, and an end-to-end LSP client (`sops-ls/tests/e2e.py`, 28 checks) that runs against real sops and age.
- **Build and release:** a multi-stage `Dockerfile` (`artifacts` for a static musl `sops-ls` plus `extension.wasm`, `test` for unit and e2e tests) and a GitHub release workflow that builds per-platform archives (`sops-ls-<target>.tar.gz`, `.zip` on Windows) and runs the e2e tests.

### Changed

- Repository URL, author and licence details updated after the initial import (`d2ead1b`).

