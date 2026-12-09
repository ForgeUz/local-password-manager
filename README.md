# Vault Crypto

A local-first password manager for Linux and Android. The vault is a single encrypted file on the device; there is no server, no sync relay and no telemetry. Built with Flutter and libsodium (via dart:ffi).

[![Security Verification](https://github.com/ForgeUz/local-password-manager/actions/workflows/security.yml/badge.svg)](https://github.com/ForgeUz/local-password-manager/actions/workflows/security.yml)

## Features

- Per-entry keys: each entry has its own random key, wrapped under a key derived from the master password (Argon2id).
- Duress vault: a second password opens a separate, plausible-looking vault inside the same file.
- Second factors folded into key derivation: TOTP and FIDO2 hardware key.
- Shamir recovery kit: split the master key into N shares, any K restore it, fully offline.
- Built-in TOTP generator, security tiers per entry (Standard / Sensitive / Critical), local password health dashboard.
- Android Autofill service and passkey support; optional device-to-device sync over Bluetooth (Android only).
- Linux: sensitive clipboard hint, global hotkey (X11 and Wayland), seccomp deny-list for debugger-style syscalls.

## Security model

- No cloud. The only network use is opt-in breach monitoring (5-char SHA-1 prefix lookup or an offline corpus).
- No home-made crypto: all primitives come from libsodium.
- Zero recovery by design: if you lose the master password and the Shamir shares, the data is gone.
- Android manifest sets `allowBackup=false`.
- Details: [AUDIT_PACKAGE/CRYPTO_SPEC.md](AUDIT_PACKAGE/CRYPTO_SPEC.md) (file format, KDF, key hierarchy), [AUDIT_PACKAGE/THREAT_MODEL.md](AUDIT_PACKAGE/THREAT_MODEL.md), [SECURITY.md](SECURITY.md) (policy and reporting).

## Quick start

Linux (Debian/Ubuntu, see `linux/DEPS.md`):

```bash
sudo apt install clang cmake ninja-build pkg-config libgtk-3-dev liblzma-dev \
  libsodium-dev libseccomp-dev libx11-dev libxtst-dev \
  libayatana-appindicator3-dev libglib2.0-dev
flutter pub get
flutter run -d linux
./install_linux.sh      # release build, installs to /opt/vault_crypto
./build_linux.sh        # release build + SHA256 in build_hash.txt
```

Android (minSdk 31; see `android/DEPS.md`). Prebuilt libsodium for arm64-v8a and armeabi-v7a is committed; `./build_android_sodium.sh` rebuilds it with your NDK.

```bash
flutter build apk --release
adb install build/app/outputs/flutter-apk/app-release.apk
```

Tests and checks:

```bash
flutter test
flutter analyze
dart run tool/mutation_campaign.dart
```

See [TESTING.md](TESTING.md) for the test, mutation and fuzzing tools. CI: `.github/workflows/security.yml`.

## Layout

```
lib/src/crypto/   vault format, key hierarchy, libsodium FFI
lib/src/coercion/ duress vault, canaries, shred
lib/src/sync/     Noise-based pairing and sync (Android)
lib/src/security/ tiers, recovery, breach monitor
android/ linux/   platform code (autofill, passkeys, tray, hotkeys)
test/ tool/       tests, fuzzers, mutation campaign
AUDIT_PACKAGE/    crypto spec, threat model, known limitations
```

## Status

- Development build: the Android applicationId is still `com.example.vault_crypto`.
- Pre-audit: only internal checks have been done; no external cryptographic audit yet. See [SECURITY_AUDIT.md](SECURITY_AUDIT.md).
- Limitations: see [AUDIT_PACKAGE/KNOWN_LIMITATIONS.md](AUDIT_PACKAGE/KNOWN_LIMITATIONS.md). Main ones: someone holding both passwords defeats the duress vault, sync needs both devices online and is Android only, tiers are advisory, the UI model keeps passwords as Dart strings, first pairing (TOFU) is open to a man-in-the-middle.

## License

MIT, see [LICENSE](LICENSE). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).
