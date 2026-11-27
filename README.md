# HushboxCore

The encryption core of [Hushbox](https://hushboxapp.com), an encrypted photo and video
vault for iPhone and iPad, and `hbx-decrypt`, a small command-line tool that opens a
Hushbox vault without the app.

The app is closed source. Everything that touches your files' keys is here, with the
tests it ships with, so you can check that the vault does what the app says, and read
your files even if the app or the company behind it disappears.

- [DESIGN.md](DESIGN.md): the security design and the on-disk format, the contract the
  code is tested against
- `Sources/HushboxCore`: the library the app uses, unchanged
- `Sources/hbx-decrypt`: the decryptor
- `Tests`: 46 tests, including tampering, truncation, wrong keys and hostile backups
- `Examples/sample-vault`: a tiny vault you can open with the key below

## In short

- AES-256-GCM for every file, the index (names, dates, albums) and the keys. Files are
  encrypted in 1 MiB chunks, each bound to its file, its position and whether it is last.
- The passcode goes through PBKDF2-HMAC-SHA512 (600 000 iterations) and is mixed with a
  device secret that never leaves the iPhone, so a stolen backup can't be attacked by
  guessing passcodes.
- A 128-bit recovery key, shown once, opens the vault on any device. It is the only thing
  that opens the iCloud backup.
- Only Apple's own cryptography (CryptoKit, CommonCrypto, Security). No custom ciphers,
  no third-party dependencies, no network code.

## Build and test

Needs macOS 14 or later and Xcode 16 or later (Swift 6).

```bash
swift test
swift build -c release
```

The decryptor is then at `.build/release/hbx-decrypt`.

## Try it on the sample vault

```bash
swift run hbx-decrypt Examples/sample-vault /tmp/hushbox-out
```

At the prompt, paste the sample's recovery key:

```
3831-VCJT-CDR0-SWRN-7988-FAR0-YM3Q-D9FQ
```

You get `/tmp/hushbox-out/hello.txt`. Change one character of the key and the tool
says the key has a typo; a valid key from another vault is refused.

## Decrypt your own vault

```bash
hbx-decrypt <vault folder> <output folder>
```

The recovery key is read from the keyboard, not from the command line, so it doesn't
end up in your shell history. Every file comes out with its original name and date.

A vault folder is the one that holds `vault.json`, `index.hbx` and `blobs/`. In the app
it lives inside the app's own container. For everyday use, the app's Export button is
the simple way out and is always free. `hbx-decrypt` is for when the app is not an
option, for example with a copy of the app's data taken from an encrypted Mac backup
of your iPhone, and for checking that the files really match [DESIGN.md](DESIGN.md).

## Reporting a security problem

See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0, see [LICENSE](LICENSE). "Hushbox" is a trademark of
Zero Day Enterprises LLC; the license doesn't grant use of the name.
