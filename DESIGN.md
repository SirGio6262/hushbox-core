# Hushbox security design (format v1)

Hushbox is a local-first encrypted vault for photos, videos and documents.
This document is the contract the code is tested against. It is public on
purpose: a vault whose encryption cannot be checked should not be trusted.

## Goals

1. Files at rest on the device, in iCloud and in device backups are
   ciphertext. Names, types, dates and albums are encrypted too.
2. A copy of the app container or the iCloud backup cannot be brute-forced
   offline through the short secret people actually use (a passcode).
3. Losing the phone never loses the vault if the user kept the recovery key.
4. Export is always free and always possible, in a documented format, with
   an open decryptor (`hbx-decrypt`) that needs nothing from us.
5. No servers, no accounts, no analytics, no ads. Privacy label: Data Not Collected.

Non-goals for v1: hiding that a vault exists, protection on a jailbroken or
compromised device while the vault is open, protection against a person who
watches you type the passcode.

## Primitives

All from the operating system (CryptoKit, CommonCrypto, Security), so no
custom or bundled cryptography and no French encryption declaration.

| use | primitive |
| --- | --- |
| content, keys, index | AES-256-GCM, 96-bit random nonce, 128-bit tag |
| passcode stretching | PBKDF2-HMAC-SHA512, 600 000 iterations, 16-byte random salt |
| passcode normalisation | NFC, then every Unicode decimal digit mapped to ASCII 0–9 (so ١٢٣ = 123 on any keyboard) |
| key separation | HKDF-SHA256 with distinct `info` labels |
| randomness | `SecRandomCopyBytes` / CryptoKit `SymmetricKey(size:)` |

## Keys

- **MK**, master key: 256 random bits per vault. Never leaves the device in
  the clear. Everything else hangs off it.
- **Device pepper**: 32 random bytes in the Keychain,
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. Not in iCloud Keychain,
  not in device backups.
- **Passcode KEK** = HKDF(ikm = PBKDF2(passcode, salt), salt = pepper,
  info = "hushbox passcode kek v1"). Wraps MK. Because the pepper never
  leaves the device, a stolen container or backup cannot be attacked by
  guessing passcodes offline: the attacker also needs the pepper.
- **Recovery key**: 128 random bits plus a 32-bit checksum, shown once as
  32 Crockford base32 characters in 8 groups (`XXXX-XXXX-...`). Typos are
  detected. **Recovery KEK** = HKDF(ikm = entropy, salt = per-vault salt,
  info = "hushbox recovery kek v1"). Wraps MK. 128 bits need no slow KDF.
- **Face ID** (app layer): MK stored as a Keychain item with a biometry
  access control, this device only. Optional convenience, never the only way in.
- **Index key** = HKDF(MK, salt = vault ID, info = "hushbox index v1").
- **Blob wrap key** = HKDF(MK, salt = vault ID, info = "hushbox blob wrap v1").
- **File key**: 256 random bits per file, wrapped by the blob wrap key with
  the file ID as associated data.

### Why this beats a pattern-derived backup key

Some vaults derive the cloud backup key from the unlock pattern alone, so
anyone holding the cloud records can guess patterns offline. Hushbox never
uploads anything that the passcode alone can open. The cloud copy is
openable only with MK, which is wrapped there only by the recovery key
(128 bits), so offline guessing is out of reach.

## On disk

```
<vault>/
  vault.json        manifest (plain JSON, no secrets): format, vault ID,
                    PBKDF2 salt and iterations, MK wrapped by passcode KEK,
                    recovery salt, MK wrapped by recovery KEK
  index.hbx         AES-GCM(index key, JSON of items, albums and vault
                    preferences), aad = vault ID. Per item: name, type, size,
                    dates, album, favourite flag, caption, edit recipe, and
                    `variantOf` for a hidden copy (the unstamped original of
                    a stamped photo, deleted together with it). Preferences
                    hold settings that must not sit in the clear, e.g. the
                    camera stamp text.
  recovery.hbx      AES-GCM(recovery store key, 16-byte recovery key entropy),
                    aad = "hbx-recovery-store" | vault ID
  blobs/<id>.hbx    one file per item, format below
  thumbs/<id>.hbx   AES-GCM(thumb key, small JPEG), aad = "hbx-thumb" | item ID
```

Thumb key = HKDF(MK, salt = vault ID, info = "hushbox thumb v1"). Binding the
item ID into the associated data stops a thumbnail being swapped onto another item.

On iOS every file is written with `NSFileProtectionComplete`.

### Blob format v1

```
magic "HBX1" | version 0x01 | chunk size u32 BE | file ID 16 bytes |
wrapped file key length u16 BE | wrapped file key (nonce|ct|tag) |
chunk 0 | chunk 1 | ... | chunk n
```

Each chunk is `nonce(12) | ciphertext | tag(16)`, the plaintext is exactly
`chunk size` bytes except the last, which may be shorter or empty. The
associated data of chunk *i* is `SHA-256(header) | i as u64 BE | final flag`.
This binds every chunk to its file, its position and whether it is last, so
reordering, swapping between files, dropping chunks or truncating at a
chunk boundary all fail authentication. Default chunk size is 1 MiB, so
large videos stream without loading into memory.

## Write ordering (no data loss by design)

- Import: write the blob, then the index. A crash in between leaves an
  orphan blob, never an index entry without a file.
- Delete: write the index, then remove the blob. A crash leaves an orphan
  blob, never a dangling entry.
- Index and manifest are written atomically (write to temp, rename).
- Originals in Photos are deleted only after the blob is written and read
  back successfully.

## Showing and replacing the recovery key

The recovery key is stored sealed under HKDF(MK, info = "hushbox recovery store v1"),
so an unlocked vault can show it again after the passcode is re-entered. This adds no
new exposure: anyone holding MK can already read every file. A stored key is shown only
if it actually opens the manifest's recovery wrap.

Replacing the key writes the new sealed key first and the manifest second. A crash in
between leaves the old key valid and the stored copy rejected (nothing is shown), never a
vault that only an unseen key can open. Vaults created before this feature have no stored
copy; the app offers a new key instead.

## Recovery and export

- Restore on a new phone: the recovery key opens MK from the backup
  manifest, then a new passcode and pepper are set on that device.
- `hbx-decrypt <vault dir> <output dir>` reads the recovery key from stdin
  and writes every file with its original name and date. It is part of the
  open-source core and works on any Mac.

## Metadata

Files keep their own metadata inside the vault (date taken, camera, lens,
exposure, and GPS if the photo has it): it is encrypted with the file and
powers the info panel. The core can strip metadata without re-encoding
(`MetadataStripper`: GPS only, or everything except orientation); offering
this when sharing out of the vault is planned, not built yet.

## Photo edits

Edits never touch the encrypted file. Crop, rotation, straightening, light,
colour and filter are kept as a small JSON recipe in the item's `edits` field
in the encrypted index; Revert removes the field and the original is back.
The app renders the recipe with Core Image on the device for the viewer,
thumbnails (the sealed thumbnail is regenerated) and for full-size copies
that are shared or exported (metadata kept, orientation reset to up).
The recipe format belongs to the app; the core stores it as an opaque string.

`hbx-decrypt` writes the originals, without edits: nothing is lost, and the
recipe stays in the index for an app to apply.

## Camera, timestamp and location

The secret camera (AVFoundation) writes photos and videos straight into the
vault; nothing touches the photo library. A timestamp (date, the user's text,
optionally the place) can be drawn onto photos; the unstamped photo is kept as
a hidden variant. Stamp settings live in the encrypted index preferences.

Location is off by default and asked for only when the user turns it on
(When In Use). Coordinates are computed on the device and stored in the
photo's GPS metadata and the video's QuickTime location, both inside the
vault. The street address is a separate opt-in: reverse geocoding sends the
coordinates to Apple, and the settings screen says so.

## Live Text and Look Up

The viewer attaches VisionKit's `ImageAnalysisInteraction` to the photo on
screen. Analysis runs on the device; only when the user taps Look Up does iOS
query Apple, as it does in Photos. Hushbox itself sends nothing.

## Intruder inbox (write while locked, read when unlocked)

When the user turns on Intruder photo, the vault creates a P-256 key-agreement
key pair. `inbox.pub` (the public key) is stored in the clear; `inbox.key` is
the private key sealed with HKDF(MK, info = "hushbox inbox key v1"). After
repeated wrong passcodes the locked app seals an event (time, attempts,
optional front-camera JPEG) with ECIES: an ephemeral P-256 key, ECDH with
`inbox.pub`, HKDF-SHA256 (salt = ephemeral | recipient public keys), AES-GCM
with the event ID as associated data. File: `inbox/<id>.hbx` = ephemeral
public key (64 bytes) | sealed JSON. Only an unlocked vault can read events;
tampered entries are skipped. The user's dismissal deletes them.

## Decoy vault

An optional second vault in its own folder with its own passcode. On every
unlock attempt both key derivations run, so response time does not reveal
which passcode was entered. Limitation: the decoy folder exists on disk, so an
examiner with the app container can see that two vaults exist.

Face ID belongs to the real vault only. While a decoy exists, the lock screen
does not start Face ID by itself, so the owner can type the decoy passcode
under pressure; the "Use Face ID" button stays one tap away. Someone who knows
about Face ID can still demand it, so the app advises turning Face ID off when
that risk is real. Inside the decoy, Settings mirror the real vault's settings
and warnings about the decoy (it is empty, Face ID) are never shown there.

## Backup

`Backup.swift`. A backup is the vault folder copied file by file to a `BackupStore`
(CloudKit private database in the app, `FolderBackupStore` in tests). Every file is
already encrypted under the master key, so the backup adds no keys and the store
holds only ciphertext.

- **What goes up:** `vault.json`, `recovery.hbx`, `index.hbx`, `blobs/*.hbx`, `thumbs/*.hbx`.
  Not the intruder inbox (its key pair is per device) and not the decoy (its recovery
  key was never shown, so its backup could not be opened).
- **Who can open it:** only the recovery key. The manifest's passcode wrap also travels,
  but its KEK mixes in the Keychain pepper of the old device (`ThisDeviceOnly`, never
  backed up), so the passcode cannot be brute-forced from the backup.
- **Sync** (`snapshot` on the vault's actor, then `push` from any task): only missing
  blobs (immutable, matched by name) and changed small files (matched by SHA-256) are
  uploaded. Order: blobs and thumbs, `recovery.hbx`, `index.hbx`, `vault.json`, then
  deletions. A run that stops halfway leaves an older but consistent backup; the next
  run finishes it.
- **Restore:** downloads into a staging folder next to the destination, checks the
  recovery key on the manifest before fetching anything large, reads every item back
  (AEAD catches tampering), re-wraps the master key with the new device's passcode and
  pepper, then moves the folder into place. On any failure nothing is left behind.
  It refuses to overwrite an existing vault.
- **Hostile store:** only fixed names (`blobs/<UUID>.hbx` and so on) are accepted, so a
  store cannot make a restore write outside the vault folder. A store could withhold
  or roll back files; a missing item fails the restore, a rollback yields an older vault.
- **What the store learns:** the number of items, their sizes and upload times.
- **Recovery key rotation:** the new key and manifest go up on the next sync; from then
  on only the new key opens the backup.
