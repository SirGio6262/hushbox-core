import CryptoKit
import Foundation
import XCTest
@testable import HushboxCore

final class RecoveryKeyTests: XCTestCase {
    func testRoundTripAndFormat() throws {
        let key = try RecoveryKey.generate()
        let text = key.description
        XCTAssertEqual(text.count, 39)  // 32 chars + 7 dashes
        XCTAssertEqual(text.split(separator: "-").count, 8)
        XCTAssertEqual(try RecoveryKey(parsing: text), key)
    }

    func testForgivingInput() throws {
        let key = RecoveryKey(entropy: Data(repeating: 0, count: 16))
        let text = key.description
        XCTAssertTrue(text.hasPrefix("0000"))
        let sloppy = text.lowercased().replacingOccurrences(of: "-", with: " ").replacingOccurrences(of: "0", with: "o")
        XCTAssertEqual(try RecoveryKey(parsing: sloppy), key)
    }

    func testTypoDetected() throws {
        let key = try RecoveryKey.generate()
        var chars = Array(key.description)
        chars[5] = chars[5] == "A" ? "B" : "A"
        XCTAssertThrowsError(try RecoveryKey(parsing: String(chars))) {
            XCTAssertEqual($0 as? HushboxError, .invalidRecoveryKey)
        }
        XCTAssertThrowsError(try RecoveryKey(parsing: "ABCD-EFGH"))
        XCTAssertThrowsError(try RecoveryKey(parsing: key.description + "0"))
    }
}

final class BlobCipherTests: XCTestCase {
    var dir: URL!
    let wrapKey = SymmetricKey(size: .bits256)

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("hbx-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }

    func encrypt(_ plain: Data, chunk: UInt32) throws -> Data {
        let src = dir.appendingPathComponent("p-\(UUID())"), dst = dir.appendingPathComponent("c-\(UUID())")
        try plain.write(to: src)
        FileManager.default.createFile(atPath: dst.path, contents: nil)
        let i = try FileHandle(forReadingFrom: src), o = try FileHandle(forWritingTo: dst)
        let n = try BlobCipher.encrypt(input: i, output: o, wrapKey: wrapKey, fileID: UUID(), chunkSize: chunk)
        try i.close(); try o.close()
        XCTAssertEqual(n, Int64(plain.count))
        return try Data(contentsOf: dst)
    }

    func decrypt(_ sealed: Data, key: SymmetricKey? = nil) throws -> Data {
        let src = dir.appendingPathComponent("c-\(UUID())"), dst = dir.appendingPathComponent("p-\(UUID())")
        try sealed.write(to: src)
        FileManager.default.createFile(atPath: dst.path, contents: nil)
        let i = try FileHandle(forReadingFrom: src), o = try FileHandle(forWritingTo: dst)
        defer { try? i.close(); try? o.close() }
        try BlobCipher.decrypt(input: i, output: o, wrapKey: key ?? wrapKey)
        try o.close()
        return try Data(contentsOf: dst)
    }

    func testRoundTripAtChunkBoundaries() throws {
        let chunk: UInt32 = 64
        for size in [0, 1, 63, 64, 65, 128, 3 * 64 + 5] {
            let plain = try SecureRandom.bytes(size)
            let sealed = try encrypt(plain, chunk: chunk)
            XCTAssertEqual(try decrypt(sealed), plain, "size \(size)")
            if size >= 16 {  // shorter random strings appear in any random-looking data by chance
                XCTAssertNil(sealed.range(of: plain), "plaintext visible, size \(size)")
            }
        }
    }

    func testDefaultChunkLargeFile() throws {
        let plain = try SecureRandom.bytes(Int(BlobCipher.defaultChunkSize) * 2 + 1234)
        XCTAssertEqual(try decrypt(try encrypt(plain, chunk: BlobCipher.defaultChunkSize)), plain)
    }

    func headerSize(_ sealed: Data) -> Int {
        BlobCipher.fixedHeaderSize + Int(sealed.readBE(UInt16.self, at: 25))
    }

    func assertCorrupted(_ sealed: Data, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try decrypt(sealed), file: file, line: line) { error in
            guard case .corrupted = error as? HushboxError else {
                return XCTFail("expected corrupted, got \(error)", file: file, line: line)
            }
        }
    }

    func testTamperingDetected() throws {
        let chunk: UInt32 = 32
        let sealed = try encrypt(try SecureRandom.bytes(100), chunk: chunk)  // 4 chunks: 32,32,32,4
        let h = headerSize(sealed)
        let full = Int(chunk) + BlobCipher.overhead

        var flipped = sealed; flipped[h + 20] ^= 0x01
        assertCorrupted(flipped)

        var headerFlip = sealed; headerFlip[6] ^= 0x01  // chunk size field
        XCTAssertThrowsError(try decrypt(headerFlip))

        assertCorrupted(sealed.prefix(sealed.count - 1))          // cut inside last chunk
        assertCorrupted(sealed.prefix(h + 3 * full))              // drop the final chunk
        assertCorrupted(sealed.prefix(h))                         // no chunks at all

        var swapped = sealed.prefix(h)
        swapped.append(sealed.subdata(in: (h + full)..<(h + 2 * full)))
        swapped.append(sealed.subdata(in: h..<(h + full)))
        swapped.append(sealed.suffix(from: h + 2 * full))
        assertCorrupted(Data(swapped))
    }

    func testChunksCannotMoveBetweenFiles() throws {
        let chunk: UInt32 = 32
        let a = try encrypt(try SecureRandom.bytes(64), chunk: chunk)
        let b = try encrypt(try SecureRandom.bytes(64), chunk: chunk)
        let ha = headerSize(a), hb = headerSize(b)
        var mixed = a.prefix(ha)
        mixed.append(b.suffix(from: hb))
        assertCorrupted(Data(mixed))
    }

    func testWrongKey() throws {
        let sealed = try encrypt(Data("secret".utf8), chunk: 16)
        assertCorrupted(sealed, key: SymmetricKey(size: .bits256))
    }

    func assertCorrupted(_ sealed: Data, key: SymmetricKey) {
        XCTAssertThrowsError(try decrypt(sealed, key: key))
    }
}

final class VaultTests: XCTestCase {
    var dir: URL!
    var vaultDir: URL { dir.appendingPathComponent("vault") }
    let pepper = Data(repeating: 7, count: 32)
    let fastIterations: UInt32 = 1_000

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("hbx-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }

    func makeVault() throws -> (Vault, RecoveryKey) {
        let (v, rk) = try Vault.create(at: vaultDir, passcode: "correct horse", pepper: pepper, iterations: fastIterations)
        v.chunkSize = 64
        return (v, rk)
    }

    func testCreateImportReopen() throws {
        let (vault, recovery) = try makeVault()
        let photo = try SecureRandom.bytes(1000)
        let date = Date(timeIntervalSince1970: 1_700_000_000)
        let item = try vault.importData(photo, filename: "IMG_0001.HEIC", contentType: "image/heic", createdAt: date)
        XCTAssertEqual(item.byteCount, 1000)

        let byPasscode = try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: pepper)
        XCTAssertEqual(byPasscode.index.items.count, 1)
        XCTAssertEqual(byPasscode.index.items[0].filename, "IMG_0001.HEIC")
        XCTAssertEqual(byPasscode.index.items[0].createdAt, date)
        XCTAssertEqual(try byPasscode.data(for: item.id), photo)

        let byRecovery = try Vault.unlock(at: vaultDir, recoveryKey: try RecoveryKey(parsing: recovery.description))
        XCTAssertEqual(try byRecovery.data(for: item.id), photo)

        let byFaceID = try Vault.unlock(at: vaultDir, masterKey: vault.masterKeyForKeychain())
        XCTAssertEqual(try byFaceID.data(for: item.id), photo)
    }

    func testNothingReadableOnDisk() throws {
        let (vault, _) = try makeVault()
        let marker = Data("SECRET-MARKER-12345".utf8)
        try vault.importData(marker + marker, filename: "passport-scan.pdf")
        let enumerator = FileManager.default.enumerator(at: vaultDir, includingPropertiesForKeys: nil)!
        for case let url as URL in enumerator where !url.hasDirectoryPath {
            let bytes = try Data(contentsOf: url)
            XCTAssertNil(bytes.range(of: marker), url.lastPathComponent)
            XCTAssertNil(bytes.range(of: Data("passport".utf8)), url.lastPathComponent)
        }
    }

    func testWrongSecretsRejected() throws {
        let (_, recovery) = try makeVault()
        XCTAssertThrowsError(try Vault.unlock(at: vaultDir, passcode: "wrong", pepper: pepper)) {
            XCTAssertEqual($0 as? HushboxError, .wrongSecret)
        }
        // Right passcode, different device: the pepper is missing, so offline guessing is useless.
        XCTAssertThrowsError(try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: Data(repeating: 8, count: 32))) {
            XCTAssertEqual($0 as? HushboxError, .wrongSecret)
        }
        let other = try RecoveryKey.generate()
        XCTAssertNotEqual(other, recovery)
        XCTAssertThrowsError(try Vault.unlock(at: vaultDir, recoveryKey: other)) {
            XCTAssertEqual($0 as? HushboxError, .wrongSecret)
        }
        XCTAssertThrowsError(try Vault.unlock(at: vaultDir, masterKey: Data(repeating: 1, count: 32))) {
            XCTAssertEqual($0 as? HushboxError, .wrongSecret)
        }
    }

    func testChangePasscode() throws {
        let (vault, recovery) = try makeVault()
        try vault.importData(Data("x".utf8), filename: "a.txt")
        try vault.changePasscode(to: "new pass", pepper: pepper, iterations: fastIterations)
        XCTAssertThrowsError(try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: pepper))
        XCTAssertEqual(try Vault.unlock(at: vaultDir, passcode: "new pass", pepper: pepper).index.items.count, 1)
        XCTAssertEqual(try Vault.unlock(at: vaultDir, recoveryKey: recovery).index.items.count, 1)
    }

    /// "Forgot passcode?" in the app, and a vault that moved to a new iPhone without the
    /// old device's pepper: the recovery key opens it and sets a passcode for the new pepper.
    func testRecoveryKeyResetsPasscodeOnNewDevice() throws {
        let (vault, recovery) = try makeVault()
        try vault.importData(Data("x".utf8), filename: "a.txt")
        let newPepper = Data(repeating: 9, count: 32)
        XCTAssertThrowsError(try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: newPepper))

        let opened = try Vault.unlock(at: vaultDir, recoveryKey: try RecoveryKey(parsing: recovery.description))
        try opened.changePasscode(to: "fresh start", pepper: newPepper, iterations: fastIterations)

        XCTAssertEqual(try Vault.unlock(at: vaultDir, passcode: "fresh start", pepper: newPepper).index.items.count, 1)
        XCTAssertThrowsError(try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: pepper))
        XCTAssertEqual(try Vault.unlock(at: vaultDir, recoveryKey: recovery).index.items.count, 1,
                       "the recovery key keeps working after a reset")
    }

    func testCannotCreateOverExistingVault() throws {
        _ = try makeVault()
        XCTAssertThrowsError(try Vault.create(at: vaultDir, passcode: "p", pepper: pepper, iterations: fastIterations))
    }

    func testDeleteAndAlbums() throws {
        let (vault, _) = try makeVault()
        let trip = try vault.createAlbum(name: "Trip")
        let day1 = try vault.createAlbum(name: "Day 1", parentID: trip.id)
        let a = try vault.importData(Data("a".utf8), filename: "a.jpg", albumID: day1.id)
        let b = try vault.importData(Data("b".utf8), filename: "b.jpg", albumID: day1.id)
        try vault.setCover(album: day1.id, item: a.id)

        try vault.delete(a.id)
        XCTAssertFalse(FileManager.default.fileExists(atPath: vault.blobURL(a.id).path))
        XCTAssertNil(vault.index.albums.first { $0.id == day1.id }?.coverItemID)
        XCTAssertThrowsError(try vault.data(for: a.id))

        try vault.deleteAlbum(day1.id)
        XCTAssertEqual(vault.index.items.first { $0.id == b.id }?.albumID, trip.id)

        let reopened = try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: pepper)
        XCTAssertEqual(reopened.index, vault.index)
    }

    /// Select-many in the app: one index write moves, marks or deletes a whole selection.
    func testBatchOperationsAndAlbumNames() throws {
        let (vault, _) = try makeVault()
        let a = try vault.importData(Data("a".utf8), filename: "a.jpg")
        let b = try vault.importData(Data("b".utf8), filename: "b.jpg")
        let c = try vault.importData(Data("c".utf8), filename: "c.jpg")
        let aOriginal = try vault.importData(Data("a0".utf8), filename: "a0.jpg", variantOf: a.id)

        let trip = try vault.createAlbum(name: "  Trip  ")
        XCTAssertEqual(trip.name, "Trip")
        XCTAssertThrowsError(try vault.createAlbum(name: "   "))
        try vault.renameAlbum(trip.id, to: "Lisbon")
        XCTAssertEqual(vault.index.albums.first?.name, "Lisbon")
        XCTAssertThrowsError(try vault.renameAlbum(trip.id, to: ""))
        XCTAssertThrowsError(try vault.renameAlbum(UUID(), to: "x"))

        try vault.move([a.id, b.id], toAlbum: trip.id)
        XCTAssertEqual(vault.index.items.filter { $0.albumID == trip.id }.map(\.id).sorted { $0.uuidString < $1.uuidString },
                       [a.id, b.id, aOriginal.id].sorted { $0.uuidString < $1.uuidString },
                       "a hidden variant follows its item")
        XCTAssertThrowsError(try vault.move([c.id], toAlbum: UUID()), "no such album")
        try vault.move([b.id], toAlbum: nil)
        XCTAssertNil(vault.index.items.first { $0.id == b.id }?.albumID)

        try vault.setFavorite([a.id, c.id, UUID()], true)
        XCTAssertEqual(vault.index.items.filter(\.isFavorite).map(\.id).sorted { $0.uuidString < $1.uuidString },
                       [a.id, c.id].sorted { $0.uuidString < $1.uuidString })

        try vault.delete([a.id, b.id])
        XCTAssertEqual(vault.index.items.map(\.id), [c.id], "deleting a also deletes its unstamped original")
        for gone in [a.id, b.id, aOriginal.id] {
            XCTAssertFalse(FileManager.default.fileExists(atPath: vault.blobURL(gone).path))
        }
        try vault.delete([UUID()])  // nothing to delete: no error

        let reopened = try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: pepper)
        XCTAssertEqual(reopened.index, vault.index)
    }

    /// Edits are a recipe in the index: the encrypted file stays byte for byte the same,
    /// and an index written before edits existed still reads.
    func testEditsAreARecipeAndLeaveTheFileAlone() throws {
        let (vault, _) = try makeVault()
        let photo = try vault.importData(Data("pixels".utf8), filename: "p.jpg")
        let blobBefore = try Data(contentsOf: vault.blobURL(photo.id))

        try vault.setEdits(photo.id, #"{"rotate":1}"#)
        XCTAssertEqual(vault.index.items.first?.edits, #"{"rotate":1}"#)
        XCTAssertEqual(try Data(contentsOf: vault.blobURL(photo.id)), blobBefore)
        XCTAssertEqual(try vault.data(for: photo.id), Data("pixels".utf8))

        let reopened = try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: pepper)
        XCTAssertEqual(reopened.index.items.first?.edits, #"{"rotate":1}"#)

        try vault.setEdits(photo.id, "")
        XCTAssertNil(vault.index.items.first?.edits)
        XCTAssertThrowsError(try vault.setEdits(UUID(), "{}"))

        let old = try JSONDecoder.hushbox.decode(VaultItem.self, from: JSONEncoder.hushbox.encode(photo))
        XCTAssertNil(old.edits)
    }

    func testExportKeepsNamesDatesAndContent() throws {
        let (vault, _) = try makeVault()
        let d1 = Date(timeIntervalSince1970: 1_600_000_000), d2 = Date(timeIntervalSince1970: 1_650_000_000)
        try vault.importData(Data("one".utf8), filename: "IMG.jpg", createdAt: d1)
        try vault.importData(Data("two".utf8), filename: "IMG.jpg", createdAt: d2)
        try vault.importData(Data("evil".utf8), filename: "../../etc/passwd", createdAt: d2)
        let out = dir.appendingPathComponent("export")
        let files = try vault.exportAll(to: out)
        XCTAssertEqual(files.map(\.lastPathComponent), ["IMG.jpg", "IMG (2).jpg", "_.._etc_passwd"])
        XCTAssertEqual(try String(contentsOf: files[0], encoding: .utf8), "one")
        XCTAssertEqual(try String(contentsOf: files[1], encoding: .utf8), "two")
        for f in files { XCTAssertEqual(f.deletingLastPathComponent().standardizedFileURL, out.standardizedFileURL) }
        let mod = try FileManager.default.attributesOfItem(atPath: files[0].path)[.modificationDate] as? Date
        XCTAssertEqual(mod, d1)
    }

    func testThumbnailsAreSealedAndRemovedWithItem() throws {
        let (vault, _) = try makeVault()
        let item = try vault.importData(Data("full".utf8), filename: "a.jpg")
        XCTAssertNil(try vault.thumbnail(for: item.id))
        let thumb = Data("THUMBNAIL-PIXELS-0123456789".utf8)
        try vault.setThumbnail(thumb, for: item.id)
        XCTAssertEqual(try vault.thumbnail(for: item.id), thumb)
        let onDisk = try Data(contentsOf: vault.thumbURL(item.id))
        XCTAssertNil(onDisk.range(of: thumb))
        // A thumbnail cannot be swapped onto another item.
        let other = try vault.importData(Data("x".utf8), filename: "b.jpg")
        try FileManager.default.copyItem(at: vault.thumbURL(item.id), to: vault.thumbURL(other.id))
        XCTAssertThrowsError(try vault.thumbnail(for: other.id))
        // Survives reopening, disappears on delete.
        let reopened = try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: pepper)
        XCTAssertEqual(try reopened.thumbnail(for: item.id), thumb)
        try reopened.delete(item.id)
        XCTAssertFalse(FileManager.default.fileExists(atPath: reopened.thumbURL(item.id).path))
        XCTAssertThrowsError(try reopened.setThumbnail(thumb, for: item.id))
    }

    func testVerifyDetectsDamagedBlob() throws {
        let (vault, _) = try makeVault()
        let item = try vault.importData(try SecureRandom.bytes(500), filename: "v.mov")
        XCTAssertNoThrow(try vault.verify(item.id))
        var blob = try Data(contentsOf: vault.blobURL(item.id))
        blob[blob.count - 5] ^= 0x01
        try blob.write(to: vault.blobURL(item.id))
        XCTAssertThrowsError(try vault.verify(item.id))
        XCTAssertThrowsError(try vault.verify(UUID()))
    }

    func testIntruderInboxWritableLockedReadableUnlocked() throws {
        let (vault, _) = try makeVault()
        // Off by default: deposits are refused.
        XCTAssertFalse(try Vault.depositIntruderEvent(IntruderEvent(failedAttempts: 1), inVaultAt: vaultDir))
        try vault.enableIntruderInbox()
        XCTAssertTrue(Vault.intruderInboxEnabled(at: vaultDir))

        // Locked: only the directory is known, no keys.
        let photo = Data("FACE-JPEG-BYTES-0123456789".utf8)
        let e1 = IntruderEvent(date: Date(timeIntervalSince1970: 1_000), failedAttempts: 2, photo: photo)
        let e2 = IntruderEvent(date: Date(timeIntervalSince1970: 2_000), failedAttempts: 3)
        XCTAssertTrue(try Vault.depositIntruderEvent(e1, inVaultAt: vaultDir))
        XCTAssertTrue(try Vault.depositIntruderEvent(e2, inVaultAt: vaultDir))
        for f in try FileManager.default.contentsOfDirectory(at: Vault.inboxURL(vaultDir), includingPropertiesForKeys: nil) {
            XCTAssertNil(try Data(contentsOf: f).range(of: photo))
        }

        let reopened = try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: pepper)
        XCTAssertEqual(try reopened.intruderEvents(), [e2, e1])

        // A tampered entry is skipped; the rest still read.
        let f1 = Vault.inboxURL(vaultDir).appendingPathComponent("\(e1.id.uuidString).hbx")
        var b = try Data(contentsOf: f1); b[b.count - 1] ^= 1; try b.write(to: f1)
        XCTAssertEqual(try reopened.intruderEvents(), [e2])

        reopened.deleteIntruderEvent(e2.id)
        XCTAssertEqual(try reopened.intruderEvents(), [])
        reopened.disableIntruderInbox()
        XCTAssertFalse(Vault.intruderInboxEnabled(at: vaultDir))
        XCTAssertFalse(try Vault.depositIntruderEvent(e2, inVaultAt: vaultDir))
    }

    func testInboxKeyBelongsToItsVault() throws {
        let (vault, _) = try makeVault()
        try vault.enableIntruderInbox()
        try Vault.depositIntruderEvent(IntruderEvent(failedAttempts: 2), inVaultAt: vaultDir)
        // Another vault cannot open this inbox key.
        let otherDir = dir.appendingPathComponent("other")
        let (other, _) = try Vault.create(at: otherDir, passcode: "x", pepper: pepper, iterations: fastIterations)
        try FileManager.default.copyItem(at: vault.inboxPrivateKeyURL, to: other.inboxPrivateKeyURL)
        XCTAssertThrowsError(try other.intruderEvents())
    }

    func testPasscodeDigitsWorkOnAnyKeyboard() throws {
        XCTAssertEqual(KDF.normalize("test1234"), "test1234")
        XCTAssertEqual(KDF.normalize("١٢٣٤٥٦٧٨"), "12345678")   // Arabic-Indic
        XCTAssertEqual(KDF.normalize("۱۲۳۴"), "1234")           // Persian
        XCTAssertEqual(KDF.normalize("१२३४"), "1234")           // Devanagari
        XCTAssertEqual(KDF.normalize("１２３４"), "1234")        // full-width
        XCTAssertEqual(KDF.normalize("Ⅻ½"), "Ⅻ½")              // non-decimal numbers untouched
        let (_, _) = try Vault.create(at: vaultDir, passcode: "12345678", pepper: pepper, iterations: fastIterations)
        XCTAssertNoThrow(try Vault.unlock(at: vaultDir, passcode: "١٢٣٤٥٦٧٨", pepper: pepper))
        XCTAssertNoThrow(try Vault.unlock(at: vaultDir, passcode: "१२३४५६७८", pepper: pepper))
    }

    func testRecoveryKeyCanBeShownAgain() throws {
        let (vault, rk) = try makeVault()
        XCTAssertEqual(try vault.storedRecoveryKey(), rk)
        let reopened = try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: pepper)
        XCTAssertEqual(try reopened.storedRecoveryKey(), rk)
        // Sealed on disk: the key text is not readable from the file.
        let raw = try Data(contentsOf: vault.recoveryStoreURL)
        XCTAssertNil(raw.range(of: rk.entropy))
    }

    func testRotateRecoveryKey() throws {
        let (vault, old) = try makeVault()
        try vault.importData(Data("x".utf8), filename: "a")
        let fresh = try vault.rotateRecoveryKey()
        XCTAssertNotEqual(fresh, old)
        XCTAssertEqual(try vault.storedRecoveryKey(), fresh)
        XCTAssertThrowsError(try Vault.unlock(at: vaultDir, recoveryKey: old))
        XCTAssertEqual(try Vault.unlock(at: vaultDir, recoveryKey: fresh).index.items.count, 1)
        XCTAssertNoThrow(try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: pepper))
    }

    func testLegacyOrInterruptedRotationShowsNoKey() throws {
        let (vault, rk) = try makeVault()
        // Legacy vault: no stored copy.
        try FileManager.default.removeItem(at: vault.recoveryStoreURL)
        XCTAssertNil(try vault.storedRecoveryKey())
        // Interrupted rotation: a stored key that does not open the manifest is not shown.
        try vault.storeRecoveryKey(try RecoveryKey.generate())
        XCTAssertNil(try vault.storedRecoveryKey())
        XCTAssertNoThrow(try Vault.unlock(at: vaultDir, recoveryKey: rk))
    }

    func testTamperedIndexRefusesToOpen() throws {
        let (vault, _) = try makeVault()
        try vault.importData(Data("x".utf8), filename: "a")
        var idx = try Data(contentsOf: vault.indexURL)
        idx[idx.count - 1] ^= 0xFF
        try idx.write(to: vault.indexURL)
        XCTAssertThrowsError(try Vault.unlock(at: vaultDir, passcode: "correct horse", pepper: pepper))
    }

    func testDefaultIterationsTakeRealTime() throws {
        // Guards against someone silently lowering the work factor.
        XCTAssertGreaterThanOrEqual(KDFParams.defaultIterations, 600_000)
        let start = Date()
        _ = try KDF.pbkdf2("1234", params: KDFParams(salt: Data(count: 16), iterations: KDFParams.defaultIterations))
        XCTAssertGreaterThan(Date().timeIntervalSince(start), 0.05)
    }
}

#if canImport(ImageIO)
import ImageIO
import UniformTypeIdentifiers

final class MetadataStripperTests: XCTestCase {
    func makeJPEG() throws -> Data {
        let ctx = CGContext(data: nil, width: 8, height: 4, bitsPerComponent: 8, bytesPerRow: 0,
                            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
        ctx.setFillColor(red: 1, green: 0, blue: 0, alpha: 1)
        ctx.fill(CGRect(x: 0, y: 0, width: 8, height: 4))
        let image = ctx.makeImage()!
        let out = NSMutableData()
        let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil)!
        let props: [CFString: Any] = [
            kCGImagePropertyOrientation: 6,
            kCGImagePropertyGPSDictionary: [
                kCGImagePropertyGPSLatitude: 55.7558, kCGImagePropertyGPSLatitudeRef: "N",
                kCGImagePropertyGPSLongitude: 37.6173, kCGImagePropertyGPSLongitudeRef: "E",
            ],
            kCGImagePropertyExifDictionary: [kCGImagePropertyExifDateTimeOriginal: "2026:11:04 10:00:00"],
            kCGImagePropertyTIFFDictionary: [kCGImagePropertyTIFFModel: "TestCam"],
        ]
        CGImageDestinationAddImage(dest, image, props as CFDictionary)
        XCTAssertTrue(CGImageDestinationFinalize(dest))
        return out as Data
    }

    func properties(_ data: Data) -> [CFString: Any] {
        let src = CGImageSourceCreateWithData(data as CFData, nil)!
        return CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as! [CFString: Any]
    }

    func testFixtureHasMetadata() throws {
        let p = properties(try makeJPEG())
        XCTAssertNotNil(p[kCGImagePropertyGPSDictionary])
        XCTAssertEqual(p[kCGImagePropertyOrientation] as? Int, 6)
    }

    func testStripLocationKeepsOtherMetadata() throws {
        let p = properties(try MetadataStripper.strip(try makeJPEG(), level: .location))
        XCTAssertNil(p[kCGImagePropertyGPSDictionary])
        let exif = p[kCGImagePropertyExifDictionary] as? [CFString: Any]
        XCTAssertEqual(exif?[kCGImagePropertyExifDateTimeOriginal] as? String, "2026:11:04 10:00:00")
        XCTAssertEqual(p[kCGImagePropertyOrientation] as? Int, 6)
    }

    func testStripAllKeepsOrientationOnly() throws {
        let p = properties(try MetadataStripper.strip(try makeJPEG(), level: .all))
        XCTAssertNil(p[kCGImagePropertyGPSDictionary])
        let exif = p[kCGImagePropertyExifDictionary] as? [CFString: Any]
        XCTAssertNil(exif?[kCGImagePropertyExifDateTimeOriginal])
        let tiff = p[kCGImagePropertyTIFFDictionary] as? [CFString: Any]
        XCTAssertNil(tiff?[kCGImagePropertyTIFFModel])
        XCTAssertEqual(p[kCGImagePropertyOrientation] as? Int, 6)
    }

    func testNotAnImage() {
        XCTAssertThrowsError(try MetadataStripper.strip(Data("hello".utf8), level: .all))
    }
}
#endif

#if os(macOS)
final class DecryptCLITests: XCTestCase {
    func testCLIExportsWithRecoveryKeyFromStdin() throws {
        let bin = Bundle(for: Self.self).bundleURL.deletingLastPathComponent().appendingPathComponent("hbx-decrypt")
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: bin.path), "build hbx-decrypt first")
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hbx-cli-\(UUID())")
        defer { try? FileManager.default.removeItem(at: dir) }
        let vaultDir = dir.appendingPathComponent("vault"), out = dir.appendingPathComponent("out")
        let (vault, rk) = try Vault.create(at: vaultDir, passcode: "p", pepper: Data(count: 32), iterations: 1_000)
        try vault.importData(Data("hello vault".utf8), filename: "note.txt")

        func run(_ key: String) throws -> Int32 {
            let p = Process()
            p.executableURL = bin
            p.arguments = [vaultDir.path, out.path]
            let stdin = Pipe(); p.standardInput = stdin
            p.standardOutput = Pipe(); p.standardError = Pipe()
            try p.run()
            stdin.fileHandleForWriting.write(Data((key + "\n").utf8))
            try stdin.fileHandleForWriting.close()
            p.waitUntilExit()
            return p.terminationStatus
        }
        XCTAssertEqual(try run(try RecoveryKey.generate().description), 1)  // wrong key
        XCTAssertEqual(try run("not a key"), 1)
        XCTAssertEqual(try run(rk.description.lowercased()), 0)
        XCTAssertEqual(try String(contentsOf: out.appendingPathComponent("note.txt"), encoding: .utf8), "hello vault")
    }
}
#endif

#if canImport(ImageIO) && canImport(AVFoundation)
final class CaptureDateTests: XCTestCase {
    func testParseWithAndWithoutOffset() {
        let utc = CaptureDate.parseExif("2026:11:04 10:00:00", offset: "+03:00")
        XCTAssertEqual(utc, ISO8601DateFormatter().date(from: "2026-11-04T07:00:00Z"))
        let local = CaptureDate.parseExif("2026:11:04 10:00:00", offset: nil, timeZone: TimeZone(identifier: "America/New_York")!)
        XCTAssertEqual(local, ISO8601DateFormatter().date(from: "2026-11-04T15:00:00Z"))
        XCTAssertNil(CaptureDate.parseExif("0000:00:00 00:00:00", offset: nil))
        XCTAssertNil(CaptureDate.parseExif("1970:01:01 00:00:00", offset: "+00:00"))
        XCTAssertNil(CaptureDate.parseExif("garbage", offset: nil))
    }

    func testReadsDateFromImageFile() throws {
        let jpeg = try MetadataStripperTests().makeJPEG()  // DateTimeOriginal 2026:11:04 10:00:00, no offset
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("cd-\(UUID()).jpg")
        try jpeg.write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        XCTAssertEqual(CaptureDate.ofImage(at: url), CaptureDate.parseExif("2026:11:04 10:00:00", offset: nil))
        let stripped = FileManager.default.temporaryDirectory.appendingPathComponent("cd-\(UUID()).jpg")
        try MetadataStripper.strip(jpeg, level: .all).write(to: stripped)
        defer { try? FileManager.default.removeItem(at: stripped) }
        XCTAssertNil(CaptureDate.ofImage(at: stripped))
    }
}
#endif

final class FreePlanTests: XCTestCase {
    func testLimit() {
        XCTAssertEqual(FreePlan.allowed(current: 0, adding: 5, isPro: false), 5)
        XCTAssertEqual(FreePlan.allowed(current: 98, adding: 5, isPro: false), 2)
        XCTAssertEqual(FreePlan.allowed(current: 100, adding: 1, isPro: false), 0)
        XCTAssertEqual(FreePlan.allowed(current: 150, adding: 1, isPro: false), 0)  // e.g. Pro lapsed
        XCTAssertEqual(FreePlan.allowed(current: 150, adding: 7, isPro: true), 7)
        XCTAssertEqual(FreePlan.allowed(current: 0, adding: 0, isPro: false), 0)
        XCTAssertEqual(FreePlan.remaining(current: 97, isPro: false), 3)
        XCTAssertEqual(FreePlan.remaining(current: 120, isPro: false), 0)
        XCTAssertNil(FreePlan.remaining(current: 0, isPro: true))
    }

    func testStoredItemCountWithoutKey() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let (vault, _) = try Vault.create(at: dir, passcode: "count-test", pepper: Data(repeating: 7, count: 32), iterations: 1_000)
        XCTAssertEqual(Vault.storedItemCount(at: dir), 0)
        let src = dir.deletingLastPathComponent().appendingPathComponent(UUID().uuidString + ".jpg")
        try Data(repeating: 1, count: 1000).write(to: src)
        defer { try? FileManager.default.removeItem(at: src) }
        _ = try vault.importFile(from: src, filename: "a.jpg", contentType: "image/jpeg")
        _ = try vault.importFile(from: src, filename: "b.jpg", contentType: "image/jpeg")
        XCTAssertEqual(Vault.storedItemCount(at: dir), 2)
        XCTAssertEqual(Vault.storedItemCount(at: dir.appendingPathComponent("missing")), 0)
    }
}
