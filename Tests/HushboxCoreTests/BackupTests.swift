import Foundation
import XCTest
@testable import HushboxCore

/// Counts calls so tests can check that a second sync uploads only what changed.
actor CallLog {
    var uploads: [String] = []
    func add(_ name: String) { uploads.append(name) }
    func reset() { uploads = [] }
}

struct LoggingStore: BackupStore {
    let inner: FolderBackupStore
    let log: CallLog
    func list() async throws -> [String: String] { try await inner.list() }
    func upload(_ name: String, from file: URL, sha256: String) async throws {
        await log.add(name)
        try await inner.upload(name, from: file, sha256: sha256)
    }
    func download(_ name: String, to file: URL) async throws { try await inner.download(name, to: file) }
    func delete(_ name: String) async throws { try await inner.delete(name) }
}

final class BackupTests: XCTestCase {
    var dir: URL!
    let oldPepper = Data(repeating: 7, count: 32)
    let newPepper = Data(repeating: 9, count: 32)  // a new device has its own Keychain pepper
    let fast: UInt32 = 1_000

    var vaultDir: URL { dir.appendingPathComponent("vault") }
    var restoredDir: URL { dir.appendingPathComponent("restored") }
    var store: FolderBackupStore { FolderBackupStore(root: dir.appendingPathComponent("cloud")) }

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("hbx-backup-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws { try? FileManager.default.removeItem(at: dir) }

    func makeVault(items: Int = 3) throws -> (Vault, RecoveryKey, [Data]) {
        let (vault, key) = try Vault.create(at: vaultDir, passcode: "old phone", pepper: oldPepper, iterations: fast)
        var contents: [Data] = []
        for i in 0..<items {
            let data = Data((0..<(5_000 + i * 777)).map { UInt8(($0 * 31 + i) & 0xff) })
            let item = try vault.importData(data, filename: "photo\(i).jpg", contentType: "image/jpeg")
            try vault.setThumbnail(Data("thumb \(i)".utf8), for: item.id)
            contents.append(data)
        }
        return (vault, key, contents)
    }

    func sync(_ vault: Vault, to target: some BackupStore) async throws -> BackupReport {
        try await Backup.push(try Backup.snapshot(of: vault), to: target)
    }

    func testRestoreOnNewDeviceWithRecoveryKey() async throws {
        let (vault, key, contents) = try makeVault()
        let report = try await sync(vault, to: store)
        XCTAssertEqual(report.itemCount, 3)
        XCTAssertTrue(report.uploaded.contains("vault.json"))

        let summary = try await Backup.restore(from: store, to: restoredDir, recoveryKey: key,
                                               newPasscode: "new phone", pepper: newPepper, iterations: fast)
        XCTAssertEqual(summary, .init(itemCount: 3, hasStoredRecoveryKey: true))

        // The new passcode opens it on the new device; the old one with the old pepper does not.
        let restored = try Vault.unlock(at: restoredDir, passcode: "new phone", pepper: newPepper)
        XCTAssertThrowsError(try Vault.unlock(at: restoredDir, passcode: "old phone", pepper: oldPepper))
        XCTAssertEqual(restored.index, vault.index)
        for (item, data) in zip(vault.index.items, contents) {
            XCTAssertEqual(try restored.data(for: item.id), data)
            XCTAssertNotNil(try restored.thumbnail(for: item.id))
        }
        XCTAssertEqual(try restored.storedRecoveryKey(), key)
    }

    func testStoreHoldsOnlyCiphertext() async throws {
        let (vault, _, contents) = try makeVault(items: 1)
        try await sync(vault, to: store)
        let root = store.root.path
        let files = (FileManager.default.subpaths(atPath: root) ?? [])
            .map { URL(fileURLWithPath: root).appendingPathComponent($0) }
        XCTAssertFalse(files.isEmpty)
        let needle = contents[0].prefix(64)
        for url in files where !url.hasDirectoryPath && url.lastPathComponent != "hashes.json" {
            let bytes = try Data(contentsOf: url)
            XCTAssertNil(bytes.range(of: needle), "plaintext found in \(url.lastPathComponent)")
            XCTAssertNil(bytes.range(of: Data("photo0.jpg".utf8)), "file name found in \(url.lastPathComponent)")
        }
    }

    func testSecondSyncUploadsOnlyChanges() async throws {
        let (vault, _, _) = try makeVault()
        let log = CallLog()
        let logging = LoggingStore(inner: store, log: log)
        try await sync(vault, to: logging)
        let first = await log.uploads
        XCTAssertEqual(first.filter { $0.hasPrefix("blobs/") }.count, 3)

        await log.reset()
        let idle = try await sync(vault, to: logging)
        XCTAssertEqual(idle.uploaded, [])
        XCTAssertEqual(idle.deleted, [])

        await log.reset()
        try vault.importData(Data("one more".utf8), filename: "new.jpg")
        let next = try await sync(vault, to: logging)
        let uploads = await log.uploads
        XCTAssertEqual(uploads.filter { $0.hasPrefix("blobs/") }.count, 1, "old blobs are not uploaded again")
        XCTAssertTrue(uploads.contains("index.hbx"))
        XCTAssertFalse(uploads.contains("vault.json"), "manifest did not change")
        // Item data goes up before the index that names it.
        XCTAssertLessThan(uploads.firstIndex { $0.hasPrefix("blobs/") }!, uploads.firstIndex(of: "index.hbx")!)
        XCTAssertEqual(next.itemCount, 4)
    }

    func testDeletedItemsLeaveTheBackup() async throws {
        let (vault, _, _) = try makeVault()
        try await sync(vault, to: store)
        let gone = vault.index.items[0].id
        try vault.delete(gone)
        let report = try await sync(vault, to: store)
        XCTAssertEqual(Set(report.deleted), ["blobs/\(gone.uuidString).hbx", "thumbs/\(gone.uuidString).hbx"])
        let remote = try await store.list()
        XCTAssertNil(remote["blobs/\(gone.uuidString).hbx"])
    }

    func testWrongRecoveryKeyLeavesNothingBehind() async throws {
        let (vault, _, _) = try makeVault()
        try await sync(vault, to: store)
        let wrong = try RecoveryKey.generate()
        do {
            _ = try await Backup.restore(from: store, to: restoredDir, recoveryKey: wrong,
                                         newPasscode: "x", pepper: newPepper, iterations: fast)
            XCTFail("restored with the wrong key")
        } catch HushboxError.wrongSecret {}
        XCTAssertFalse(FileManager.default.fileExists(atPath: restoredDir.path))
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasPrefix(".restore") }
        XCTAssertEqual(leftovers, [])
    }

    func testRotatedRecoveryKeyTakesOverAfterSync() async throws {
        let (vault, oldKey, _) = try makeVault(items: 1)
        try await sync(vault, to: store)
        let newKey = try vault.rotateRecoveryKey()
        let report = try await sync(vault, to: store)
        XCTAssertTrue(report.uploaded.contains("vault.json"))
        XCTAssertTrue(report.uploaded.contains("recovery.hbx"))

        await XCTAssertThrowsAsync(try await Backup.restore(
            from: self.store, to: self.restoredDir, recoveryKey: oldKey, newPasscode: "x", pepper: self.newPepper, iterations: self.fast))
        let summary = try await Backup.restore(from: store, to: restoredDir, recoveryKey: newKey,
                                               newPasscode: "x", pepper: newPepper, iterations: fast)
        XCTAssertEqual(summary.itemCount, 1)
    }

    func testMissingOrTamperedItemFailsTheRestore() async throws {
        let (vault, key, _) = try makeVault(items: 2)
        try await sync(vault, to: store)
        let first = vault.index.items[0].id

        // Tampered blob: authentication fails when items are read back.
        let blob = store.root.appendingPathComponent("blobs/\(first.uuidString).hbx")
        var bytes = try Data(contentsOf: blob)
        bytes[bytes.count - 20] ^= 0x01
        try bytes.write(to: blob)
        await XCTAssertThrowsAsync(try await Backup.restore(
            from: self.store, to: self.restoredDir, recoveryKey: key, newPasscode: "x", pepper: self.newPepper, iterations: self.fast))

        // Missing blob.
        try await store.delete("blobs/\(first.uuidString).hbx")
        await XCTAssertThrowsAsync(try await Backup.restore(
            from: self.store, to: self.restoredDir, recoveryKey: key, newPasscode: "x", pepper: self.newPepper, iterations: self.fast))
        XCTAssertFalse(FileManager.default.fileExists(atPath: restoredDir.path))
    }

    func testIntruderInboxStaysOnTheDevice() async throws {
        let (vault, _, _) = try makeVault(items: 1)
        try vault.enableIntruderInbox()
        _ = try Vault.depositIntruderEvent(IntruderEvent(failedAttempts: 2, photo: nil), inVaultAt: vaultDir)
        try await sync(vault, to: store)
        let names = try await store.list().keys
        XCTAssertTrue(names.allSatisfy(Backup.isValidName))
        XCTAssertFalse(names.contains { $0.contains("inbox") })
    }

    func testRestoreRefusesToOverwriteAVault() async throws {
        let (vault, key, _) = try makeVault(items: 1)
        try await sync(vault, to: store)
        await XCTAssertThrowsAsync(try await Backup.restore(
            from: self.store, to: self.vaultDir, recoveryKey: key, newPasscode: "x", pepper: self.newPepper, iterations: self.fast))
        XCTAssertNoThrow(try Vault.unlock(at: vaultDir, passcode: "old phone", pepper: oldPepper))
    }

    func testHostileNamesAreRejected() {
        for bad in ["../vault.json", "/etc/passwd", "blobs/../../x.hbx", "blobs/not-a-uuid.hbx",
                    "inbox/\(UUID().uuidString).hbx", "blobs/\(UUID().uuidString).hbx/extra", "inbox.key"] {
            XCTAssertFalse(Backup.isValidName(bad), bad)
        }
        XCTAssertTrue(Backup.isValidName("thumbs/\(UUID().uuidString).hbx"))
        XCTAssertTrue(Backup.isValidName("recovery.hbx"))
    }
}

func XCTAssertThrowsAsync<T>(_ expression: @autoclosure () async throws -> T,
                             file: StaticString = #filePath, line: UInt = #line) async {
    do {
        _ = try await expression()
        XCTFail("expected an error", file: file, line: line)
    } catch {}
}

final class ItemDetailsTests: XCTestCase {
    func testFavoriteAndCaptionPersistAndOldIndexesStillOpen() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hbx-details-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let pepper = Data(repeating: 3, count: 32)
        let (vault, _) = try Vault.create(at: dir, passcode: "details", pepper: pepper, iterations: 1_000)
        let item = try vault.importData(Data("x".utf8), filename: "a.jpg")
        XCTAssertFalse(item.isFavorite)
        XCTAssertNil(item.caption)

        try vault.setFavorite(item.id, true)
        try vault.setCaption(item.id, "  Road trip, March  ")
        let reopened = try Vault.unlock(at: dir, passcode: "details", pepper: pepper)
        XCTAssertTrue(reopened.index.items[0].isFavorite)
        XCTAssertEqual(reopened.index.items[0].caption, "Road trip, March")

        try reopened.setCaption(item.id, "   ")
        XCTAssertNil(reopened.index.items[0].caption)
        XCTAssertThrowsError(try reopened.setFavorite(UUID(), true))

        // An item written before these fields existed decodes with defaults.
        let old = #"{"id":"\#(UUID().uuidString)","filename":"old.jpg","contentType":"image/jpeg","byteCount":1,"createdAt":0,"importedAt":0}"#
        let decoded = try JSONDecoder.hushbox.decode(VaultItem.self, from: Data(old.utf8))
        XCTAssertFalse(decoded.isFavorite)
        XCTAssertNil(decoded.caption)
    }
}

final class VariantTests: XCTestCase {
    func testHiddenVariantDeletedWithItemAndPreferencesPersist() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hbx-variant-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let pepper = Data(repeating: 4, count: 32)
        let (vault, _) = try Vault.create(at: dir, passcode: "variant", pepper: pepper, iterations: 1_000)
        let stamped = try vault.importData(Data("stamped".utf8), filename: "a.heic")
        let original = try vault.importData(Data("original".utf8), filename: "a-original.heic", variantOf: stamped.id)
        let other = try vault.importData(Data("other".utf8), filename: "b.heic")
        XCTAssertEqual(vault.index.visibleItems.map(\.id), [stamped.id, other.id])
        XCTAssertEqual(vault.index.variant(of: stamped.id)?.id, original.id)

        try vault.setPreference("stamp", #"{"text":"Kitchen"}"#)
        try vault.delete(stamped.id)
        let reopened = try Vault.unlock(at: dir, passcode: "variant", pepper: pepper)
        XCTAssertEqual(reopened.index.items.map(\.id), [other.id])
        XCTAssertEqual(Vault.storedItemCount(at: dir), 1)
        XCTAssertEqual(reopened.index.preferences["stamp"], #"{"text":"Kitchen"}"#)

        // An index from before preferences existed still opens.
        let old = try JSONDecoder.hushbox.decode(VaultIndex.self, from: Data(#"{"items":[],"albums":[]}"#.utf8))
        XCTAssertEqual(old.preferences, [:])
    }
}
