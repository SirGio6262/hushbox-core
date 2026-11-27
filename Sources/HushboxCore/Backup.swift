import CryptoKit
import Foundation

// Backup: the vault's files, copied as they are to a store (iCloud via CloudKit in
// the app, a folder in tests). Everything in the vault folder is already encrypted
// under the master key, so a backup needs no new keys and the store sees only
// ciphertext. On a new device the recovery key opens the backup:
//
//   vault.json   manifest; its passcode wrap is useless elsewhere (the KEK mixes in
//                a pepper kept in this device's Keychain), its recovery wrap is not
//   recovery.hbx the recovery key sealed under the master key (shown again after restore)
//   index.hbx    the sealed index
//   blobs/*.hbx  item data, immutable once written
//   thumbs/*.hbx sealed thumbnails
//
// Left out: the intruder inbox (its key pair belongs to one device) and the decoy
// vault (its recovery key was never shown, so a backup of it could not be opened).
// The store learns how many items there are and their sizes, nothing else.

/// Where backups go. Names are relative paths such as "blobs/<UUID>.hbx".
/// Implementations must be safe to call from any task.
public protocol BackupStore: Sendable {
    /// Every stored file and the SHA-256 (hex) it was uploaded with.
    func list() async throws -> [String: String]
    func upload(_ name: String, from file: URL, sha256: String) async throws
    func download(_ name: String, to file: URL) async throws
    func delete(_ name: String) async throws
}

/// What one sync did.
public struct BackupReport: Equatable, Sendable {
    public var uploaded: [String] = []
    public var deleted: [String] = []
    public var uploadedBytes: Int64 = 0
    /// Items in the backup after this sync.
    public var itemCount = 0
}

/// A consistent picture of the vault taken while it is open, to upload afterwards.
/// Small files are copied, so later changes to the vault cannot mix two versions.
public struct BackupSnapshot: Sendable {
    struct File: Sendable {
        let name: String
        let url: URL
        /// Nil for blobs: they never change after import, so presence is enough.
        let sha256: String?
    }

    let files: [File]
    let itemCount: Int
    /// Holds the copied small files; removed by `discard()`.
    let scratch: URL

    public func discard() { try? FileManager.default.removeItem(at: scratch) }
}

public enum Backup {
    static let manifestName = "vault.json", indexName = "index.hbx", recoveryName = "recovery.hbx"

    /// Only these names are ever written or read, so a hostile store cannot point a
    /// restore outside the vault folder ("../", absolute paths and so on).
    static func isValidName(_ name: String) -> Bool {
        if [manifestName, indexName, recoveryName].contains(name) { return true }
        let parts = name.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, ["blobs", "thumbs"].contains(parts[0]), parts[1].hasSuffix(".hbx") else { return false }
        return UUID(uuidString: String(parts[1].dropLast(4))) != nil
    }

    // MARK: Sync

    /// Takes a snapshot of an open vault. Synchronous on purpose: call it where the vault
    /// lives (the main actor in the app), then push the snapshot from any task.
    public static func snapshot(of vault: Vault) throws -> BackupSnapshot {
        let fm = FileManager.default
        let scratch = fm.temporaryDirectory.appendingPathComponent("hbx-backup-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: scratch, withIntermediateDirectories: true)
        do {
            var files: [BackupSnapshot.File] = []
            func copySmall(_ source: URL, as name: String) throws {
                guard fm.fileExists(atPath: source.path) else { return }
                let data = try Data(contentsOf: source)
                let copy = scratch.appendingPathComponent(name.replacingOccurrences(of: "/", with: "_"))
                try Vault.writeAtomically(data, to: copy)
                files.append(.init(name: name, url: copy, sha256: hex(SHA256.hash(data: data))))
            }
            // The index and the item list are read together; blobs are written before
            // the index on import and removed after it on delete, so every item the
            // index names has its blob on disk at this moment.
            try copySmall(vault.indexURL, as: indexName)
            try copySmall(Vault.manifestURL(vault.directory), as: manifestName)
            try copySmall(vault.recoveryStoreURL, as: recoveryName)
            for item in vault.index.items {
                files.append(.init(name: "blobs/\(item.id.uuidString).hbx", url: vault.blobURL(item.id), sha256: nil))
                if fm.fileExists(atPath: vault.thumbURL(item.id).path) {
                    try copySmall(vault.thumbURL(item.id), as: "thumbs/\(item.id.uuidString).hbx")
                }
            }
            return BackupSnapshot(files: files, itemCount: vault.index.items.count, scratch: scratch)
        } catch {
            try? fm.removeItem(at: scratch)
            throw error
        }
    }

    /// Brings the store up to date with the snapshot, uploading only what changed.
    /// The order keeps the store consistent if this stops halfway:
    /// item data first, then the recovery key copy, the index and the manifest, and
    /// only then deletions. A partial run is finished by the next one.
    @discardableResult
    public static func push(_ snapshot: BackupSnapshot, to store: some BackupStore,
                            progress: (@Sendable (Int, Int) -> Void)? = nil) async throws -> BackupReport {
        defer { snapshot.discard() }
        let remote = try await store.list()
        var report = BackupReport(itemCount: snapshot.itemCount)

        let rank: (String) -> Int = { name in
            switch name {
            case recoveryName: return 1
            case indexName: return 2
            case manifestName: return 3
            default: return 0  // blobs and thumbs
            }
        }
        let todo = snapshot.files
            .filter { file in
                guard let have = remote[file.name] else { return true }
                return file.sha256 != nil && file.sha256 != have
            }
            .sorted { rank($0.name) < rank($1.name) }

        for (n, file) in todo.enumerated() {
            let sha = try file.sha256 ?? hashFile(file.url)
            try await store.upload(file.name, from: file.url, sha256: sha)
            report.uploaded.append(file.name)
            report.uploadedBytes += Int64((try? file.url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
            progress?(n + 1, todo.count)
        }

        let keep = Set(snapshot.files.map(\.name))
        for name in remote.keys.sorted() where !keep.contains(name) {
            try await store.delete(name)
            report.deleted.append(name)
        }
        return report
    }

    // MARK: Restore

    /// Downloads a backup into `directory` (which must not hold a vault yet), opens it
    /// with the recovery key, sets the passcode for this device and, if asked, reads
    /// every item back. Nothing is left in `directory` unless all of that worked.
    public static func restore(
        from store: some BackupStore, to directory: URL, recoveryKey: RecoveryKey,
        newPasscode: String, pepper: Data, iterations: UInt32 = KDFParams.defaultIterations,
        verifyItems: Bool = true, progress: (@Sendable (Int, Int) -> Void)? = nil
    ) async throws -> RestoreSummary {
        let fm = FileManager.default
        guard !fm.fileExists(atPath: Vault.manifestURL(directory).path) else {
            throw HushboxError.io("a vault already exists here")
        }
        let remote = try await store.list()
        guard remote[manifestName] != nil else { throw HushboxError.io("no backup found") }
        let names = remote.keys.filter(isValidName).sorted()

        let staging = directory.deletingLastPathComponent()
            .appendingPathComponent(".restore-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: staging.appendingPathComponent("blobs"), withIntermediateDirectories: true)
        try fm.createDirectory(at: staging.appendingPathComponent("thumbs"), withIntermediateDirectories: true)
        do {
            // The manifest first: a wrong recovery key fails before anything large is fetched.
            try await store.download(manifestName, to: staging.appendingPathComponent(manifestName))
            _ = try Vault.unlock(at: staging, recoveryKey: recoveryKey)  // no index yet: checks the key only
            for (n, name) in names.enumerated() where name != manifestName {
                try await store.download(name, to: staging.appendingPathComponent(name))
                progress?(n + 1, names.count)
            }

            let vault = try Vault.unlock(at: staging, recoveryKey: recoveryKey)
            var missing = 0
            for item in vault.index.items {
                guard fm.fileExists(atPath: vault.blobURL(item.id).path) else { missing += 1; continue }
                if verifyItems { try vault.verify(item.id) }
            }
            guard missing == 0 else {
                throw HushboxError.corrupted("backup is missing \(missing) item(s)")
            }
            // The passcode wrap in the backup belongs to the old device's pepper.
            try vault.changePasscode(to: newPasscode, pepper: pepper, iterations: iterations)
            // Read before the move: the open vault still points at the staging folder.
            let summary = RestoreSummary(itemCount: vault.index.items.count,
                                         hasStoredRecoveryKey: (try? vault.storedRecoveryKey()) != nil)

            if fm.fileExists(atPath: directory.path) {
                // Only an empty leftover folder may be replaced.
                guard (try fm.contentsOfDirectory(atPath: directory.path)).isEmpty else {
                    throw HushboxError.io("the destination folder is not empty")
                }
                try fm.removeItem(at: directory)
            }
            try fm.moveItem(at: staging, to: directory)
            return summary
        } catch {
            try? fm.removeItem(at: staging)
            throw error
        }
    }

    public struct RestoreSummary: Equatable, Sendable {
        public let itemCount: Int
        /// False when the backup's recovery key copy is older than its manifest
        /// (an interrupted rotation): the app should offer a new recovery key.
        public let hasStoredRecoveryKey: Bool
    }

    // MARK: Hashing

    static func hex(_ digest: SHA256.Digest) -> String { digest.map { String(format: "%02x", $0) }.joined() }

    static func hashFile(_ url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        while let chunk = try handle.read(upToCount: 1 << 20), !chunk.isEmpty { hasher.update(data: chunk) }
        return hex(hasher.finalize())
    }
}

/// A backup store in a local folder: used by the tests, and usable for a
/// backup to an external drive or the Files app.
public struct FolderBackupStore: BackupStore {
    public let root: URL
    public init(root: URL) { self.root = root }

    private var hashesURL: URL { root.appendingPathComponent("hashes.json") }

    private func hashes() throws -> [String: String] {
        guard let data = try? Data(contentsOf: hashesURL) else { return [:] }
        return try JSONDecoder().decode([String: String].self, from: data)
    }

    private func save(_ h: [String: String]) throws {
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        try JSONEncoder().encode(h).write(to: hashesURL, options: .atomic)
    }

    private func path(_ name: String) throws -> URL {
        guard Backup.isValidName(name) else { throw HushboxError.io("invalid backup name \(name)") }
        return root.appendingPathComponent(name)
    }

    public func list() async throws -> [String: String] { try hashes() }

    public func upload(_ name: String, from file: URL, sha256: String) async throws {
        let dest = try path(name)
        let fm = FileManager.default
        try fm.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
        let tmp = dest.appendingPathExtension("part")
        try? fm.removeItem(at: tmp)
        try fm.copyItem(at: file, to: tmp)
        _ = try fm.replaceItemAt(dest, withItemAt: tmp)
        var h = try hashes()
        h[name] = sha256
        try save(h)
    }

    public func download(_ name: String, to file: URL) async throws {
        let fm = FileManager.default
        try? fm.removeItem(at: file)
        try fm.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try fm.copyItem(at: try path(name), to: file)
    }

    public func delete(_ name: String) async throws {
        try? FileManager.default.removeItem(at: try path(name))
        var h = try hashes()
        h[name] = nil
        try save(h)
    }
}
