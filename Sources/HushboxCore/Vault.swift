import CryptoKit
import Foundation

public struct VaultItem: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var filename: String
    public var contentType: String
    public var byteCount: Int64
    public var createdAt: Date
    public var importedAt: Date
    public var albumID: UUID?
    /// Added after format 1 shipped; absent in older indexes (read as false / nil).
    public var isFavorite: Bool = false
    public var caption: String? = nil
    /// Set on a hidden copy of another item, e.g. the unstamped original of a photo
    /// taken with a timestamp. Deleted together with that item.
    public var variantOf: UUID? = nil
    /// Non-destructive edits (crop, light, filter) as the app's own JSON recipe. The
    /// file itself is never changed; removing the recipe brings the original back.
    public var edits: String? = nil
}

extension VaultItem {
    enum CodingKeys: String, CodingKey {
        case id, filename, contentType, byteCount, createdAt, importedAt, albumID, isFavorite, caption, variantOf, edits
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        filename = try c.decode(String.self, forKey: .filename)
        contentType = try c.decode(String.self, forKey: .contentType)
        byteCount = try c.decode(Int64.self, forKey: .byteCount)
        createdAt = try c.decode(Date.self, forKey: .createdAt)
        importedAt = try c.decode(Date.self, forKey: .importedAt)
        albumID = try c.decodeIfPresent(UUID.self, forKey: .albumID)
        isFavorite = try c.decodeIfPresent(Bool.self, forKey: .isFavorite) ?? false
        caption = try c.decodeIfPresent(String.self, forKey: .caption)
        variantOf = try c.decodeIfPresent(UUID.self, forKey: .variantOf)
        edits = try c.decodeIfPresent(String.self, forKey: .edits)
    }
}

public struct Album: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var parentID: UUID?
    public var coverItemID: UUID?
}

public struct VaultIndex: Codable, Equatable, Sendable {
    public var items: [VaultItem] = []
    public var albums: [Album] = []
    /// App settings that belong to this vault and must stay encrypted
    /// (e.g. the camera's stamp text). Values are opaque to the core.
    public var preferences: [String: String] = [:]

    public init() {}

    /// Items shown in the grid: everything except hidden variants.
    public var visibleItems: [VaultItem] { items.filter { $0.variantOf == nil } }

    public func variant(of id: UUID) -> VaultItem? { items.first { $0.variantOf == id } }

    enum CodingKeys: String, CodingKey { case items, albums, preferences }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        items = try c.decodeIfPresent([VaultItem].self, forKey: .items) ?? []
        albums = try c.decodeIfPresent([Album].self, forKey: .albums) ?? []
        preferences = try c.decodeIfPresent([String: String].self, forKey: .preferences) ?? [:]
    }
}

/// Plain JSON next to the vault. Holds no secret in the clear.
public struct VaultManifest: Codable, Equatable, Sendable {
    public var format: Int
    public var vaultID: UUID
    public var passcodeKDF: KDFParams
    public var wrappedMasterKeyPasscode: Data
    public var recoverySalt: Data
    public var wrappedMasterKeyRecovery: Data
}

/// An open vault. Holds the master key in memory until it is released.
public final class Vault {
    public static let format = 1

    public let directory: URL
    public private(set) var manifest: VaultManifest
    public private(set) var index: VaultIndex
    /// Plaintext chunk size for new blobs. Existing blobs carry their own.
    public var chunkSize: UInt32 = BlobCipher.defaultChunkSize

    let masterKey: SymmetricKey  // internal: used by extensions in this module (inbox)

    private init(directory: URL, manifest: VaultManifest, masterKey: SymmetricKey) throws {
        self.directory = directory
        self.manifest = manifest
        self.masterKey = masterKey
        self.index = VaultIndex()
        self.index = try loadIndex()
    }

    // MARK: Paths and derived keys

    static func manifestURL(_ dir: URL) -> URL { dir.appendingPathComponent("vault.json") }
    var indexURL: URL { directory.appendingPathComponent("index.hbx") }
    var blobsURL: URL { directory.appendingPathComponent("blobs", isDirectory: true) }
    func blobURL(_ id: UUID) -> URL { blobsURL.appendingPathComponent("\(id.uuidString).hbx") }

    private var indexKey: SymmetricKey {
        KDF.hkdf(masterKey, salt: manifest.vaultID.rawData, info: "hushbox index v1")
    }
    private var blobWrapKey: SymmetricKey {
        KDF.hkdf(masterKey, salt: manifest.vaultID.rawData, info: "hushbox blob wrap v1")
    }

    static func passcodeKEK(_ passcode: String, params: KDFParams, pepper: Data) throws -> SymmetricKey {
        KDF.hkdf(try KDF.pbkdf2(passcode, params: params), salt: pepper, info: "hushbox passcode kek v1")
    }
    static func passcodeAAD(_ id: UUID) -> Data { Data("hbx-mk-passcode".utf8) + id.rawData }
    static func recoveryAAD(_ id: UUID) -> Data { Data("hbx-mk-recovery".utf8) + id.rawData }

    // MARK: Create and unlock

    /// Creates an empty vault in `directory` (must not contain a vault).
    /// Returns the open vault and the recovery key, which must be shown to the user once.
    public static func create(
        at directory: URL, passcode: String, pepper: Data,
        iterations: UInt32 = KDFParams.defaultIterations
    ) throws -> (Vault, RecoveryKey) {
        let fm = FileManager.default
        guard !fm.fileExists(atPath: manifestURL(directory).path) else {
            throw HushboxError.io("a vault already exists here")
        }
        try fm.createDirectory(at: directory.appendingPathComponent("blobs"), withIntermediateDirectories: true)

        let id = UUID()
        let masterKey = SymmetricKey(size: .bits256)
        let kdf = try KDFParams.fresh(iterations: iterations)
        let recovery = try RecoveryKey.generate()
        let recoverySalt = try SecureRandom.bytes(16)

        let manifest = VaultManifest(
            format: format,
            vaultID: id,
            passcodeKDF: kdf,
            wrappedMasterKeyPasscode: try Seal.seal(
                masterKey.rawData, key: try passcodeKEK(passcode, params: kdf, pepper: pepper),
                aad: passcodeAAD(id)),
            recoverySalt: recoverySalt,
            wrappedMasterKeyRecovery: try Seal.seal(
                masterKey.rawData, key: recovery.kek(salt: recoverySalt), aad: recoveryAAD(id))
        )
        try writeAtomically(try JSONEncoder.hushbox.encode(manifest), to: manifestURL(directory))
        let vault = try Vault(directory: directory, manifest: manifest, masterKey: masterKey)
        try vault.saveIndex()
        try vault.storeRecoveryKey(recovery)
        return (vault, recovery)
    }

    /// Number of encrypted items in a vault folder, readable without a key
    /// (anyone with the files can count them). Used to warn about an empty decoy.
    public static func storedItemCount(at directory: URL) -> Int {
        let blobs = directory.appendingPathComponent("blobs", isDirectory: true)
        let names = (try? FileManager.default.contentsOfDirectory(atPath: blobs.path)) ?? []
        return names.filter { $0.hasSuffix(".hbx") }.count
    }

    public static func readManifest(at directory: URL) throws -> VaultManifest {
        let data: Data
        do { data = try Data(contentsOf: manifestURL(directory)) } catch {
            throw HushboxError.io("no vault at \(directory.path)")
        }
        let manifest = try JSONDecoder().decode(VaultManifest.self, from: data)
        guard manifest.format == format else { throw HushboxError.unsupportedVersion(manifest.format) }
        return manifest
    }

    public static func unlock(at directory: URL, passcode: String, pepper: Data) throws -> Vault {
        let m = try readManifest(at: directory)
        let kek = try passcodeKEK(passcode, params: m.passcodeKDF, pepper: pepper)
        return try open(directory, m, wrapped: m.wrappedMasterKeyPasscode, kek: kek, aad: passcodeAAD(m.vaultID))
    }

    public static func unlock(at directory: URL, recoveryKey: RecoveryKey) throws -> Vault {
        let m = try readManifest(at: directory)
        return try open(directory, m, wrapped: m.wrappedMasterKeyRecovery,
                        kek: recoveryKey.kek(salt: m.recoverySalt), aad: recoveryAAD(m.vaultID))
    }

    /// For the Face ID path: the app keeps the master key in a biometry-protected Keychain item.
    public static func unlock(at directory: URL, masterKey: Data) throws -> Vault {
        let m = try readManifest(at: directory)
        let vault = try Vault(directory: directory, manifest: m, masterKey: SymmetricKey(data: masterKey))
        return vault
    }

    private static func open(_ dir: URL, _ m: VaultManifest, wrapped: Data, kek: SymmetricKey, aad: Data) throws -> Vault {
        let raw: Data
        do { raw = try Seal.open(wrapped, key: kek, aad: aad, what: "master key") } catch {
            throw HushboxError.wrongSecret
        }
        return try Vault(directory: dir, manifest: m, masterKey: SymmetricKey(data: raw))
    }

    /// Raw master key, only for storing in a biometry-protected Keychain item.
    public func masterKeyForKeychain() -> Data { masterKey.rawData }

    public func changePasscode(to passcode: String, pepper: Data, iterations: UInt32 = KDFParams.defaultIterations) throws {
        let kdf = try KDFParams.fresh(iterations: iterations)
        var m = manifest
        m.passcodeKDF = kdf
        m.wrappedMasterKeyPasscode = try Seal.seal(
            masterKey.rawData, key: try Self.passcodeKEK(passcode, params: kdf, pepper: pepper),
            aad: Self.passcodeAAD(m.vaultID))
        try Self.writeAtomically(try JSONEncoder.hushbox.encode(m), to: Self.manifestURL(directory))
        manifest = m
    }

    // MARK: Recovery key (viewable while unlocked)

    var recoveryStoreURL: URL { directory.appendingPathComponent("recovery.hbx") }
    private var recoveryStoreKey: SymmetricKey {
        KDF.hkdf(masterKey, salt: manifest.vaultID.rawData, info: "hushbox recovery store v1")
    }
    private var recoveryStoreAAD: Data { Data("hbx-recovery-store".utf8) + manifest.vaultID.rawData }

    func storeRecoveryKey(_ key: RecoveryKey) throws {
        try Self.writeAtomically(
            try Seal.seal(key.entropy, key: recoveryStoreKey, aad: recoveryStoreAAD), to: recoveryStoreURL)
    }

    /// The current recovery key, sealed under the master key so it can be shown again
    /// from an unlocked vault. Nil for vaults created before this existed, or if the
    /// stored copy no longer opens the manifest (e.g. an interrupted rotation).
    public func storedRecoveryKey() throws -> RecoveryKey? {
        guard let sealed = try? Data(contentsOf: recoveryStoreURL) else { return nil }
        let entropy = try Seal.open(sealed, key: recoveryStoreKey, aad: recoveryStoreAAD, what: "recovery key")
        guard entropy.count == 16 else { return nil }
        let key = RecoveryKey(entropy: entropy)
        // Only report a key that actually opens this vault.
        guard (try? Seal.open(manifest.wrappedMasterKeyRecovery, key: key.kek(salt: manifest.recoverySalt),
                              aad: Self.recoveryAAD(manifest.vaultID), what: "master key")) != nil
        else { return nil }
        return key
    }

    /// Replaces the recovery key. The old one stops working. Order matters: the new key
    /// is stored first and the manifest second, so a crash in between leaves the old key
    /// valid and storedRecoveryKey() returning nil, never a vault that only an unseen key opens.
    @discardableResult
    public func rotateRecoveryKey() throws -> RecoveryKey {
        let fresh = try RecoveryKey.generate()
        let salt = try SecureRandom.bytes(16)
        var m = manifest
        m.recoverySalt = salt
        m.wrappedMasterKeyRecovery = try Seal.seal(
            masterKey.rawData, key: fresh.kek(salt: salt), aad: Self.recoveryAAD(m.vaultID))
        try storeRecoveryKey(fresh)
        try Self.writeAtomically(try JSONEncoder.hushbox.encode(m), to: Self.manifestURL(directory))
        manifest = m
        return fresh
    }

    // MARK: Index

    private func loadIndex() throws -> VaultIndex {
        guard FileManager.default.fileExists(atPath: indexURL.path) else { return VaultIndex() }
        let sealed = try Data(contentsOf: indexURL)
        let plain: Data
        do { plain = try Seal.open(sealed, key: indexKey, aad: manifest.vaultID.rawData, what: "index") } catch {
            throw HushboxError.wrongSecret
        }
        return try JSONDecoder.hushbox.decode(VaultIndex.self, from: plain)
    }

    private func saveIndex(_ newIndex: VaultIndex? = nil) throws {
        let value = newIndex ?? index
        let sealed = try Seal.seal(try JSONEncoder.hushbox.encode(value), key: indexKey, aad: manifest.vaultID.rawData)
        try Self.writeAtomically(sealed, to: indexURL)
        index = value
    }

    // MARK: Items

    /// Encrypts a file into the vault. Blob first, index second: a crash leaves
    /// an orphan blob, never an entry without data.
    @discardableResult
    public func importFile(
        from source: URL, filename: String? = nil, contentType: String = "application/octet-stream",
        createdAt: Date? = nil, albumID: UUID? = nil, variantOf: UUID? = nil
    ) throws -> VaultItem {
        let id = UUID()
        let dest = blobURL(id)
        let input = try FileHandle(forReadingFrom: source)
        defer { try? input.close() }
        let bytes: Int64
        do {
            guard FileManager.default.createFile(atPath: dest.path, contents: nil, attributes: Self.protection) else {
                throw HushboxError.io("cannot create blob")
            }
            let output = try FileHandle(forWritingTo: dest)
            defer { try? output.close() }
            bytes = try BlobCipher.encrypt(input: input, output: output, wrapKey: blobWrapKey, fileID: id, chunkSize: chunkSize)
            try output.synchronize()
        } catch {
            try? FileManager.default.removeItem(at: dest)
            throw error
        }
        let attrs = try? FileManager.default.attributesOfItem(atPath: source.path)
        let item = VaultItem(
            id: id,
            filename: filename ?? source.lastPathComponent,
            contentType: contentType,
            byteCount: bytes,
            createdAt: createdAt ?? (attrs?[.creationDate] as? Date) ?? Date(),
            importedAt: Date(),
            albumID: albumID,
            variantOf: variantOf
        )
        var next = index
        next.items.append(item)
        try saveIndex(next)
        return item
    }

    @discardableResult
    public func importData(
        _ data: Data, filename: String, contentType: String = "application/octet-stream",
        createdAt: Date? = nil, albumID: UUID? = nil, variantOf: UUID? = nil
    ) throws -> VaultItem {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try data.write(to: tmp, options: Self.writeOptions)
        defer { try? FileManager.default.removeItem(at: tmp) }
        return try importFile(from: tmp, filename: filename, contentType: contentType,
                              createdAt: createdAt ?? Date(), albumID: albumID, variantOf: variantOf)
    }

    public func decrypt(_ id: UUID, to destination: URL) throws {
        guard index.items.contains(where: { $0.id == id }) else { throw HushboxError.notFound(id) }
        let input = try FileHandle(forReadingFrom: blobURL(id))
        defer { try? input.close() }
        guard FileManager.default.createFile(atPath: destination.path, contents: nil, attributes: Self.protection) else {
            throw HushboxError.io("cannot create \(destination.lastPathComponent)")
        }
        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }
        do {
            try BlobCipher.decrypt(input: input, output: output, wrapKey: blobWrapKey)
        } catch {
            try? output.close()
            try? FileManager.default.removeItem(at: destination)
            throw error
        }
    }

    public func data(for id: UUID) throws -> Data {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: tmp) }
        try decrypt(id, to: tmp)
        return try Data(contentsOf: tmp)
    }

    /// Index first, blob second: a crash leaves an orphan blob, never a dangling entry.
    /// Also deletes the item's hidden variants (e.g. its unstamped original).
    public func delete(_ id: UUID) throws { try delete([id]) }

    /// Deletes several items (and their hidden variants) with one index write.
    public func delete(_ ids: [UUID]) throws {
        let wanted = Set(ids)
        let gone = index.items.filter { wanted.contains($0.id) || $0.variantOf.map(wanted.contains) == true }.map(\.id)
        guard !gone.isEmpty else { return }
        var next = index
        next.items.removeAll { gone.contains($0.id) }
        for i in next.albums.indices where next.albums[i].coverItemID.map(gone.contains) == true { next.albums[i].coverItemID = nil }
        try saveIndex(next)
        for g in gone {
            try? FileManager.default.removeItem(at: blobURL(g))
            try? FileManager.default.removeItem(at: thumbURL(g))
        }
    }

    public func setPreference(_ key: String, _ value: String?) throws {
        var next = index
        next.preferences[key] = value
        try saveIndex(next)
    }

    /// Decrypts the whole blob without keeping the plaintext. Used before deleting
    /// an original from Photos: only a blob that reads back is a safe copy.
    public func verify(_ id: UUID) throws {
        guard index.items.contains(where: { $0.id == id }) else { throw HushboxError.notFound(id) }
        let input = try FileHandle(forReadingFrom: blobURL(id))
        defer { try? input.close() }
        let sink = try FileHandle(forWritingTo: URL(fileURLWithPath: "/dev/null"))
        defer { try? sink.close() }
        try BlobCipher.decrypt(input: input, output: sink, wrapKey: blobWrapKey)
    }

    // MARK: Thumbnails (small, sealed in one piece)

    var thumbsURL: URL { directory.appendingPathComponent("thumbs", isDirectory: true) }
    func thumbURL(_ id: UUID) -> URL { thumbsURL.appendingPathComponent("\(id.uuidString).hbx") }
    private var thumbKey: SymmetricKey {
        KDF.hkdf(masterKey, salt: manifest.vaultID.rawData, info: "hushbox thumb v1")
    }
    static func thumbAAD(_ id: UUID) -> Data { Data("hbx-thumb".utf8) + id.rawData }

    public func setThumbnail(_ data: Data, for id: UUID) throws {
        guard index.items.contains(where: { $0.id == id }) else { throw HushboxError.notFound(id) }
        try FileManager.default.createDirectory(at: thumbsURL, withIntermediateDirectories: true)
        try Self.writeAtomically(try Seal.seal(data, key: thumbKey, aad: Self.thumbAAD(id)), to: thumbURL(id))
    }

    /// Nil when no thumbnail was stored; throws if one exists but fails authentication.
    public func thumbnail(for id: UUID) throws -> Data? {
        guard let sealed = try? Data(contentsOf: thumbURL(id)) else { return nil }
        return try Seal.open(sealed, key: thumbKey, aad: Self.thumbAAD(id), what: "thumbnail")
    }

    public func setFavorite(_ id: UUID, _ favorite: Bool) throws {
        try update(id) { $0.isFavorite = favorite }
    }

    /// Marks or unmarks several items with one index write. Unknown ids are ignored.
    public func setFavorite(_ ids: [UUID], _ favorite: Bool) throws {
        let wanted = Set(ids)
        var next = index
        for i in next.items.indices where wanted.contains(next.items[i].id) { next.items[i].isFavorite = favorite }
        try saveIndex(next)
    }

    /// Empty or whitespace-only text removes the caption.
    public func setCaption(_ id: UUID, _ text: String?) throws {
        let trimmed = text?.trimmingCharacters(in: .whitespacesAndNewlines)
        try update(id) { $0.caption = (trimmed?.isEmpty ?? true) ? nil : trimmed }
    }

    /// Stores the edit recipe (nil or empty: back to the original). The blob is untouched.
    public func setEdits(_ id: UUID, _ recipe: String?) throws {
        try update(id) { $0.edits = (recipe?.isEmpty ?? true) ? nil : recipe }
    }

    private func update(_ id: UUID, _ change: (inout VaultItem) -> Void) throws {
        var next = index
        guard let i = next.items.firstIndex(where: { $0.id == id }) else { throw HushboxError.notFound(id) }
        change(&next.items[i])
        try saveIndex(next)
    }

    public func move(_ id: UUID, toAlbum albumID: UUID?) throws {
        guard index.items.contains(where: { $0.id == id }) else { throw HushboxError.notFound(id) }
        try move([id], toAlbum: albumID)
    }

    /// Puts several items in an album (nil: in no album) with one index write.
    /// An item is in at most one album. Hidden variants follow their item.
    public func move(_ ids: [UUID], toAlbum albumID: UUID?) throws {
        if let albumID, !index.albums.contains(where: { $0.id == albumID }) { throw HushboxError.notFound(albumID) }
        let wanted = Set(ids)
        var next = index
        for i in next.items.indices where wanted.contains(next.items[i].id) || next.items[i].variantOf.map(wanted.contains) == true {
            next.items[i].albumID = albumID
        }
        try saveIndex(next)
    }

    // MARK: Albums

    @discardableResult
    public func createAlbum(name: String, parentID: UUID? = nil) throws -> Album {
        let album = Album(id: UUID(), name: try Self.albumName(name), parentID: parentID, coverItemID: nil)
        var next = index
        next.albums.append(album)
        try saveIndex(next)
        return album
    }

    public func renameAlbum(_ albumID: UUID, to name: String) throws {
        var next = index
        guard let i = next.albums.firstIndex(where: { $0.id == albumID }) else { throw HushboxError.notFound(albumID) }
        next.albums[i].name = try Self.albumName(name)
        try saveIndex(next)
    }

    /// Trimmed; an empty name is refused.
    static func albumName(_ name: String) throws -> String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw HushboxError.io("an album needs a name") }
        return trimmed
    }

    public func setCover(album albumID: UUID, item itemID: UUID?) throws {
        var next = index
        guard let i = next.albums.firstIndex(where: { $0.id == albumID }) else { throw HushboxError.notFound(albumID) }
        next.albums[i].coverItemID = itemID
        try saveIndex(next)
    }

    /// Deletes an album; its items and sub-albums move up to the parent.
    public func deleteAlbum(_ albumID: UUID) throws {
        var next = index
        guard let album = next.albums.first(where: { $0.id == albumID }) else { throw HushboxError.notFound(albumID) }
        next.albums.removeAll { $0.id == albumID }
        for i in next.albums.indices where next.albums[i].parentID == albumID { next.albums[i].parentID = album.parentID }
        for i in next.items.indices where next.items[i].albumID == albumID { next.items[i].albumID = album.parentID }
        try saveIndex(next)
    }

    // MARK: Export (always free)

    /// Writes every item to `directory` with its original name (deduplicated) and date.
    @discardableResult
    public func exportAll(to directory: URL) throws -> [URL] {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var used = Set<String>()
        var written: [URL] = []
        for item in index.items.sorted(by: { $0.createdAt < $1.createdAt }) {
            let name = Self.uniqueName(Self.sanitize(item.filename), used: &used)
            let url = directory.appendingPathComponent(name)
            try decrypt(item.id, to: url)
            try? FileManager.default.setAttributes(
                [.creationDate: item.createdAt, .modificationDate: item.createdAt], ofItemAtPath: url.path)
            written.append(url)
        }
        return written
    }

    static func sanitize(_ name: String) -> String {
        var s = name.replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: ":", with: "_")
        s = s.replacingOccurrences(of: "\0", with: "")
        while s.hasPrefix(".") { s.removeFirst() }
        return s.isEmpty ? "item" : s
    }

    static func uniqueName(_ name: String, used: inout Set<String>) -> String {
        let ext = (name as NSString).pathExtension
        let base = (name as NSString).deletingPathExtension
        var candidate = name
        var n = 2
        while used.contains(candidate.lowercased()) {
            candidate = ext.isEmpty ? "\(base) (\(n))" : "\(base) (\(n)).\(ext)"
            n += 1
        }
        used.insert(candidate.lowercased())
        return candidate
    }

    // MARK: File protection

    #if os(iOS)
    static var protection: [FileAttributeKey: Any] { [.protectionKey: FileProtectionType.complete] }
    static let writeOptions: Data.WritingOptions = [.atomic, .completeFileProtection]
    #else
    static var protection: [FileAttributeKey: Any] { [:] }
    static let writeOptions: Data.WritingOptions = [.atomic]
    #endif

    static func writeAtomically(_ data: Data, to url: URL) throws {
        try data.write(to: url, options: writeOptions)
    }
}

extension JSONEncoder {
    static var hushbox: JSONEncoder {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .deferredToDate  // exact round trip; iso8601 drops fractions, 1970-based adds rounding
        e.outputFormatting = [.sortedKeys]
        return e
    }
}

extension JSONDecoder {
    static var hushbox: JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .deferredToDate
        return d
    }
}
