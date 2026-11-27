import CryptoKit
import Foundation

/// A failed unlock attempt, recorded while the vault is locked.
public struct IntruderEvent: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var date: Date
    public var failedAttempts: Int
    public var photo: Data?

    public init(id: UUID = UUID(), date: Date = Date(), failedAttempts: Int, photo: Data? = nil) {
        self.id = id
        self.date = date
        self.failedAttempts = failedAttempts
        self.photo = photo
    }
}

/// Write-only-while-locked inbox. The vault keeps a P-256 key pair: the public
/// half sits in the clear so a locked app can seal events (ECIES: ephemeral
/// ECDH + HKDF-SHA256 + AES-GCM); the private half is sealed under the master
/// key, so only an unlocked vault can read them.
extension Vault {
    static func inboxPublicKeyURL(_ dir: URL) -> URL { dir.appendingPathComponent("inbox.pub") }
    static func inboxURL(_ dir: URL) -> URL { dir.appendingPathComponent("inbox", isDirectory: true) }
    var inboxPrivateKeyURL: URL { directory.appendingPathComponent("inbox.key") }
    private var inboxWrapKey: SymmetricKey {
        KDF.hkdf(masterKey, salt: manifest.vaultID.rawData, info: "hushbox inbox key v1")
    }
    private var inboxKeyAAD: Data { Data("hbx-inbox-key".utf8) + manifest.vaultID.rawData }

    public var intruderInboxEnabled: Bool {
        FileManager.default.fileExists(atPath: inboxPrivateKeyURL.path)
    }

    public static func intruderInboxEnabled(at dir: URL) -> Bool {
        FileManager.default.fileExists(atPath: inboxPublicKeyURL(dir).path)
    }

    public func enableIntruderInbox() throws {
        guard !intruderInboxEnabled else { return }
        let secret = P256.KeyAgreement.PrivateKey()
        try FileManager.default.createDirectory(at: Self.inboxURL(directory), withIntermediateDirectories: true)
        try Self.writeAtomically(
            try Seal.seal(secret.rawRepresentation, key: inboxWrapKey, aad: inboxKeyAAD), to: inboxPrivateKeyURL)
        try Self.writeAtomically(secret.publicKey.rawRepresentation, to: Self.inboxPublicKeyURL(directory))
    }

    public func disableIntruderInbox() {
        try? FileManager.default.removeItem(at: Self.inboxPublicKeyURL(directory))
        try? FileManager.default.removeItem(at: inboxPrivateKeyURL)
        try? FileManager.default.removeItem(at: Self.inboxURL(directory))
    }

    static func inboxKey(shared: SharedSecret, ephemeral: Data, recipient: Data) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: ephemeral + recipient,
            sharedInfo: Data("hushbox inbox v1".utf8), outputByteCount: 32)
    }

    /// Seals an event into a locked vault. Needs no secret. Returns false when the inbox is off.
    @discardableResult
    public static func depositIntruderEvent(_ event: IntruderEvent, inVaultAt dir: URL) throws -> Bool {
        guard let raw = try? Data(contentsOf: inboxPublicKeyURL(dir)) else { return false }
        let recipient = try P256.KeyAgreement.PublicKey(rawRepresentation: raw)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: recipient)
        let eph = ephemeral.publicKey.rawRepresentation
        let key = inboxKey(shared: shared, ephemeral: eph, recipient: raw)
        let sealed = try Seal.seal(try JSONEncoder.hushbox.encode(event), key: key, aad: event.id.rawData)
        try FileManager.default.createDirectory(at: inboxURL(dir), withIntermediateDirectories: true)
        try writeAtomically(eph + sealed, to: inboxURL(dir).appendingPathComponent("\(event.id.uuidString).hbx"))
        return true
    }

    /// Newest first. Entries that fail authentication are skipped, not fatal.
    public func intruderEvents() throws -> [IntruderEvent] {
        guard intruderInboxEnabled else { return [] }
        let secret = try P256.KeyAgreement.PrivateKey(rawRepresentation:
            try Seal.open(try Data(contentsOf: inboxPrivateKeyURL), key: inboxWrapKey, aad: inboxKeyAAD, what: "inbox key"))
        let recipient = secret.publicKey.rawRepresentation
        let files = (try? FileManager.default.contentsOfDirectory(at: Self.inboxURL(directory), includingPropertiesForKeys: nil)) ?? []
        var events: [IntruderEvent] = []
        for file in files where file.pathExtension == "hbx" {
            guard let id = UUID(uuidString: file.deletingPathExtension().lastPathComponent),
                  let blob = try? Data(contentsOf: file), blob.count > 64,
                  let eph = try? P256.KeyAgreement.PublicKey(rawRepresentation: blob.prefix(64)),
                  let shared = try? secret.sharedSecretFromKeyAgreement(with: eph)
            else { continue }
            let key = Self.inboxKey(shared: shared, ephemeral: Data(blob.prefix(64)), recipient: recipient)
            guard let plain = try? Seal.open(Data(blob.dropFirst(64)), key: key, aad: id.rawData, what: "event"),
                  var event = try? JSONDecoder.hushbox.decode(IntruderEvent.self, from: plain)
            else { continue }
            event.id = id
            events.append(event)
        }
        return events.sorted { $0.date > $1.date }
    }

    public func deleteIntruderEvent(_ id: UUID) {
        try? FileManager.default.removeItem(at: Self.inboxURL(directory).appendingPathComponent("\(id.uuidString).hbx"))
    }
}
