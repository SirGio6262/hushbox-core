import CryptoKit
import Foundation

/// Streaming file encryption, format v1 (see DESIGN.md).
public enum BlobCipher {
    static let magic = Data("HBX1".utf8)
    static let version: UInt8 = 1
    public static let defaultChunkSize: UInt32 = 1 << 20
    static let overhead = 12 + 16
    static let fixedHeaderSize = 4 + 1 + 4 + 16 + 2

    static func fileKeyAAD(_ fileID: UUID) -> Data { Data("hbx-file-key".utf8) + fileID.rawData }

    static func chunkAAD(headerHash: Data, index: UInt64, final: Bool) -> Data {
        var aad = headerHash
        aad.appendBE(index)
        aad.append(final ? 1 : 0)
        return aad
    }

    /// Encrypts `input` to `output`. Returns the number of plaintext bytes.
    @discardableResult
    public static func encrypt(
        input: FileHandle, output: FileHandle, wrapKey: SymmetricKey,
        fileID: UUID, chunkSize: UInt32 = defaultChunkSize
    ) throws -> Int64 {
        precondition(chunkSize > 0)
        let fileKey = SymmetricKey(size: .bits256)
        let wrapped = try Seal.seal(fileKey.rawData, key: wrapKey, aad: fileKeyAAD(fileID))

        var header = magic
        header.append(version)
        header.appendBE(chunkSize)
        header.append(fileID.rawData)
        header.appendBE(UInt16(wrapped.count))
        header.append(wrapped)
        try output.write(contentsOf: header)
        let headerHash = Data(SHA256.hash(data: header))

        let size = Int(chunkSize)
        var index: UInt64 = 0
        var total: Int64 = 0
        var current = try input.read(upToCount: size) ?? Data()
        while true {
            let next = current.count == size ? (try input.read(upToCount: size) ?? Data()) : Data()
            let isFinal = next.isEmpty
            let aad = chunkAAD(headerHash: headerHash, index: index, final: isFinal)
            try output.write(contentsOf: try Seal.seal(current, key: fileKey, aad: aad))
            total += Int64(current.count)
            if isFinal { break }
            current = next
            index += 1
        }
        return total
    }

    /// Decrypts `input` to `output`. Any tampering, reordering or truncation throws.
    public static func decrypt(input: FileHandle, output: FileHandle, wrapKey: SymmetricKey) throws {
        guard let fixed = try input.read(upToCount: fixedHeaderSize), fixed.count == fixedHeaderSize,
              fixed.prefix(4) == magic
        else { throw HushboxError.corrupted("blob header") }
        guard fixed[fixed.startIndex + 4] == version else {
            throw HushboxError.unsupportedVersion(Int(fixed[fixed.startIndex + 4]))
        }
        let chunkSize = fixed.readBE(UInt32.self, at: 5)
        let fileID = try UUID(rawData: fixed.subdata(in: (fixed.startIndex + 9)..<(fixed.startIndex + 25)))
        let wrappedLength = Int(fixed.readBE(UInt16.self, at: 25))
        guard chunkSize > 0, let wrapped = try input.read(upToCount: wrappedLength),
              wrapped.count == wrappedLength
        else { throw HushboxError.corrupted("blob header") }

        let fileKey = SymmetricKey(
            data: try Seal.open(wrapped, key: wrapKey, aad: fileKeyAAD(fileID), what: "file key"))
        let headerHash = Data(SHA256.hash(data: fixed + wrapped))

        let sealedSize = Int(chunkSize) + overhead
        var index: UInt64 = 0
        var current = try input.read(upToCount: sealedSize) ?? Data()
        guard !current.isEmpty else { throw HushboxError.corrupted("no chunks") }
        while true {
            let next = try input.read(upToCount: sealedSize) ?? Data()
            let isFinal = next.isEmpty
            let aad = chunkAAD(headerHash: headerHash, index: index, final: isFinal)
            let plain = try Seal.open(current, key: fileKey, aad: aad, what: "chunk \(index)")
            if !isFinal && plain.count != Int(chunkSize) { throw HushboxError.corrupted("short chunk") }
            try output.write(contentsOf: plain)
            if isFinal { break }
            current = next
            index += 1
        }
    }
}
