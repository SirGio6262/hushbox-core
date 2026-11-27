import CryptoKit
import Foundation

/// 128 random bits plus a 32-bit SHA-256 checksum, written as 32 Crockford
/// base32 characters in 8 groups of 4. Typing errors are detected, and the
/// ambiguous letters O, I and L are read as 0, 1 and 1.
public struct RecoveryKey: Equatable, Sendable, CustomStringConvertible {
    static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    let entropy: Data  // 16 bytes

    public static func generate() throws -> RecoveryKey {
        RecoveryKey(entropy: try SecureRandom.bytes(16))
    }

    init(entropy: Data) {
        precondition(entropy.count == 16)
        self.entropy = entropy
    }

    public init(parsing text: String) throws {
        var bits: UInt64 = 0
        var bitCount = 0
        var bytes = Data()
        for ch in text.uppercased() {
            if ch == "-" || ch == " " || ch == "\n" || ch == "\t" { continue }
            let c: Character
            switch ch {
            case "O": c = "0"
            case "I", "L": c = "1"
            default: c = ch
            }
            guard let value = Self.alphabet.firstIndex(of: c) else {
                throw HushboxError.invalidRecoveryKey
            }
            bits = (bits << 5) | UInt64(value)
            bitCount += 5
            if bitCount >= 8 {
                bitCount -= 8
                bytes.append(UInt8((bits >> UInt64(bitCount)) & 0xFF))
            }
        }
        guard bytes.count == 20, bitCount == 0 else { throw HushboxError.invalidRecoveryKey }
        let entropy = bytes.prefix(16)
        guard Self.checksum(entropy) == bytes.suffix(4) else { throw HushboxError.invalidRecoveryKey }
        self.init(entropy: Data(entropy))
    }

    static func checksum(_ entropy: Data) -> Data {
        Data(SHA256.hash(data: Data("hushbox-rk".utf8) + entropy).prefix(4))
    }

    /// `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`
    public var description: String {
        let payload = entropy + Self.checksum(entropy)
        var out = ""
        var bits: UInt64 = 0
        var bitCount = 0
        for byte in payload {
            bits = (bits << 8) | UInt64(byte)
            bitCount += 8
            while bitCount >= 5 {
                bitCount -= 5
                out.append(Self.alphabet[Int((bits >> UInt64(bitCount)) & 0x1F)])
            }
        }
        return stride(from: 0, to: out.count, by: 4).map { i in
            let start = out.index(out.startIndex, offsetBy: i)
            return String(out[start..<out.index(start, offsetBy: 4)])
        }.joined(separator: "-")
    }

    func kek(salt: Data) -> SymmetricKey {
        KDF.hkdf(SymmetricKey(data: entropy), salt: salt, info: "hushbox recovery kek v1")
    }
}
