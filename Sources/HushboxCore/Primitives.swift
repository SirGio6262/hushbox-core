import CommonCrypto
import CryptoKit
import Foundation
import Security

public enum HushboxError: Error, Equatable, Sendable {
    /// Passcode, recovery key, pepper or master key does not open the vault.
    case wrongSecret
    /// Data failed authentication or is structurally invalid.
    case corrupted(String)
    case unsupportedVersion(Int)
    case invalidRecoveryKey
    case kdfFailed
    case randomFailed
    case notFound(UUID)
    case io(String)
}

enum SecureRandom {
    static func bytes(_ count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { buf in
            SecRandomCopyBytes(kSecRandomDefault, count, buf.baseAddress!)
        }
        guard status == errSecSuccess else { throw HushboxError.randomFailed }
        return data
    }
}

/// PBKDF2 parameters stored next to the wrapped key.
public struct KDFParams: Codable, Equatable, Sendable {
    public var salt: Data
    public var iterations: UInt32

    public static let defaultIterations: UInt32 = 600_000

    static func fresh(iterations: UInt32) throws -> KDFParams {
        KDFParams(salt: try SecureRandom.bytes(16), iterations: iterations)
    }
}

enum KDF {
    /// The passcode as the key derivation sees it: NFC, with every decimal digit
    /// (Arabic-Indic ١٢٣, Devanagari १२३, full-width １２３…) mapped to ASCII 0–9, so the
    /// same passcode works whichever keyboard layout is active. ASCII input is unchanged.
    static func normalize(_ secret: String) -> String {
        var out = ""
        for scalar in secret.precomposedStringWithCanonicalMapping.unicodeScalars {
            if scalar.properties.numericType == .decimal,
               let value = scalar.properties.numericValue, value >= 0, value <= 9 {
                out.unicodeScalars.append(Unicode.Scalar(UInt8(48 + Int(value))))
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }

    /// PBKDF2-HMAC-SHA512 over the normalised UTF-8 secret, 32-byte output.
    static func pbkdf2(_ secret: String, params: KDFParams) throws -> SymmetricKey {
        let password = Array(normalize(secret).utf8CString.dropLast())
        guard !password.isEmpty else { throw HushboxError.wrongSecret }
        let salt = [UInt8](params.salt)
        var out = [UInt8](repeating: 0, count: 32)
        defer { out.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
        let status = CCKeyDerivationPBKDF(
            CCPBKDFAlgorithm(kCCPBKDF2),
            password, password.count,
            salt, salt.count,
            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512),
            params.iterations,
            &out, out.count
        )
        guard status == kCCSuccess else { throw HushboxError.kdfFailed }
        return SymmetricKey(data: out)
    }

    static func hkdf(_ ikm: SymmetricKey, salt: Data, info: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm, salt: salt, info: Data(info.utf8), outputByteCount: 32
        )
    }
}

/// AES-256-GCM with a random nonce; output is nonce | ciphertext | tag.
enum Seal {
    static func seal(_ plaintext: Data, key: SymmetricKey, aad: Data) throws -> Data {
        let box = try AES.GCM.seal(plaintext, using: key, authenticating: aad)
        guard let combined = box.combined else { throw HushboxError.corrupted("seal") }
        return combined
    }

    /// Throws `HushboxError.corrupted` on any authentication failure.
    static func open(_ combined: Data, key: SymmetricKey, aad: Data, what: String) throws -> Data {
        do {
            let box = try AES.GCM.SealedBox(combined: combined)
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw HushboxError.corrupted(what)
        }
    }
}

extension SymmetricKey {
    var rawData: Data { withUnsafeBytes { Data($0) } }
}

extension UUID {
    var rawData: Data { withUnsafeBytes(of: uuid) { Data($0) } }

    init(rawData data: Data) throws {
        guard data.count == 16 else { throw HushboxError.corrupted("uuid") }
        self = data.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
    }
}

extension Data {
    mutating func appendBE<T: FixedWidthInteger>(_ value: T) {
        var be = value.bigEndian
        Swift.withUnsafeBytes(of: &be) { append(contentsOf: $0) }
    }

    func readBE<T: FixedWidthInteger>(_: T.Type, at offset: Int) -> T {
        var value: T = 0
        for byte in self[(startIndex + offset)..<(startIndex + offset + MemoryLayout<T>.size)] {
            value = (value << 8) | T(byte)
        }
        return value
    }
}
