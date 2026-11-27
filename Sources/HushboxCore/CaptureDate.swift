#if canImport(ImageIO) && canImport(AVFoundation)
import AVFoundation
import Foundation
import ImageIO

/// When a photo or video was taken, read from the file itself, so no Photos
/// permission is needed. Nil when the file carries no date.
public enum CaptureDate {
    public static func ofImage(at url: URL) -> Date? {
        guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
              let props = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any]
        else { return nil }
        let exif = props[kCGImagePropertyExifDictionary] as? [CFString: Any]
        let tiff = props[kCGImagePropertyTIFFDictionary] as? [CFString: Any]
        let text = (exif?[kCGImagePropertyExifDateTimeOriginal] as? String)
            ?? (exif?[kCGImagePropertyExifDateTimeDigitized] as? String)
            ?? (tiff?[kCGImagePropertyTIFFDateTime] as? String)
        guard let text else { return nil }
        let offset = (exif?[kCGImagePropertyExifOffsetTimeOriginal] as? String)
            ?? (exif?[kCGImagePropertyExifOffsetTime] as? String)
        return parseExif(text, offset: offset)
    }

    /// EXIF "yyyy:MM:dd HH:mm:ss" with an optional "+03:00" offset. Without an
    /// offset the camera's local time is taken as this device's time zone.
    public static func parseExif(_ text: String, offset: String?, timeZone: TimeZone = .current) -> Date? {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.calendar = Calendar(identifier: .gregorian)
        if let offset, let tz = timeZoneFromOffset(offset) {
            f.timeZone = tz
        } else {
            f.timeZone = timeZone
        }
        f.dateFormat = "yyyy:MM:dd HH:mm:ss"
        let trimmed = String(text.trimmingCharacters(in: .whitespaces).prefix(19))
        guard let date = f.date(from: trimmed) else { return nil }
        // Cameras with an unset clock write 0000:00:00 or 1970; treat those as unknown.
        return date.timeIntervalSince1970 > 86_400 * 365 ? date : nil
    }

    static func timeZoneFromOffset(_ s: String) -> TimeZone? {
        let parts = s.trimmingCharacters(in: .whitespaces)
        guard parts.count == 6, let sign = parts.first, sign == "+" || sign == "-" else { return nil }
        let hm = parts.dropFirst().split(separator: ":")
        guard hm.count == 2, let h = Int(hm[0]), let m = Int(hm[1]) else { return nil }
        return TimeZone(secondsFromGMT: (sign == "-" ? -1 : 1) * (h * 3600 + m * 60))
    }

    public static func ofVideo(at url: URL) async -> Date? {
        let asset = AVURLAsset(url: url)
        guard let item = try? await asset.load(.creationDate) else { return nil }
        return try? await item.load(.dateValue)
    }
}
#endif
