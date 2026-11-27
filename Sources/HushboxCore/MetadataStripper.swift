#if canImport(ImageIO)
import Foundation
import ImageIO

public enum MetadataStripLevel: Sendable {
    /// Remove GPS location only.
    case location
    /// Remove all metadata except orientation.
    case all
}

/// Removes image metadata without re-encoding pixels where ImageIO allows it.
public enum MetadataStripper {
    public static func strip(_ data: Data, level: MetadataStripLevel) throws -> Data {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let type = CGImageSourceGetType(source)
        else { throw HushboxError.corrupted("not an image") }

        let out = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(out, type, 1, nil) else {
            throw HushboxError.corrupted("unsupported image type")
        }

        // CopyImageSource drops everything unless metadata is passed explicitly,
        // so we always pass the metadata we want to keep.
        let meta: CGImageMetadata
        switch level {
        case .location:
            meta = CGImageSourceCopyMetadataAtIndex(source, 0, nil) ?? CGImageMetadataCreateMutable()
        case .all:
            let m = CGImageMetadataCreateMutable()
            let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any]
            if let orientation = props?[kCGImagePropertyOrientation] {
                CGImageMetadataSetValueMatchingImageProperty(
                    m, kCGImagePropertyTIFFDictionary, kCGImagePropertyTIFFOrientation, orientation as CFTypeRef)
            }
            meta = m
        }
        var options: [CFString: Any] = [
            kCGImageDestinationMetadata: meta,
            kCGImageDestinationMergeMetadata: false,
            kCGImageMetadataShouldExcludeGPS: true,
        ]
        if level == .all { options[kCGImageMetadataShouldExcludeXMP] = true }

        var error: Unmanaged<CFError>?
        if CGImageDestinationCopyImageSource(dest, source, options as CFDictionary, &error) {
            return out as Data
        }
        throw HushboxError.corrupted("metadata strip failed: \(error?.takeRetainedValue().localizedDescription ?? "unknown")")
    }
}
#endif
