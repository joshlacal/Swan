import Foundation
import Hummingbird
import HTTPTypes
import Petrel

/// The response headers for stored blob bytes, built in one place.
///
/// A blob is bytes its uploader chose, under a media type its uploader
/// declared. Every route that streams one — the public
/// `com.atproto.sync.getBlob` and the permissioned
/// `com.atproto.space.getBlob` — takes its headers from here, so the two
/// cannot drift apart. The values are the reference PDS's
/// (`packages/pds/src/api/com/atproto/sync/getBlob.ts`), verbatim:
///
/// - `X-Content-Type-Options: nosniff` stops a browser guessing a type other
///   than the declared one.
/// - `Content-Disposition: attachment` makes a browser that navigates to the
///   URL save the bytes instead of rendering them. The file name is the CID,
///   which is typed here so it can only ever be a canonical CID string.
/// - `Content-Security-Policy: default-src 'none'; sandbox` stops the bytes
///   loading or running anything should they be rendered regardless.
///
/// `Cache-Control: no-store` is Swan's own addition; the reference sets none.
func swanBlobResponseHeaders(
    cid: CID,
    storedMIMEType: String?,
    contentLength: Int
) -> HTTPFields {
    var headers: HTTPFields = [
        .contentType: safeBlobMIMEType(storedMIMEType),
        .cacheControl: "no-store",
    ]
    headers[.contentLength] = String(contentLength)
    headers[HTTPField.Name("X-Content-Type-Options")!] = "nosniff"
    headers[HTTPField.Name("Content-Disposition")!] =
        "attachment; filename=\"\(cid.string)\""
    headers[HTTPField.Name("Content-Security-Policy")!] =
        "default-src 'none'; sandbox"
    return headers
}

/// A media type that is safe to store and to emit as `Content-Type`.
///
/// Anything that is not one bare `type/subtype` of token characters — no
/// parameters, no whitespace, no control bytes — becomes
/// `application/octet-stream`. Applied to the declared type on upload and
/// again to the stored type on every read.
func safeBlobMIMEType(_ value: String?) -> String {
    guard let value,
          !value.isEmpty,
          value.utf8.count <= 255,
          value.utf8.allSatisfy({ byte in
              (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "Z"))
                  || (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "z"))
                  || (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9"))
                  || "!#$&^_.+-/".utf8.contains(byte)
          }),
          value.filter({ $0 == "/" }).count == 1,
          !value.hasPrefix("/"), !value.hasSuffix("/") else {
        return "application/octet-stream"
    }
    return value
}
