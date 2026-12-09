# AMSMB2


This is small Swift library for iOS, macOS, macCatalyst, tvOS, watchOS, visionOS (and Linux) which wraps [libsmb2 fork](https://github.com/zizicici/libsmb2) (based on [sahlberg/libsmb2](https://github.com/sahlberg/libsmb2)) and allows to connect a SMB2/3 share and do file operation.

[![License][license-image]][license-url]


## Getting Started

This fork lives at [zizicici/AMSMB2](https://github.com/zizicici/AMSMB2) and pins its own libsmb2 fork as a git submodule (`Dependencies/libsmb2`) — clone with `--recursive`. To use it, add the following dependency to your Package.swift:

```swift
dependencies: [
    .package(url: "https://github.com/zizicici/AMSMB2", .branch("master"))
]
```

You can then add the specific product dependency to your target:

```swift
dependencies: [
    .product(name: "AMSMB2", package: "AMSMB2"),
]
```

## Sessions

The package requires Swift 6.2 or later. The minimum deployment versions are iOS 14, macOS 11, macCatalyst 14, tvOS 14, watchOS 7 and visionOS 1.

Use `openSession(name:encrypted:)` to open an independent connection to a share. Each file operation and download stream stays bound to that connection. You can open multiple sessions from a manager with the same credentials.

```swift
import AMSMB2
import Foundation

func listFiles(on manager: SMB2Manager, share: String) async throws -> [String] {
    let session = try await manager.openSession(name: share)
    do {
        let entries = try await session.contentsOfDirectory(atPath: "/")
        try await session.close()
        return entries.compactMap { $0[.nameKey] as? String }
    } catch {
        try? await session.close(gracefully: false)
        throw error
    }
}
```

A graceful close finishes previously accepted transfers, including their final flush and close. An idle download stream keeps its place until the session closes. A forced close interrupts pending network waits, including waits with a disabled timeout. Cancelling a Swift file operation before its first native submission prevents it from reaching the server. An already submitted request retains its buffers until completion. Cancelling a transfer stops subsequent chunks.

A connection's timeout includes hostname resolution. The system resolver runs synchronously, so cancellation and deadline checks resume after it returns. Local transfers using a named pipe also depend on its peer to unblock file I/O.

Async sequence uploads coalesce small elements into batches of up to one write chunk, capped at 4 MiB of unread ordinary data. A larger element is consumed in slices. The producer can hold one additional element while waiting for space. Downloads using `AsyncThrowingStream` start on the first pull and read at most one chunk ahead of the consumer.

Directory copies read source files as they are reached and create each nonempty destination directory when entering it. A progress stop or error leaves the entries created up to that point.

Recursive removal checks the tree before it starts deleting. It removes symbolic links themselves, including a link at the requested path. On shares that omit file IDs or report creation times only in whole seconds, the check may need to keep one handle open per entry. If the server's open-file limit is reached during this check, the tree remains intact.

## Existing manager clients

`SMB2Manager.connectShare`, `disconnectShare`, the Objective-C completion handlers and the archive formats remain available. Manager operations capture the selected session at submission. Calling `disconnectShare` retires the manager's selected connections. Sessions returned by `openSession` have their own lifetime and close independently.

## License

While source code shipped with project is MIT licensed, but it links `libsmb2` which is `LGPL v2.1`, consequently the whole project becomes `LGPL v2.1`.

You **must** link this library dynamically to your app if you intend to distribute your app on App Store.

[license-image]: https://img.shields.io/github/license/zizicici/AMSMB2.svg
[license-url]: LICENSE
