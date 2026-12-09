# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

AMSMB2 is a Swift library that wraps [libsmb2 fork](https://github.com/zizicici/libsmb2) (based on [sahlberg/libsmb2](https://github.com/sahlberg/libsmb2)) to provide SMB2/3 file operations for Apple platforms (iOS 14+, macOS 11+, macCatalyst 14+, tvOS 14+, watchOS 7+, visionOS 1+) and Linux.

**License note:** The library must be linked dynamically due to libsmb2's LGPL v2.1 license requirements for App Store distribution.

## Build and Test Commands

```bash
# Build
swift build

# Run all tests
swift test

# Run a specific test
swift test --filter SMB2ManagerTests/testName

# AddressSanitizer regression guard (see Dependencies/FORK.md)
make asan-test

# Linux testing via Docker (self-contained image, swift:6.2)
make cleanlinuxtest
```

## Architecture

### Core Components

- **SMB2Manager** ([AMSMB2.swift](AMSMB2/AMSMB2.swift)) holds credentials, creates independent sessions and coordinates the existing share-switching API. Its coding and Objective-C interfaces support existing callers.
- **SMBSession** ([SMBSession.swift](AMSMB2/SMBSession.swift)) binds a share and a native client. Graceful close drains admitted operations. Forced close wakes pending requests.
- **SMB2FileOperations** ([FileOperations.swift](AMSMB2/FileOperations.swift)) supplies the common file API. Transfers and progress callbacks run outside the native context owner.
- **SMB2Client** ([Context.swift](AMSMB2/Context.swift)) owns the serial native executor, polling, callback lifetime and teardown. [NativeOperations.swift](AMSMB2/NativeOperations.swift) adapts the pinned C library's operations.

### Supporting modules

- [FileTransfer.swift](AMSMB2/FileTransfer.swift) and [Stream.swift](AMSMB2/Stream.swift) handle upload batches, download cursors and Foundation stream adaptation.
- [Directory.swift](AMSMB2/Directory.swift), [CopyDirectory.swift](AMSMB2/CopyDirectory.swift) and [Removal.swift](AMSMB2/Removal.swift) implement bounded traversal, copy and deletion policy.
- [FileHandle.swift](AMSMB2/FileHandle.swift) adapts native file handles, access rights, short I/O and remote close acknowledgement.
- [ObjCCompat.swift](AMSMB2/ObjCCompat.swift) bridges manager operations to Objective-C.

### Dependencies

- **libsmb2** - C library in `Dependencies/libsmb2/` (git submodule pinning the fork, see `Dependencies/FORK.md`), compiled as a Swift package target
- **swift-system** - `SystemPackage` on non-Darwin platforms (Darwin uses the SDK's `System`)
- **swift-atomics** - Used in tests only

## Code Style

The project uses SwiftFormat (`.swiftformat`) and swift-format (`.swift-format`):
- 4-space indentation
- 100/132 character line length
- File headers with MIT license
- LF line endings