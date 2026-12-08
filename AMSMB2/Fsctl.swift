//
//  Fsctl.swift
//  AMSMB2
//
//  Created by Amir Abbas on 7/10/18.
//  Copyright © 2018 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
import SMB2

protocol EncodableArgument: ContiguousBytes & DataProtocol where Index == Int, Element == UInt8 {}

extension EncodableArgument {
    var startIndex: Int {
        0
    }

    var endIndex: Int {
        regions.map(\.count).reduce(0, +)
    }

    subscript(index: Int) -> UInt8 {
        let data = regions.joined()
        let index = data.index(data.startIndex, offsetBy: index)
        return data[index]
    }

    subscript(bounds: Range<Index>) -> Data {
        let data = regions.joined()
        let start = data.index(data.startIndex, offsetBy: bounds.lowerBound)
        let end = data.index(data.startIndex, offsetBy: bounds.upperBound)
        return Data(data[start..<end])
    }

    func index(after i: Int) -> Int {
        i + 1
    }

    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try Data(regions.joined()).withUnsafeBytes(body)
    }
}

enum IOCtl {
    struct SymbolicLinkReparse: EncodableArgument {
        typealias Element = UInt8

        private let reparseTag: UInt32 = SMB2_REPARSE_TAG_SYMLINK
        let substituteName: String
        let printName: String
        let isRelative: Bool
        
        init(path: String, printName: String? = nil, isRelative: Bool = false) {
            let path = path.replacingOccurrences(of: "/", with: "\\")
            self.substituteName = path
            self.printName = printName ?? path
            self.isRelative = isRelative
        }

        var regions: [Data] {
            let substituteData = substituteName.data(using: .utf16LittleEndian)!
            let substituteLen = UInt16(substituteData.count)
            let printData = printName.data(using: .utf16LittleEndian)!
            let printLen = UInt16(printData.count)
            return [
                .init(value: reparseTag),
                // ReparseDataLength: everything from SubstituteNameOffset to
                // the end of PathBuffer, i.e. the 12 bytes of offset/length
                // fields plus the buffer itself ([MS-FSCC] 2.1.2.4).
                .init(value: UInt16(substituteData.count + printData.count + 12)),
                .init(value: 0 as UInt16), // reserved
                .init(value: 0 as UInt16), // substitute offset
                .init(value: substituteLen),
                .init(value: UInt16(substituteData.count)), // print offset
                .init(value: printLen),
                .init(value: UInt32(isRelative ? 1 : 0)),
                .init(substituteData),
                .init(printData),
            ]
        }
    }
}
