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

enum IOCtl {
    struct SymbolicLinkReparse {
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
