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

extension Data {
    init(symbolicLinkReparseTarget destination: String) throws {
        try destination.validateCString()
        // The server resolves the substitute name. Readlink prefers the user-facing print name.
        let printName = destination.replacingOccurrences(of: "/", with: "\\")
        let substituteName: String
        let isAbsolute = printName.hasPrefix("\\")
            || (printName.first?.isASCII == true && printName.first?.isLetter == true && printName.dropFirst().first == ":")
        if printName.hasPrefix(#"\\?\"#) || printName.hasPrefix(#"\\.\"#) {
            substituteName = #"\??\"# + printName.dropFirst(4)
        } else if printName.hasPrefix(#"\\"#) {
            substituteName = #"\??\UNC\"# + printName.dropFirst(2)
        } else {
            substituteName = isAbsolute ? #"\??\"# + printName : printName
        }
        // ReparseDataLength includes 12 bytes of fields and both UTF-16LE names.
        let substituteLength = substituteName.utf16.count
        let printLength = printName.utf16.count
        let maxCodeUnits = (Int(UInt16.max) - 12) / 2
        guard printLength <= maxCodeUnits, substituteLength <= maxCodeUnits - printLength else {
            throw POSIXError(.invalidArgument, description: "Symbolic link target is too long.")
        }
        let substitute = substituteName.data(using: .utf16LittleEndian)!
        let print = isAbsolute ? printName.data(using: .utf16LittleEndian)! : substitute
        self.init(capacity: 20 + substitute.count + print.count)
        append(value: UInt32(SMB2_REPARSE_TAG_SYMLINK))
        append(value: UInt16(12 + substitute.count + print.count))
        append(value: UInt16(0)) // reserved
        append(value: UInt16(0)) // substitute offset
        append(value: UInt16(substitute.count))
        append(value: UInt16(substitute.count)) // print offset
        append(value: UInt16(print.count))
        append(value: UInt32(isAbsolute ? 0 : 1))
        append(substitute)
        append(print)
    }
}
