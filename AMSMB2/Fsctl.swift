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
        let target = destination.replacingOccurrences(of: "/", with: "\\")
        let isAbsolute = target.hasPrefix("\\")
            || (target.first?.isLetter == true && target.dropFirst().first == ":")
        let wireTarget = isAbsolute ? "\\??\\" + target : target
        // ReparseDataLength includes 12 bytes of fields and two copies of the UTF-16LE name.
        guard wireTarget.utf16.count <= (Int(UInt16.max) - 12) / 4 else {
            throw POSIXError(.invalidArgument, description: "Symbolic link target is too long.")
        }
        let name = wireTarget.data(using: .utf16LittleEndian)!
        let length = UInt16(name.count)
        self.init(capacity: 20 + 2 * name.count)
        append(value: UInt32(SMB2_REPARSE_TAG_SYMLINK))
        append(value: 12 + 2 * length)
        append(value: UInt16(0)) // reserved
        append(value: UInt16(0)) // substitute offset
        append(value: length)
        append(value: length) // print offset
        append(value: length)
        append(value: UInt32(isAbsolute ? 0 : 1))
        append(name)
        append(name)
    }
}
