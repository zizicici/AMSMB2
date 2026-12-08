//
//  Parsers.swift
//  AMSMB2
//
//  Created by Amir Abbas on 10/29/19.
//  Copyright © 2019 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
import SMB2

extension String {
    init(_: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        self = try String(cString: dataPtr.unwrap().assumingMemoryBound(to: Int8.self))
    }
}

extension Array where Element == SMB2Share {
    init(_ client: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        defer { try? client.withThreadSafeContext { smb2_free_data($0, dataPtr) } }
        let reply = try dataPtr.unwrap().assumingMemoryBound(to: smb2_share_enum_reply.self).pointee
        // The wrapper only requests level-1 enumeration.
        guard reply.level == SMB2_SHARE_INFO_1.rawValue, let info = reply.share_info.info_1 else {
            self = []
            return
        }
        self = (0..<Int(clamping: reply.entries_read)).map { index in
            SMB2Share(
                // NDR unique pointers are legally NULL for empty name/remark.
                name: info[index].netname.map { String(cString: $0) } ?? "",
                props: .init(rawValue: info[index].type),
                comment: info[index].remark.map { String(cString: $0) } ?? ""
            )
        }
    }
}

extension Array where Element == SMB2FileChangeInfo {
    init(_ client: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        var result = [SMB2FileChangeInfo]()
        guard let dataPtr else {
            self = result
            return
        }
        // The notify chain is allocated by libsmb2 for the callback and is
        // owned by the callback receiver (its own sync wrapper frees it);
        // release it once the entries are copied into Swift values.
        defer {
            try? client.withThreadSafeContext {
                free_smb2_file_notify_change_information(
                    $0, dataPtr.assumingMemoryBound(to: smb2_file_notify_change_information.self)
                )
            }
        }
        dataPtr.withMemoryRebound(to: smb2_file_notify_change_information.self, capacity: 1) { head in
            // Walk node by node: appending the current node and then
            // advancing (appending the head before the loop and the node
            // before its successor inside it duplicated the first entry and
            // dropped the last).
            var current: UnsafeMutablePointer<smb2_file_notify_change_information>? = head
            while let node = current {
                if node.pointee.name != nil {
                    result.append(.init(node.pointee))
                }
                current = node.pointee.next
            }
        }
        self = result
    }
}

extension OpaquePointer {
    init(_: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        self = try OpaquePointer(dataPtr.unwrap())
    }
}

struct SMB2FileID: RawRepresentable {
    let rawValue: smb2_file_id
    
    init?(rawValue: smb2_file_id) {
        self.rawValue = rawValue
    }
    
    init(_: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        self.rawValue = try dataPtr.unwrap().assumingMemoryBound(to: smb2_create_reply.self).pointee
            .file_id
    }
}
