import Foundation

// Fixed read-only F-series requests; there is no arbitrary command entry point.
enum ENETRead: String, CaseIterable {
    case vin, integration, nbtIdentity, nbtSoftware, nbtFaults
    var target: UInt8 {
        switch self {
        case .vin, .integration: return 0x10 // ZGW
        default: return 0x63 // HU
        }
    }
    var payload: [UInt8] {
        switch self {
        case .vin: return [0x22, 0xF1, 0x90]
        case .integration: return [0x22, 0x10, 0x0B]
        case .nbtIdentity: return [0x22, 0xF1, 0x50]
        case .nbtSoftware: return [0x22, 0xF1, 0x01]
        case .nbtFaults: return [0x19, 0x02, 0x0C]
        }
    }
    var title: String {
        switch self {
        case .vin: return "VIN (ZGW)"
        case .integration: return "I-Level (ZGW)"
        case .nbtIdentity: return "Идентификатор NBT"
        case .nbtSoftware: return "Версии ПО NBT (SVK)"
        case .nbtFaults: return "Ошибки NBT (маска 0C)"
        }
    }
    var frame: Data {
        Data([0, 0, 0, UInt8(payload.count + 2), 0, 1, 0xF4, target] + payload)
    }
}

enum ENETParseError: Error { case invalid }

struct ENETFrame {
    let control: UInt16
    let body: [UInt8]
}

struct ENETFrameDecoder {
    private var bytes: [UInt8] = []
    mutating func append(_ data: Data) throws -> [ENETFrame] {
        bytes += data
        var frames: [ENETFrame] = []
        while bytes.count >= 6 {
            let count = bytes.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
            guard count <= 65536 else { throw ENETParseError.invalid }
            guard bytes.count >= count + 6 else { break }
            let control = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
            frames.append(ENETFrame(control: control, body: Array(bytes[6..<(6 + count)])))
            bytes.removeFirst(6 + count)
        }
        return frames
    }
}

enum ENETReply: Equatable {
    case ignore, pending, negative(UInt8), value(String), malformed
}

enum ENETCore {
    static func validHost(_ host: String) -> Bool {
        let p = host.split(separator: ".", omittingEmptySubsequences: false)
        guard p.count == 4, p[0] == "169", p[1] == "254",
              let a = UInt8(p[2]), let b = UInt8(p[3]),
              a != 0, a != 255 else { return false }
        return String(a) == String(p[2]) && String(b) == String(p[3])
    }
    static func hex(_ b: [UInt8]) -> String {
        b.map { String(format: "%02X", $0) }.joined(separator: " ")
    }
    static func reply(_ frame: ENETFrame, to request: ENETRead) -> ENETReply {
        if frame.control == 2 || frame.control == 0x12 { return .ignore }
        guard frame.control == 1, frame.body.count >= 3 else { return .malformed }
        guard frame.body[0] == request.target, frame.body[1] == 0xF4 else { return .ignore }
        let p = Array(frame.body.dropFirst(2))
        if p.first == 0x7F {
            guard p.count == 3, p[1] == request.payload[0] else { return .malformed }
            return p[2] == 0x78 ? .pending : .negative(p[2])
        }
        if request == .nbtFaults {
            guard p.count >= 3, Array(p.prefix(2)) == [0x59, 0x02], (p.count - 3) % 4 == 0 else { return .malformed }
            let records = Array(p.dropFirst(3))
            if records.isEmpty { return .value("Нет записей по запрошенной маске") }
            var lines: [String] = []
            for i in stride(from: 0, to: records.count, by: 4) {
                lines.append(hex(Array(records[i..<(i+3)])) + " (status " + hex([records[i+3]]) + ")")
            }
            return .value(lines.joined(separator: "\n"))
        }
        guard p.count > 3, Array(p.prefix(3)) == [0x62, request.payload[1], request.payload[2]] else { return .malformed }
        let data = Array(p.dropFirst(3))
        if request == .vin {
            let allowed = Set("ABCDEFGHJKLMNPRSTUVWXYZ0123456789".utf8)
            guard (data.count == 17 || data.count == 7), data.allSatisfy({ allowed.contains($0) }),
                  let vin = String(bytes: data, encoding: .ascii) else { return .malformed }
            return .value(vin)
        }
        if request == .integration {
            // Records and ordering vary. Report raw data until real fixtures validate decoding.
            return .value("HEX: " + hex(data))
        }
        if request == .nbtIdentity, data.allSatisfy({ (32...126).contains($0) }),
           let label = String(bytes: data, encoding: .ascii) { return .value(label) }
        return .value("HEX: " + hex(data))
    }
}
