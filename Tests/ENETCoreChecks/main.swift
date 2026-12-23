import Foundation

func check(_ condition: @autoclosure () -> Bool, _ label: String) {
    if !condition() { fatalError(label) }
}

check(ENETCore.validHost("169.254.1.1"), "gateway")
check(!ENETCore.validHost("8.8.8.8"), "public host")
check(!ENETCore.validHost("169.254.255.255"), "broadcast")
check(!ENETCore.validHost("169.254.01.1"), "ambiguous host")
check(ENETRead.allCases.allSatisfy { [0x22, 0x19].contains($0.payload[0]) }, "read allowlist")
check(Array(ENETRead.vin.frame) == [0,0,0,5,0,1,0xF4,0x10,0x22,0xF1,0x90], "request framing")
let body: [UInt8] = [0x10,0xF4,0x62,0xF1,0x90] + Array("WBA12345678901234".utf8)
let wire = Data([0,0,0,UInt8(body.count),0,1] + body)
var decoder = ENETFrameDecoder()
let first = try decoder.append(wire.prefix(4))
check(first.isEmpty, "fragment")
let second = try decoder.append(wire.dropFirst(4))
check(second.count == 1, "reassembly")
check(ENETCore.reply(second[0], to: .vin) == .value("WBA12345678901234"), "VIN")
let ack = Data([0,0,0,0,0,2])
let combined = try decoder.append(ack + wire)
check(combined.count == 2, "coalesced frames")
check(ENETCore.reply(combined[0], to: .vin) == .ignore, "ack")
check(ENETCore.reply(ENETFrame(control: 1, body: [0x10,0xF4,0x7F,0x22,0x78]), to: .vin) == .pending, "pending")
check(ENETCore.reply(ENETFrame(control: 1, body: [0x10,0xF4,0x7F,0x22,0x31]), to: .vin) == .negative(0x31), "negative")
check(ENETCore.reply(ENETFrame(control: 1, body: [0x63,0xF4,0x59,2,0xFF,1,2,3,8]), to: .nbtFaults) == .value("01 02 03 (status 08)"), "DTC")
check(ENETCore.reply(ENETFrame(control: 1, body: [0x63,0xF4,0x59,2,0xFF,1]), to: .nbtFaults) == .malformed, "truncated DTC")
do {
    _ = try decoder.append(Data([0xFF,0,0,0,0,1]))
    fatalError("oversized frame accepted")
} catch ENETParseError.invalid {}
print("ENET checks passed")
