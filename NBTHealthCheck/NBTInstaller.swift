//
//  NBTInstaller.swift
//  NBTHealthCheck
//
//  Порт установщика valinet/nbt-aacp (installer/nbt_aa_installer.py, релиз
//  v2026.12.14.48-be19f03d) на iOS. Один файл: SSH-движок, защита команд,
//  загрузка/проверка пакета, установка/удаление/перезагрузка/логи и экран SwiftUI.
//
//  ЗАВИСИМОСТЬ (Swift Package Manager): https://github.com/orlandos-nl/Citadel
//  (версия 0.12.1+). Citadel тянет форк swift-nio-ssh с поддержкой старых
//  алгоритмов NBT: ssh-rsa, diffie-hellman-group14-sha1, aes128-ctr + hmac-sha1.
//  SFTP у sshd NBT нет — файлы пишутся через exec-канал (cat > file) с stdin,
//  как в оригинальном установщике на paramiko.
//
//  ВАЖНО: это экспериментальное ПО, меняющее головное устройство автомобиля.
//  Только оригинальный NBT (iDrive 4, карты NEXT, HU_NBT). SSH должен быть
//  разблокирован (FeatureInstaller / serial), известен root-пароль.
//  iPhone подключается к OBD через ENET-кабель + Ethernet-адаптер, зажигание ON.
//  Всё на свой риск. См. дисклеймер upstream.
//

import SwiftUI
import Foundation
import CryptoKit
import Compression
import Network
import Darwin
import Citadel
import NIOCore
import NIOPosix
import NIOSSH
import NIOFoundationCompat
import NIOConcurrencyHelpers
import UniformTypeIdentifiers

// MARK: - Ошибки

struct NBTInstallError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

// MARK: - Константы (как в nbt_aa_installer.py)

enum NBT {
    static let defaultHost = "169.254.199.99"
    static let rtDir = "/var/opt/hmi/data/rw/NbtAndroidAutoRT"
    static let pluginDir = "/var/opt/hmi/data/rw/Plugins/NbtAndroidAuto"
    static let slotFile = rtDir + "/slot"
    static let slotInfo = "/fs/ram3/nbt-aa-slot-info"
    static let slotLink = "/fs/ram3/nbt-aa-slot"
    static let nativeDir = "/fs/ram3/nbt-aa-native"
    static let slotMark = "unproven"
    static let slotProven = "proven"

    static let releaseRepo = "valinet/nbt-aacp"
    static let pinnedTag = "v2026.12.14.48-be19f03d"
    // SHA-256 ассета NBT-AndroidAuto-Installer-<tag>-python.zip со страницы релиза
    static let pinnedZipSHA256 = "793f5c2e52e60ff9a136d98081cee19814d1942316956a8a9bbdb532feb4cdb0"
    static var zipAssetName: String { "NBT-AndroidAuto-Installer-\(pinnedTag)-python.zip" }
    static var zipURL: URL { URL(string: "https://github.com/\(releaseRepo)/releases/download/\(pinnedTag)/\(zipAssetName)")! }
    static var sumsURL: URL { URL(string: "https://github.com/\(releaseRepo)/releases/download/\(pinnedTag)/SHA256SUMS.txt")! }
}

// MARK: - POSIX cksum (CRC-32/CKSUM, как печатает cksum на QNX)

enum PosixCksum {
    static let table: [UInt32] = {
        (0..<256).map { i -> UInt32 in
            var c = UInt32(i) << 24
            for _ in 0..<8 { c = (c & 0x8000_0000) != 0 ? (c << 1) ^ 0x04C1_1DB7 : c << 1 }
            return c
        }
    }()
    static func sum(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0
        for b in data { crc = (crc << 8) ^ table[Int(((crc >> 24) ^ UInt32(b)) & 0xFF)] }
        var n = data.count
        while n != 0 { crc = (crc << 8) ^ table[Int(((crc >> 24) ^ UInt32(n & 0xFF)) & 0xFF)]; n >>= 8 }
        return ~crc
    }
}

// MARK: - Защита команд (порт refused / reads_only / simple_commands / live_syntax)
// Ни одна команда, меняющая файлы вне двух папок проекта, не уходит на устройство.

enum CommandGuard {
    static let changes: Set<String> = ["rm","rmdir","mv","cp","touch","mkdir","chmod","ln"]
    static let reads: Set<String> = ["uname","test","ls","cksum","cat","pidin","grep","sed","true","sloginfo","tail"]
    static let others: Set<String> = ["cd","echo","slay"]
    static let ourPrograms: Set<String> = ["native_service","nbt_cluster"]
    static let separators: Set<String> = ["&&","||",";","(",")","|","&"]
    static let operatorChars = Set("();<>|&")

    struct Part { var words: [String]; var targets: [String]; var after: String }

    /// Токенизация как shlex(posix=True, punctuation_chars=True, whitespace_split=True).
    static func tokenize(_ command: String) throws -> [String] {
        var tokens: [String] = []
        var word = ""
        var inWord = false
        var state: Character? = nil   // nil | "'" | "\""
        let chars = Array(command)
        var i = 0
        func push() { if inWord { tokens.append(word); word = ""; inWord = false } }
        while i < chars.count {
            let c = chars[i]
            if let s = state {
                if s == "'" {
                    if c == "'" { state = nil } else { word.append(c); inWord = true }
                } else {
                    if c == "\\" && i + 1 < chars.count { word.append(chars[i+1]); inWord = true; i += 1 }
                    else if c == "\"" { state = nil }
                    else { word.append(c); inWord = true }
                }
                i += 1; continue
            }
            if c == "\\" && i + 1 < chars.count { word.append(chars[i+1]); inWord = true; i += 2; continue }
            if c == "'" || c == "\"" { state = c; inWord = true; i += 1; continue }
            if operatorChars.contains(c) {
                push()
                var run = ""
                while i < chars.count && operatorChars.contains(chars[i]) { run.append(chars[i]); i += 1 }
                tokens.append(run)
                continue
            }
            if c == " " || c == "\t" || c == "\n" || c == "\r" { push(); i += 1; continue }
            word.append(c); inWord = true; i += 1
        }
        push()
        return tokens
    }

    static func liveSyntax(_ command: String) -> String? {
        let chars = Array(command)
        var state: Character? = nil
        var start = 0
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if state != "'" && c == "\\" { i += 2; continue }
            if state != "'" && (c == "`" || (c == "$" && i + 1 < chars.count && chars[i+1] == "(")) {
                return "подстановка команды"
            }
            if (c == "'" || c == "\"") && (state == nil || state == c) {
                if let s = state, s == c {
                    let content = chars[start..<i]
                    if !content.isEmpty && content.allSatisfy({ operatorChars.contains($0) }) {
                        return "экранированный оператор в кавычках"
                    }
                    state = nil
                } else { state = c; start = i + 1 }
            }
            i += 1
        }
        return nil
    }

    static func simpleCommands(_ command: String) throws -> [Part] {
        var tokens = try tokenize(command)
        tokens.append(";")
        var result: [Part] = []
        var words: [String] = [], targets: [String] = []
        var redirect: String? = nil
        for token in tokens {
            if separators.contains(token) {
                if !words.isEmpty || !targets.isEmpty { result.append(Part(words: words, targets: targets, after: token)) }
                words = []; targets = []
            } else if token == ">" || token == ">>" || token == ">&" {
                redirect = token
            } else if let r = redirect {
                if !(r == ">&" && (token.allSatisfy(\.isNumber) || token == "-")) { targets.append(token) }
                redirect = nil
            } else if !token.isEmpty && token.allSatisfy({ operatorChars.contains($0) }) {
                throw NBTInstallError("непонятный оператор оболочки: \(token)")
            } else {
                words.append(token)
            }
        }
        return result
    }

    /// Причина запрета, либо nil (команду можно отправить).
    static func refused(_ command: String, root: String = "") -> String? {
        var allowed = [NBT.rtDir, NBT.pluginDir, NBT.slotLink, NBT.slotInfo]
        if !root.isEmpty { allowed += [root + NBT.rtDir, root + NBT.pluginDir] }
        if let p = liveSyntax(command) { return p }
        let commands: [Part]
        do { commands = try simpleCommands(command) } catch { return error.localizedDescription }
        var cwd: String? = nil

        func outside(_ path: String) -> String? {
            if path.contains(where: { "*?[$`~".contains($0) }) { return "шаблон или переменная в \(path)" }
            var p = path
            if !p.hasPrefix("/") {
                guard let c = cwd else { return "относительный путь без cd: \(path)" }
                p = c + "/" + p
            }
            if p.split(separator: "/").contains(where: { $0 == "." || $0 == ".." }) { return "'.' или '..' в \(p)" }
            p = (p as NSString).standardizingPath
            if !allowed.contains(where: { p == $0 || p.hasPrefix($0 + "/") }) { return "вне наших папок: \(p)" }
            return nil
        }

        var last = "&&"
        for var part in commands {
            if last != "&&" { cwd = nil }
            last = part.after
            while let w = part.words.first, w.contains("="), !w.hasPrefix("/") { part.words.removeFirst() }
            for t in part.targets {
                if t == "/dev/null" { continue }
                if let p = outside(t) { return "запись: " + p }
            }
            if part.words.isEmpty { continue }
            let verb = (part.words[0] as NSString).lastPathComponent
            var args = part.words.dropFirst().filter { !$0.hasPrefix("-") }
            if !changes.contains(verb) && !reads.contains(verb) && !others.contains(verb) {
                return "программа, которую установщик не запускает: \(verb)"
            }
            if verb == "cd" {
                if let a = args.first {
                    if let p = outside(a) { return p }
                    cwd = a.hasPrefix("/") ? (a as NSString).standardizingPath : (((cwd ?? "") + "/" + a) as NSString).standardizingPath
                } else { return "cd без папки" }
            } else if changes.contains(verb) {
                if verb == "chmod" { args = Array(args.dropFirst()) }
                if args.isEmpty { return "\(verb) без пути" }
                for a in args {
                    if a == "2" { continue }
                    if let p = outside(a) { return "\(verb): \(p)" }
                }
            } else if verb == "slay" {
                var names: [String] = []
                let ws = part.words
                for i in 1..<ws.count {
                    let w = ws[i]
                    if !w.hasPrefix("-") && ws[i-1] != "-s" { names.append(w) }
                }
                if names.isEmpty || names.contains(where: { !ourPrograms.contains($0) }) {
                    return "slay не нашей программы: \(part.words.joined(separator: " "))"
                }
            }
        }
        return nil
    }

    static func readsOnly(_ command: String) -> Bool {
        guard let commands = try? simpleCommands(command) else { return false }
        for part in commands {
            if part.targets.contains(where: { $0 != "/dev/null" }) { return false }
            if let w = part.words.first, !reads.contains((w as NSString).lastPathComponent) { return false }
        }
        return true
    }
}

// MARK: - SSH-движок (exec-каналы со stdin, как paramiko в оригинале)

struct ExecResult {
    var code: Int
    var stdout: Data
    var stderr: Data
}

/// Сборщик stdout/stderr/exit-status одного exec-канала. Всё на event loop.
final class ExecCollector: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = SSHChannelData

    private var out = Data()
    private var err = Data()
    private var exitCode: Int? = nil
    private var sawEOF = false
    private var finished = false
    private let promise: EventLoopPromise<ExecResult>
    private var timeoutTask: Scheduled<Void>?
    private let timeout: TimeAmount
    weak var channelBox: ChannelBox?

    init(promise: EventLoopPromise<ExecResult>, timeout: TimeAmount) {
        self.promise = promise
        self.timeout = timeout
    }

    func handlerAdded(context: ChannelHandlerContext) {
        context.channel.setOption(ChannelOptions.allowRemoteHalfClosure, value: true).whenFailure { _ in }
        timeoutTask = context.eventLoop.scheduleTask(in: timeout) { [weak self] in
            self?.finish(error: NBTInstallError("Timeout (команда не завершилась за отведённое время)"))
            self?.channelBox?.channel.close(promise: nil)
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let cd = unwrapInboundIn(data)
        guard case .byteBuffer(var buf) = cd.data else { return }
        let bytes = buf.readData(length: buf.readableBytes) ?? Data()
        switch cd.type {
        case .channel: out.append(bytes)
        case .stdErr: err.append(bytes)
        default: break
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case let status as SSHChannelRequestEvent.ExitStatus:
            exitCode = status.exitStatus
            maybeDone()
        case is ChannelEvent.inputClosed:
            sawEOF = true
            maybeDone()
        case is ChannelFailureEvent:
            finish(error: NBTInstallError("Command failed: устройство отклонило exec-запрос"))
        default:
            context.fireUserInboundEventTriggered(event)
        }
    }

    func channelInactive(context: ChannelHandlerContext) {
        if let code = exitCode {
            finish(result: ExecResult(code: code, stdout: out, stderr: err))
        } else {
            finish(error: NBTInstallError("Соединение закрыто до получения кода возврата"))
        }
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        finish(error: error)
        context.close(promise: nil)
    }

    private func maybeDone() {
        // Как в оригинале: завершение по EOF + exit-status (не только по статусу).
        if sawEOF, let code = exitCode {
            finish(result: ExecResult(code: code, stdout: out, stderr: err))
        }
    }

    private func finish(result: ExecResult) {
        guard !finished else { return }
        finished = true
        timeoutTask?.cancel()
        promise.succeed(result)
    }
    private func finish(error: Error) {
        guard !finished else { return }
        finished = true
        timeoutTask?.cancel()
        promise.fail(error)
    }
}

final class ChannelBox: @unchecked Sendable { var channel: Channel!; init() {} }

/// Одно SSH-соединение с NBT. Последовательные exec-команды, как в оригинале.
final class NBTSession {
    private let group: MultiThreadedEventLoopGroup
    private var channel: Channel!
    private var client: SSHClient!
    private var sshHandler: NIOSSHHandler!
    private let log: @Sendable (String) -> Void
    var root: String = ""
    var dryRun: Bool = false

    init(host: String, port: Int, user: String, password: String,
         log: @escaping @Sendable (String) -> Void) async throws {
        self.group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        self.log = log
        do {
            var bootstrap = ClientBootstrap(group: group)
                .connectTimeout(.seconds(20))
                .channelOption(ChannelOptions.socket(IPPROTO_TCP, TCP_NODELAY), value: 1)
            if let idx = enetInterfaceIndex() {
                bootstrap = bootstrap.channelOption(ChannelOptions.socket(IPPROTO_IP, IP_BOUND_IF), value: Int(idx))
            }
            let ch = try await bootstrap.connect(host: host, port: port).get()
            var settings = SSHClientSettings(
                host: host, port: port,
                authenticationMethod: { .passwordBased(username: user, password: password) },
                hostKeyValidator: .acceptAnything()   // прямой кабель ENET
            )
            settings.algorithms = .all   // ssh-rsa + dh-group14-sha1 + aes128-ctr/hmac-sha1
            settings.connectTimeout = .seconds(20)
            let cl = try await SSHClient.connect(on: ch, settings: settings)
            let handler = try await ch.pipeline.handler(type: NIOSSHHandler.self).get()
            self.channel = ch; self.client = cl; self.sshHandler = handler
            log("SSH \(user)@\(host):\(port) — соединение установлено (старые алгоритмы NBT)")
        } catch {
            try? await group.shutdownGracefully()
            let msg = String(describing: error)
            if msg.contains("allAuthenticationOptionsFail") || msg.contains("Authentication") {
                throw NBTInstallError("Login failed: неверный пользователь или пароль.")
            }
            throw NBTInstallError("No connection to \(host):\(port) (\(msg)). Проверьте ENET-кабель, IP и зажигание.")
        }
    }

    func close() async {
        try? await client?.close()
        try? await group.shutdownGracefully()
    }

    /// Выполнить команду через защиту (refused). dryRun отправляет только чтения.
    func run(_ command: String, stdin: Data = Data(), timeout: TimeAmount = .seconds(120), check: Bool = true) async throws -> ExecResult {
        if let problem = CommandGuard.refused(command, root: root) {
            throw NBTInstallError("Refused, ничего не отправлено на устройство (\(problem)): \(command)")
        }
        if dryRun && !CommandGuard.readsOnly(command) {
            log("  dry run, не отправлено: \(command)")
            return ExecResult(code: 0, stdout: Data(), stderr: Data())
        }
        return try await execute(command, stdin: stdin, timeout: timeout, check: check)
    }

    /// Прямой exec без защиты — только для фиксированной внутренней команды перезагрузки.
    func executeRaw(_ command: String, timeout: TimeAmount = .seconds(30)) async throws -> ExecResult {
        try await execute(command, stdin: Data(), timeout: timeout, check: false)
    }

    private func execute(_ command: String, stdin: Data, timeout: TimeAmount, check: Bool) async throws -> ExecResult {
        let loop = channel.eventLoop
        let box = ChannelBox()
        let promise = loop.makePromise(of: ExecResult.self)
        let collector = ExecCollector(promise: promise, timeout: timeout)
        collector.channelBox = box

        let handlerBox = NIOLoopBoundBox(self.sshHandler!, eventLoop: loop)
        let child: Channel = try await loop.flatSubmit {
            let p = loop.makePromise(of: Channel.self)
            handlerBox.value.createChannel(p) { ch, _ in
                ch.pipeline.addHandler(collector)
            }
            loop.scheduleTask(in: .seconds(20)) { p.fail(NBTInstallError("Не удалось открыть SSH-канал")) }
            return p.futureResult
        }.get()
        box.channel = child

        try await child.triggerUserOutboundEvent(
            SSHChannelRequestEvent.ExecRequest(command: command, wantReply: true)
        ).get()

        if !stdin.isEmpty {
            var offset = 0
            while offset < stdin.count {
                let end = min(offset + 32768, stdin.count)
                let chunk = stdin.subdata(in: offset..<end)
                try await child.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(data: chunk)))).get()
                offset = end
            }
        }
        // EOF по stdin -> CHANNEL_EOF (аналог channel.shutdown_write()).
        try await child.close(mode: .output).get()

        let result: ExecResult
        do { result = try await promise.futureResult.get() }
        catch { try? await child.close(); throw error }
        try? await child.close()
        if check && result.code != 0 {
            let detail = String(data: result.stderr.isEmpty ? result.stdout : result.stderr, encoding: .utf8) ?? ""
            throw NBTInstallError("Command failed (\(result.code)): \(command)\n\(detail)")
        }
        return result
    }

    /// Атомарная запись файла: target.tmp, чтение обратно, сравнение, chmod, rename.
    func put(_ data: Data, target: String, mode: String) async throws {
        let tmp = target + ".tmp"
        if dryRun {
            if let problem = CommandGuard.refused("cat > '\(tmp)'", root: root) {
                throw NBTInstallError("Refused (\(problem)): \(target)")
            }
            log("  dry run, не записано: \(target) (\(data.count) байт)")
            return
        }
        _ = try await run("cat > '\(tmp)'", stdin: data)
        let back = try await run("cat '\(tmp)'")
        if back.stdout != data {
            _ = try? await run("rm -f '\(tmp)'", check: false)
            throw NBTInstallError("Read-back mismatch: \(target) (\(back.stdout.count) из \(data.count) байт)")
        }
        _ = try await run("chmod \(mode) '\(tmp)' && mv '\(tmp)' '\(target)'")
    }
}

/// Индекс интерфейса с IPv4 link-local (169.254.x.x) — ENET-адаптер.
func enetInterfaceIndex() -> UInt32? {
    var ifaddr: UnsafeMutablePointer<ifaddrs>? = nil
    guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
    defer { freeifaddrs(ifaddr) }
    var ptr: UnsafeMutablePointer<ifaddrs>? = first
    while let cur = ptr {
        let flags = Int32(cur.pointee.ifa_flags)
        if (flags & IFF_UP) != 0, let addr = cur.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) {
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST)
            let ip = String(cString: host)
            if ip.hasPrefix("169.254.") {
                let idx = if_nametoindex(cur.pointee.ifa_name)
                if idx != 0 { return idx }
            }
        }
        ptr = cur.pointee.ifa_next
    }
    return nil
}

// MARK: - Пакет установки (manifest.json + файлы из release python.zip)

struct PayloadManifest: Decodable {
    struct Entry: Decodable {
        let source: String
        let target: String
        let mode: String
        let size: Int
        let sha256: String
    }
    let version: String
    let layout: String
    let files: [Entry]
}

struct LoadedPayload {
    let version: String
    struct File { let source: String; let target: String; let mode: String; let data: Data }
    let files: [File]
}

enum Zip {
    /// Минимальный читатель ZIP: stored (0) и deflate (8). Достаточно для python.zip релиза.
    static func read(_ data: Data, onlyPrefix: String? = nil) throws -> [String: Data] {
        func u16(_ o: Int) -> Int { Int(data[o]) | (Int(data[o+1]) << 8) }
        func u32(_ o: Int) -> Int { Int(data[o]) | (Int(data[o+1]) << 8) | (Int(data[o+2]) << 16) | (Int(data[o+3]) << 24) }
        guard data.count > 22 else { throw NBTInstallError("ZIP слишком мал") }
        var eocd = -1
        let lower = max(0, data.count - 22 - 65535)
        var i = data.count - 22
        while i >= lower {
            if data[i] == 0x50 && data[i+1] == 0x4B && data[i+2] == 0x05 && data[i+3] == 0x06 { eocd = i; break }
            i -= 1
        }
        guard eocd >= 0 else { throw NBTInstallError("ZIP: не найден центральный каталог") }
        let count = u16(eocd + 10)
        var p = u32(eocd + 16)
        var out: [String: Data] = [:]
        for _ in 0..<count {
            guard p + 46 <= data.count, data[p] == 0x50, data[p+1] == 0x4B, data[p+2] == 0x01, data[p+3] == 0x02 else {
                throw NBTInstallError("ZIP: повреждён центральный каталог")
            }
            let method = u16(p + 10)
            let csize = u32(p + 20)
            let usize = u32(p + 24)
            let nlen = u16(p + 28), elen = u16(p + 30), clen = u16(p + 32)
            let lho = u32(p + 42)
            let name = String(data: data.subdata(in: (p+46)..<(p+46+nlen)), encoding: .utf8) ?? ""
            p += 46 + nlen + elen + clen
            if let prefix = onlyPrefix, !name.hasPrefix(prefix) { continue }
            if name.hasSuffix("/") { continue }
            guard lho + 30 <= data.count, data[lho] == 0x50, data[lho+1] == 0x4B, data[lho+2] == 0x03, data[lho+3] == 0x04 else {
                throw NBTInstallError("ZIP: повреждён локальный заголовок \(name)")
            }
            let lnlen = u16(lho + 26), lelen = u16(lho + 28)
            let start = lho + 30 + lnlen + lelen
            guard start + csize <= data.count else { throw NBTInstallError("ZIP: данные за пределами файла") }
            let comp = data.subdata(in: start..<(start + csize))
            let raw: Data
            if method == 0 {
                raw = comp
            } else if method == 8 {
                raw = try inflate(comp, expected: usize)
            } else {
                throw NBTInstallError("ZIP: метод сжатия \(method) не поддерживается")
            }
            guard raw.count == usize else { throw NBTInstallError("ZIP: размер \(name) не совпал") }
            out[name] = raw
        }
        return out
    }

    /// Raw DEFLATE (RFC 1951) через Compression (COMPRESSION_ZLIB = сырой deflate).
    static func inflate(_ input: Data, expected: Int) throws -> Data {
        if expected == 0 { return Data() }
        var output = Data(count: expected)
        let written: Int = output.withUnsafeMutableBytes { dst -> Int in
            input.withUnsafeBytes { src -> Int in
                guard let d = dst.bindMemory(to: UInt8.self).baseAddress,
                      let s = src.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                return compression_decode_buffer(d, expected, s, input.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard written == expected else { throw NBTInstallError("ZIP: не удалось распаковать (\(written)/\(expected))") }
        return output
    }

    static func crc32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for b in data {
            crc ^= UInt32(b)
            for _ in 0..<8 { crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB8_8320 : crc >> 1 }
        }
        return crc ^ 0xFFFF_FFFF
    }

    /// Минимальный писатель ZIP (stored) для диагностических логов.
    static func write(_ entries: [(name: String, data: Data)]) -> Data {
        var out = Data()
        var central = Data()
        func le16(_ v: Int) -> Data { withUnsafeBytes(of: UInt16(v).littleEndian) { Data(bytes: $0.baseAddress!, count: $0.count) } }
        func le32(_ v: UInt32) -> Data { withUnsafeBytes(of: v.littleEndian) { Data(bytes: $0.baseAddress!, count: $0.count) } }
        let now = Calendar.current.dateComponents([.year,.month,.day,.hour,.minute,.second], from: Date())
        let dosTime = ((now.hour ?? 0) << 11) | ((now.minute ?? 0) << 5) | ((now.second ?? 0) / 2)
        let dosDate = (((now.year ?? 1980) - 1980) << 9) | ((now.month ?? 1) << 5) | (now.day ?? 1)
        for e in entries {
            let nameData = Data(e.name.utf8)
            let crc = crc32(e.data)
            let offset = out.count
            out.append(le32(0x0403_4B50)); out.append(le16(20)); out.append(le16(0)); out.append(le16(0))
            out.append(le16(dosTime)); out.append(le16(dosDate))
            out.append(le32(crc)); out.append(le32(UInt32(e.data.count))); out.append(le32(UInt32(e.data.count)))
            out.append(le16(nameData.count)); out.append(le16(0))
            out.append(nameData); out.append(e.data)
            central.append(le32(0x0201_4B50)); central.append(le16(20)); central.append(le16(20)); central.append(le16(0)); central.append(le16(0))
            central.append(le16(dosTime)); central.append(le16(dosDate))
            central.append(le32(crc)); central.append(le32(UInt32(e.data.count))); central.append(le32(UInt32(e.data.count)))
            central.append(le16(nameData.count)); central.append(le16(0)); central.append(le16(0)); central.append(le16(0)); central.append(le16(0))
            central.append(le32(0)); central.append(le32(UInt32(offset)))
            central.append(nameData)
        }
        let cdOffset = out.count
        out.append(central)
        out.append(le32(0x0605_4B50)); out.append(le16(0)); out.append(le16(0))
        out.append(le16(entries.count)); out.append(le16(entries.count))
        out.append(le32(UInt32(central.count))); out.append(le32(UInt32(cdOffset))); out.append(le16(0))
        return out
    }
}

enum PayloadStore {
    static func sha256hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static var cacheURL: URL {
        let dir = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("nbt-aacp", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("\(NBT.pinnedTag)-python.zip")
    }

    /// Скачать python.zip релиза, проверить SHA-256 (по SHA256SUMS.txt или закреплённому эталону).
    static func download(log: @escaping @Sendable (String) -> Void) async throws -> Data {
        log("Загрузка \(NBT.zipAssetName)…")
        let (data, response) = try await URLSession.shared.data(from: NBT.zipURL)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw NBTInstallError("Не удалось скачать пакет (HTTP \((response as? HTTPURLResponse)?.statusCode ?? -1))")
        }
        var expected = NBT.pinnedZipSHA256
        if let (sums, _) = try? await URLSession.shared.data(from: NBT.sumsURL),
           let text = String(data: sums, encoding: .utf8) {
            for line in text.split(separator: "\n") {
                let parts = line.split(separator: " ", omittingEmptySubsequences: true)
                if parts.count >= 2 && parts[1].contains(NBT.zipAssetName) {
                    expected = String(parts[0]).lowercased()
                }
            }
        }
        let actual = sha256hex(data)
        guard actual == expected.lowercased() else {
            throw NBTInstallError("Payload damaged: SHA-256 пакета не совпал с эталоном релиза")
        }
        try? data.write(to: cacheURL)
        log("Пакет загружен и проверен: SHA-256 \(actual.prefix(16))… (\(data.count) байт)")
        return data
    }

    /// Распаковать payload/ и проверить каждый файл по manifest.json.
    static func load(fromZip data: Data) throws -> LoadedPayload {
        let entries = try Zip.read(data, onlyPrefix: "payload/")
        guard let manifestData = entries["payload/manifest.json"] else {
            throw NBTInstallError("Payload missing: нет payload/manifest.json (распакуйте весь zip релиза)")
        }
        let manifest = try JSONDecoder().decode(PayloadManifest.self, from: manifestData)
        guard manifest.layout == "slots" else {
            throw NBTInstallError("Пакет старше слотов (2026-12-06): скачайте текущий релиз")
        }
        var files: [LoadedPayload.File] = []
        for e in manifest.files {
            guard let d = entries["payload/" + e.source] else {
                throw NBTInstallError("Payload missing: \(e.source)")
            }
            guard sha256hex(d) == e.sha256.lowercased() else {
                throw NBTInstallError("Payload damaged: \(e.source)")
            }
            files.append(.init(source: e.source, target: e.target, mode: e.mode, data: d))
        }
        return LoadedPayload(version: manifest.version, files: files)
    }
}

// MARK: - Логика установки (порт install / uninstall / save_logs / reboot)

struct TargetFile { let path: String; let mode: String; let data: Data }

enum Installer {
    typealias Log = @Sendable (String) -> Void

    static func preflight(_ nbt: NBTSession, _ log: Log, root: String) async throws {
        let info = try await nbt.run("uname -s; uname -m; uname -r", check: false)
        let parts = (String(data: info.stdout, encoding: .utf8) ?? "").split(whereSeparator: \.isWhitespace).map(String.init)
        log("System: " + parts.joined(separator: " "))
        guard parts.first == "QNX" else {
            throw NBTInstallError("Это не QNX-устройство (uname: \(parts.joined(separator: " "))).")
        }
        let checks: [(String, String, Bool)] = [
            ("test -d '\(root)/var/opt/hmi/data/rw'", "Каталог HMI /var/opt/hmi/data/rw", true),
            ("test -x '\(root)/opt/mm/bin/NmeCmdLine'", "Cinemo NmeCmdLine (видеодекодер)", true),
            ("test -f '\(root)/opt/mm/lib/cinemo/cinemo_classes.xml'", "Конфигурация Cinemo", true),
            ("test -f '\(root)/opt/sys/lib/libsys_dsi_colibry.so.3'", "Библиотека DSI (контроллер iDrive)", false),
            ("test -e '\(root)/dev/DisplayManager:0'", "DisplayManager", false),
        ]
        for (cmd, what, required) in checks {
            let ok = try await nbt.run(cmd, check: false).code == 0
            log((ok ? "  ok      " : (required ? "  MISSING " : "  warning ")) + what)
            if required && !ok {
                throw NBTInstallError("Неподдерживаемое устройство: \(what) не найдено. Поддерживается только оригинальный NBT.")
            }
        }
        if try await nbt.run("test -d /opt/hmi/ID5/data/ro/Plugins/NbtAad -o -d /var/opt/hmi/data/rw/Plugins/NbtAad", check: false).code == 0 {
            log("  warning: установлено другое решение Android Auto (NbtAad) — не используйте оба сразу")
        }
        let probe = root + NBT.rtDir + "/.write-test"
        _ = try await nbt.run("mkdir -p '\(root + NBT.rtDir)' '\(root + NBT.pluginDir)'")
        if try await nbt.run("touch '\(probe)' && rm -f '\(probe)'", check: false).code != 0 {
            throw NBTInstallError("Каталог HMI доступен только для чтения.")
        }
    }

    static func slotState(_ nbt: NBTSession, root: String) async throws -> (running: String?, selected: String) {
        var running: String? = nil
        if root.isEmpty {
            let out = try await nbt.run("cat '\(NBT.slotInfo)'", check: false).stdout
            for line in (String(data: out, encoding: .ascii) ?? "").split(separator: "\n") {
                if line.hasPrefix("running=") {
                    let v = line.dropFirst(8).prefix(1)
                    if v == "a" || v == "b" { running = String(v) }
                }
            }
        }
        let out = try await nbt.run("cat '\(root + NBT.slotFile)'", check: false).stdout
        let s = (String(data: out, encoding: .ascii) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return (running, s.hasPrefix("b") ? "b" : "a")
    }

    static func listing(_ nbt: NBTSession, folder: String) async throws -> [String] {
        let out = try await nbt.run("ls '\(folder)'", check: false).stdout
        return (String(data: out, encoding: .utf8) ?? "")
            .split(whereSeparator: \.isWhitespace).map(String.init)
            .filter { $0 != "." && $0 != ".." && !$0.contains("/") }
    }

    static func installedSums(_ nbt: NBTSession, targets: [String]) async throws -> [String: (UInt32, Int)] {
        guard !targets.isEmpty else { return [:] }
        let cmd = "cksum " + targets.map { "'\($0)'" }.joined(separator: " ") + " 2>/dev/null"
        let out = try await nbt.run(cmd, check: false).stdout
        var sums: [String: (UInt32, Int)] = [:]
        for line in (String(data: out, encoding: .utf8) ?? "").split(separator: "\n") {
            let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true).map(String.init)
            if parts.count == 3, let crc = UInt32(parts[0]), let size = Int(parts[1]) {
                sums[parts[2]] = (crc, size)
            }
        }
        return sums
    }

    static func writeFiles(_ nbt: NBTSession, _ log: Log, entries: [TargetFile], force: Bool) async throws -> Int {
        let sums = force ? [:] : try await installedSums(nbt, targets: entries.map(\.path))
        var skipped = 0
        for e in entries {
            let name = (e.path as NSString).lastPathComponent
            if let s = sums[e.path], s.0 == PosixCksum.sum(e.data) && s.1 == e.data.count {
                _ = try await nbt.run("chmod \(e.mode) '\(e.path)'")
                log("  same  " + name.padding(toLength: 40, withPad: " ", startingAt: 0) + " \(e.data.count) байт")
                skipped += 1
                continue
            }
            log("  write " + name.padding(toLength: 40, withPad: " ", startingAt: 0) + " \(e.data.count) байт")
            try await nbt.put(e.data, target: e.path, mode: e.mode)
        }
        return skipped
    }

    static func installPluginFolder(_ nbt: NBTSession, _ log: Log, root: String, entries: [TargetFile], force: Bool) async throws {
        let folder = root + NBT.pluginDir
        let names = entries.map { ($0.path as NSString).lastPathComponent }.sorted()
        let present = try await listing(nbt, folder: folder)
        let sums = force ? [:] : try await installedSums(nbt, targets: entries.map(\.path))
        if present.sorted() == names && entries.allSatisfy({ e in
            if let s = sums[e.path] { return s.0 == PosixCksum.sum(e.data) && s.1 == e.data.count }
            return false
        }) {
            for n in names { log("  same  \(n)") }
            return
        }
        let staging = root + NBT.rtDir + "/plugin.new"
        let old = root + NBT.rtDir + "/plugin.old"
        _ = try await nbt.run("rm -rf '\(staging)' '\(old)' && mkdir -p '\(staging)'")
        for e in entries {
            let name = (e.path as NSString).lastPathComponent
            log("  write \(name) (\(e.data.count) байт)")
            try await nbt.put(e.data, target: staging + "/" + name, mode: e.mode)
        }
        _ = try await nbt.run("(test ! -d '\(folder)' || mv '\(folder)' '\(old)') && mv '\(staging)' '\(folder)' && rm -rf '\(old)'")
        log("  \(NBT.pluginDir): загрузчик и манифест заменены вместе")
    }

    static func install(_ nbt: NBTSession, _ log: Log, payload: LoadedPayload, root: String = "", force: Bool = false, slot: String? = nil) async throws {
        nbt.root = root
        log("Пакет \(payload.version), файлов: \(payload.files.count)")
        try await preflight(nbt, log, root: root)
        _ = try await nbt.run("chmod 700 '\(root + NBT.rtDir)'")
        let (running, selected) = try await slotState(nbt, root: root)
        let target = slot ?? (running == "a" ? "b" : running == "b" ? "a" : selected)
        log("Установка в слот \(target.uppercased()) (сейчас работает: \(running?.uppercased() ?? "нет"))")
        let slotDir = "\(root)\(NBT.rtDir)/slot-\(target)"
        var plugin: [TargetFile] = [], rest: [TargetFile] = []
        for f in payload.files {
            let replaced = f.target.replacingOccurrences(of: "{slot}", with: "\(NBT.rtDir)/slot-\(target)")
            let path = root + replaced
            let tf = TargetFile(path: path, mode: f.mode, data: f.data)
            if path.hasPrefix(root + NBT.pluginDir + "/") { plugin.append(tf) } else { rest.append(tf) }
        }
        // 1. Сначала метка: загрузчик не запустит недописанный слот.
        _ = try await nbt.run("mkdir -p '\(slotDir)' && touch '\(slotDir)/\(NBT.slotMark)' && rm -f '\(slotDir)/\(NBT.slotProven)'")
        let dirs = Set(rest.map { ($0.path as NSString).deletingLastPathComponent }).sorted()
        for d in dirs { _ = try await nbt.run("mkdir -p '\(d)'") }
        let skipped = try await writeFiles(nbt, log, entries: rest, force: force)
        log("  \(skipped) из \(rest.count) файлов без изменений, не перезаписаны")
        var keep = Set(rest.filter { $0.path.hasPrefix(slotDir + "/") }.map { ($0.path as NSString).lastPathComponent })
        keep.insert(NBT.slotMark); keep.insert("version")
        let current = try await listing(nbt, folder: slotDir)
        for name in current where !keep.contains(name) {
            log("  remove \(name) (нет в этом пакете)")
            _ = try await nbt.run("rm -rf '\(slotDir)/\(name)'", check: false)
        }
        try await nbt.put(Data("\(payload.version)\n".utf8), target: slotDir + "/version", mode: "644")
        // 2. Слот полон: снять метку, записать slot-файл.
        _ = try await nbt.run("rm -f '\(slotDir)/\(NBT.slotMark)'")
        try await nbt.put(Data("\(target)\n".utf8), target: root + NBT.slotFile, mode: "644")
        log("Слот \(target.uppercased()) полон и будет использован со следующего запуска.")
        // 3. Загрузчик и манифест.
        try await installPluginFolder(nbt, log, root: root, entries: plugin, force: force)
        // 4. Остатки дослотовой раскладки.
        var moved = Set(rest.filter { $0.path.hasPrefix(slotDir + "/") }.map { ($0.path as NSString).lastPathComponent })
        moved.insert("VERSION")
        let movedList = moved.sorted().map { "'\($0)'" }.joined(separator: " ")
        _ = try await nbt.run("cd '\(root + NBT.rtDir)' && rm -f \(movedList)", check: false)
        if root.isEmpty {
            _ = try await nbt.run("rm -f '\(NBT.slotLink)/\(NBT.slotMark)'", check: false)
        }
        let dpi = root + NBT.rtDir + "/vid.dpi"
        _ = try await nbt.run("test -f '\(dpi)' || echo 100 > '\(dpi)'")
        _ = try await nbt.run("rm -f '\(root + NBT.rtDir)/disabled'")
        _ = try await nbt.run("rm -f '\(root + NBT.rtDir)/gateway'", check: false)
        let ls = try await nbt.run("ls -l '\(root + NBT.rtDir)' '\(slotDir)' '\(root + NBT.pluginDir)'", check: false)
        log(String(data: ls.stdout, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "")
        log("Готово. Теперь перезапустите iDrive (кнопка «Перезагрузить ГУ» или удержание кнопки питания ~30 с). Затем: удержание BACK открывает CarPlay / Android Auto.")
    }

    static func uninstall(_ nbt: NBTSession, _ log: Log, root: String = "") async throws {
        nbt.root = root
        if try await nbt.run("test -d '\(root)/var/opt/hmi/data/rw'", check: false).code != 0 {
            throw NBTInstallError("Каталог HMI не найден.")
        }
        _ = try await nbt.run("test -d '\(root + NBT.rtDir)' && touch '\(root + NBT.rtDir)/disabled'", check: false)
        if root.isEmpty {
            log("  остановка сервиса Android Auto")
            _ = try await nbt.run("slay -f -Q -s TERM native_service", check: false)
            _ = try await nbt.run("slay -f -Q -s TERM nbt_cluster", check: false)
            try await Task.sleep(nanoseconds: 3_000_000_000)
            _ = try await nbt.run("rm -f '\(NBT.slotLink)' '\(NBT.slotInfo)'", check: false)
        }
        for dir in [NBT.pluginDir, NBT.rtDir] {
            _ = try await nbt.run("rm -r '\(root + dir)'", check: false)
            let still = try await nbt.run("test -e '\(root + dir)'", check: false).code == 0
            log("  \(still ? "НЕ удалено" : "удалено") \(dir)")
            if still { throw NBTInstallError("Не удалось удалить \(dir)") }
        }
        log("Удалено. После следующего перезапуска iDrive всё исчезнет.")
    }

    static func saveLogs(_ nbt: NBTSession, _ log: Log, root: String = "") async throws -> Data {
        nbt.root = root
        var sources: [String] = []
        for dir in [root + NBT.rtDir + "/logs", root + NBT.rtDir + "/logs.prev", root + NBT.rtDir + "/snapshots"] {
            if try await nbt.run("test -d '\(dir)'", check: false).code == 0 {
                for name in try await listing(nbt, folder: dir) { sources.append(dir + "/" + name) }
            }
        }
        sources += ["/fs/ram3/nbt-aa-plugin.log", "/fs/ram3/nbt-aa-boot.log", "/fs/ram3/nbt-aa-state", "/fs/ram3/nbt-cluster.log",
                    NBT.nativeDir + "/native.log", NBT.slotInfo, root + NBT.slotFile,
                    root + NBT.rtDir + "/slot-a/version", root + NBT.rtDir + "/slot-b/version",
                    root + NBT.rtDir + "/vid.dpi", "/fs/ram3/nbt-reboot.log"]
        if root.isEmpty {
            let names = try await listing(nbt, folder: NBT.nativeDir)
            for kind in ["carplay", "nbt_decoder", "capture"] {
                let found = names.filter { $0.hasPrefix(kind + "-") && $0.hasSuffix(".log") }
                    .compactMap { n -> (Int, String)? in
                        let mid = n.dropFirst(kind.count + 1).dropLast(4)
                        return Int(mid).map { ($0, n) }
                    }.sorted { $0.0 < $1.0 }
                for (_, n) in found.suffix(2) { sources.append(NBT.nativeDir + "/" + n) }
            }
        }
        var entries: [(name: String, data: Data)] = []
        for path in sources {
            let r = try await nbt.run("cat '\(path)'", check: false)
            if r.code == 0 {
                entries.append((String(path.drop(while: { $0 == "/" })), r.stdout))
            }
        }
        if root.isEmpty {
            let r = try await nbt.run("tail -4000 '\(NBT.nativeDir)/knob.log'", check: false)
            if r.code == 0 && !r.stdout.isEmpty {
                entries.append((String(NBT.nativeDir.dropFirst()) + "/knob.log", r.stdout))
            }
        }
        let overview = try await nbt.run("uname -a; ls -l \(root + NBT.rtDir) \(root + NBT.rtDir)/slot-a \(root + NBT.rtDir)/slot-b \(root + NBT.pluginDir); pidin 2>&1 | grep -e native_service -e nbt_ -e NmeCmdLine", check: false)
        entries.append(("overview.txt", overview.stdout))
        let slog = try await nbt.run("sloginfo 2>/dev/null | tail -3000", check: false)
        entries.append(("slog.txt", slog.stdout))
        log("Сохранено файлов: \(entries.count)")
        return Zip.write(entries)
    }

    /// Перезагрузка через nbt_reset на устройстве (фиксированная внутренняя команда, без защиты).
    static func sshReset(_ nbt: NBTSession, _ log: Log) async throws -> Bool {
        log("Перезагрузка ГУ (nbt_reset)…")
        let command = "R='\(NBT.rtDir)'; S='\(NBT.slotLink)'; test -x $S/nbt_reset || S=$R/slot-`sed 1q $R/slot 2>/dev/null`; "
            + "test -x $S/nbt_reset || S=$R; test -x $S/nbt_reset || exit 127; "
            + "LD_LIBRARY_PATH=/opt/sys/lib:/lib:/usr/lib $S/nbt_reset"
        let r = try await nbt.executeRaw(command, timeout: .seconds(30))
        if r.code == 127 { return false }
        if r.code != 0 {
            let detail = String(data: r.stdout + r.stderr, encoding: .utf8) ?? ""
            throw NBTInstallError("nbt_reset failed (\(r.code)): \(detail)")
        }
        return true
    }

    static func reboot(_ nbt: NBTSession?, host: String, _ log: Log) async throws {
        if let nbt = nbt {
            if try await sshReset(nbt, log) {
                log("Головное устройство перезагружается.")
                return
            }
            log("nbt_reset ещё не установлен — пробую прямой сброс через ENET…")
        }
        try await ENETReset.resetFromPhone(host: host, log: log)
        log("Головное устройство перезагружается.")
    }
}

// MARK: - Прямой сброс через ENET (HSFZ), запасной путь перезагрузки
// ВНИМАНИЕ: broadcast на iOS может требовать entitlement com.apple.developer.networking.multicast.
// Без него пробуем unicast по типовым адресам шлюза; если не вышло — удерживайте кнопку питания ГУ ~30–60 с.

enum ENETReset {
    typealias Log = @Sendable (String) -> Void

    static func resetFromPhone(host: String, log: Log) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                do { try resetBlocking(host: host, log: log); cont.resume() }
                catch { cont.resume(throwing: error) }
            }
        }
    }

    private static func sourceIP() -> String? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>? = nil
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            if let addr = cur.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) {
                var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                getnameinfo(addr, socklen_t(addr.pointee.sa_len), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST)
                let ip = String(cString: hostBuf)
                if ip.hasPrefix("169.254.") { return ip }
            }
            ptr = cur.pointee.ifa_next
        }
        return nil
    }

    private static func discoverGateway(source: String?, log: Log) -> String? {
        let candidates = ["169.254.255.255", "169.254.0.1", "169.254.1.1", "169.254.199.1"]
        let ident: [UInt8] = [0, 0, 0, 0, 0, 0x11]   // HSFZ identification
        for dest in candidates {
            let fd = socket(AF_INET, SOCK_DGRAM, 0)
            if fd < 0 { continue }
            defer { close(fd) }
            var one: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, socklen_t(MemoryLayout<Int32>.size))
            var tv = timeval(tv_sec: 2, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            if let src = source {
                var sa = sockaddr_in()
                sa.sin_family = sa_family_t(AF_INET); sa.sin_port = 0
                inet_pton(AF_INET, src, &sa.sin_addr)
                withUnsafePointer(to: &sa) { p in
                    p.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
                }
            }
            var dst = sockaddr_in()
            dst.sin_family = sa_family_t(AF_INET); dst.sin_port = UInt16(6811).bigEndian
            inet_pton(AF_INET, dest, &dst.sin_addr)
            let sent = ident.withUnsafeBytes { buf in
                withUnsafePointer(to: &dst) { p in
                    p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        sendto(fd, buf.baseAddress, buf.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            if sent < 0 { continue }
            var from = sockaddr_in(); var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            var buf = [UInt8](repeating: 0, count: 512)
            let n = withUnsafeMutablePointer(to: &from) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &len) }
            }
            if n > 0 {
                var ipBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                inet_ntop(AF_INET, &from.sin_addr, &ipBuf, socklen_t(ipBuf.count))
                let ip = String(cString: ipBuf)
                log("Шлюз найден: \(ip)")
                return ip
            }
        }
        return nil
    }

    private static func resetBlocking(host: String, log: Log) throws {
        log("Поиск шлюза автомобиля (HSFZ)…")
        let source = sourceIP()
        guard let gateway = discoverGateway(source: source, log: log) else {
            throw NBTInstallError("Шлюз не найден. Проверьте ENET-кабель и зажигание. Либо перезагрузите ГУ кнопкой питания (~30–60 с).")
        }
        log("Сброс через шлюз \(gateway) (UDS 11 01)…")
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        if fd < 0 { throw NBTInstallError("socket()") }
        defer { close(fd) }
        var tv = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var dst = sockaddr_in()
        dst.sin_family = sa_family_t(AF_INET); dst.sin_port = UInt16(6801).bigEndian
        inet_pton(AF_INET, gateway, &dst.sin_addr)
        let rc = withUnsafePointer(to: &dst) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if rc < 0 { throw NBTInstallError("Не удалось подключиться к шлюзу \(gateway):6801") }

        func sendAll(_ bytes: [UInt8]) throws {
            var off = 0
            while off < bytes.count {
                let n = bytes[off...].withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
                if n <= 0 { throw NBTInstallError("send()") }
                off += n
            }
        }
        func recvExact(_ n: Int) throws -> [UInt8] {
            var out: [UInt8] = []
            while out.count < n {
                var buf = [UInt8](repeating: 0, count: n - out.count)
                let r = recv(fd, &buf, buf.count, 0)
                if r <= 0 { throw NBTInstallError("Шлюз закрыл соединение / таймаут") }
                out.append(contentsOf: buf[0..<r])
            }
            return out
        }

        let payload: [UInt8] = [0xF4, 0x63, 0x11, 0x01]
        var frame: [UInt8] = [0, 0, 0, 4, 0, 0x01]
        frame += payload
        try sendAll(frame)
        var retries = 0
        let deadline = Date().addingTimeInterval(6)
        while Date() < deadline {
            let hdr: [UInt8]
            do { hdr = try recvExact(6) } catch { break }
            let length = (Int(hdr[0]) << 24) | (Int(hdr[1]) << 16) | (Int(hdr[2]) << 8) | Int(hdr[3])
            let ctrl = (Int(hdr[4]) << 8) | Int(hdr[5])
            if length > 4096 { throw NBTInstallError("Неверная длина кадра HSFZ (\(length))") }
            let body = try recvExact(length)
            if ctrl == 0x0002 { continue }
            if ctrl == 0x0012 { try sendAll([0, 0, 0, 1, 0, 0x13, 0xF4]); continue }
            if ctrl != 0x0001 || body.count < 2 { continue }
            let uds = Array(body[2...])
            if uds.count >= 2 && uds[0] == 0x51 && uds[1] == 0x01 {
                log("ГУ приняло сброс (51 01), перезагружается.")
                return
            }
            if uds.count >= 3 && uds[0] == 0x7F && uds[1] == 0x11 {
                if uds[2] == 0x78 { continue }
                if uds[2] == 0x21 && retries < 3 {
                    retries += 1
                    Thread.sleep(forTimeInterval: 0.25)
                    try sendAll(frame)
                    continue
                }
                throw NBTInstallError(String(format: "ГУ отклонило сброс (7F 11 %02X)", uds[2]))
            }
            throw NBTInstallError("Неожиданный ответ шлюза: " + uds.map { String(format: "%02X", $0) }.joined(separator: " "))
        }
        throw NBTInstallError("Нет ответа от шлюза. Перезагрузите ГУ кнопкой питания (~30–60 с).")
    }
}

// MARK: - Модель и экран установщика (вкладка SwiftUI)

@MainActor
final class InstallerModel: ObservableObject {
    @Published var host = NBT.defaultHost
    @Published var port = "22"
    @Published var user = "root"
    @Published var password = ""
    @Published var slotChoice = "auto"      // auto | a | b
    @Published var dryRun = false
    @Published var force = false

    @Published var payload: LoadedPayload?
    @Published var packageStatus = "Пакет не загружен"
    @Published var busy = false
    @Published var lines: [String] = []
    @Published var shareURL: URL?
    @Published var importing = false
    @Published var confirmUninstall = false
    @Published var confirmReboot = false

    func append(_ line: String) {
        let stamp = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        lines.append("[\(stamp)] \(line)")
        if lines.count > 2000 { lines.removeFirst(lines.count - 2000) }
    }
    nonisolated func logSink(_ line: String) {
        Task { @MainActor in self.append(line) }
    }

    private func makeSession() async throws -> NBTSession {
        guard let p = Int(port.trimmingCharacters(in: .whitespaces)) else {
            throw NBTInstallError("Неверный порт")
        }
        guard !password.isEmpty else {
            throw NBTInstallError("Введите root-пароль NBT (SSH должен быть разблокирован).")
        }
        return try await NBTSession(host: host.trimmingCharacters(in: .whitespaces), port: p,
                                    user: user.trimmingCharacters(in: .whitespaces), password: password,
                                    log: { [weak self] line in self?.logSink(line) })
    }

    func downloadPackage() {
        guard !busy else { return }
        busy = true
        Task {
            defer { busy = false }
            do {
                let data = try await PayloadStore.download(log: { [weak self] in self?.logSink($0) })
                let loaded = try PayloadStore.load(fromZip: data)
                payload = loaded
                packageStatus = "Пакет \(loaded.version) — \(loaded.files.count) файлов, SHA-256 проверен"
                append("Пакет готов: \(loaded.version)")
            } catch {
                append("Ошибка: \(error.localizedDescription)")
                packageStatus = "Ошибка загрузки пакета"
            }
        }
    }

    func importZip(_ url: URL) {
        guard !busy else { return }
        busy = true
        Task {
            defer { busy = false }
            let granted = url.startAccessingSecurityScopedResource()
            defer { if granted { url.stopAccessingSecurityScopedResource() } }
            do {
                let data = try Data(contentsOf: url)
                let loaded = try PayloadStore.load(fromZip: data)
                payload = loaded
                packageStatus = "Локальный пакет \(loaded.version) — \(loaded.files.count) файлов"
                append("Локальный пакет загружен: \(loaded.version) (\(url.lastPathComponent))")
            } catch {
                append("Ошибка: \(error.localizedDescription)")
            }
        }
    }

    private func withSession(_ work: @escaping (NBTSession) async throws -> Void) {
        guard !busy else { return }
        busy = true
        shareURL = nil
        Task {
            var session: NBTSession? = nil
            defer { busy = false }
            do {
                let s = try await makeSession()
                session = s
                s.dryRun = dryRun
                if dryRun { append("DRY RUN: отправляются только команды чтения; остальные печатаются.") }
                try await work(s)
            } catch {
                append("Ошибка: \(error.localizedDescription)")
            }
            await session?.close()
        }
    }

    func install() {
        guard let payload = payload else { append("Сначала загрузите пакет релиза."); return }
        let slot = slotChoice == "auto" ? nil : slotChoice
        let force = force
        withSession { s in
            try await Installer.install(s, { [weak self] in self?.logSink($0) }, payload: payload, force: force, slot: slot)
        }
    }

    func uninstall() {
        withSession { s in
            try await Installer.uninstall(s, { [weak self] in self?.logSink($0) })
        }
    }

    func reboot() {
        let host = host
        guard let p = Int(port) else { append("Неверный порт"); return }
        guard !busy else { return }
        busy = true
        Task {
            defer { busy = false }
            var session: NBTSession? = nil
            if !password.isEmpty {
                session = try? await NBTSession(host: host, port: p, user: user, password: password,
                                                log: { [weak self] in self?.logSink($0) })
            }
            do { try await Installer.reboot(session, host: host, { [weak self] in self?.logSink($0) }) }
            catch { append("Ошибка: \(error.localizedDescription)") }
            await session?.close()
        }
    }

    func saveLogs() {
        withSession { s in
            let data = try await Installer.saveLogs(s, { [weak self] in self?.logSink($0) })
            let url = FileManager.default.temporaryDirectory
                .appendingPathComponent("nbt-aa-logs-\(Int(Date().timeIntervalSince1970)).zip")
            try data.write(to: url)
            await MainActor.run {
                self.shareURL = url
                self.append("Логи сохранены: \(url.lastPathComponent)")
            }
        }
    }
}

struct NBTInstallerView: View {
    @StateObject private var model = InstallerModel()

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Label("Экспериментально. Меняет ГУ автомобиля. Только оригинальный NBT (iDrive 4, карты NEXT, HU_NBT).",
                          systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text("Машина припаркована, зажигание ON, аккумулятор заряжен. SSH разблокирован (FeatureInstaller/serial), известен root-пароль. iPhone подключён к OBD через ENET + Ethernet-адаптер. Первый запуск новой версии проверяет себя 2 минуты — не выключайте зажигание и не перезагружайте ГУ, пока индикатор не станет зелёным. Всё на свой риск.")
                        .font(.caption).foregroundStyle(.secondary)
                } header: { Text("Перед началом") }

                Section {
                    Text(model.packageStatus).font(.subheadline)
                    Button { model.downloadPackage() } label: {
                        Label("Скачать пакет релиза \(NBT.pinnedTag)", systemImage: "arrow.down.circle")
                    }.disabled(model.busy)
                    Button { model.importing = true } label: {
                        Label("Открыть локальный python.zip", systemImage: "doc.badge.plus")
                    }.disabled(model.busy)
                } header: { Text("Пакет установки") } footer: {
                    Text("Пакет скачивается с GitHub Releases и проверяется по SHA-256. Установка пишет только в /var/opt/hmi/data/rw/NbtAndroidAutoRT и …/Plugins/NbtAndroidAuto.")
                }

                Section("Подключение к NBT") {
                    TextField("IP-адрес NBT", text: $model.host)
                        .keyboardType(.numbersAndPunctuation).autocorrectionDisabled().textInputAutocapitalization(.never)
                    TextField("Порт (22, или 31 после HU Tool)", text: $model.port)
                        .keyboardType(.numberPad)
                    TextField("Пользователь", text: $model.user)
                        .autocorrectionDisabled().textInputAutocapitalization(.never)
                    SecureField("root-пароль", text: $model.password)
                    Picker("Слот", selection: $model.slotChoice) {
                        Text("Не работающий (авто)").tag("auto")
                        Text("A").tag("a")
                        Text("B").tag("b")
                    }
                }

                Section {
                    Toggle("Пробный прогон (dry run)", isOn: $model.dryRun)
                    Toggle("Перезаписать все файлы (force)", isOn: $model.force)
                } footer: {
                    Text("Dry run отправляет только команды чтения и печатает остальные — ничего не меняется на ГУ.")
                }

                Section {
                    Button { model.install() } label: {
                        Label("Установить / Обновить", systemImage: "square.and.arrow.down")
                    }.disabled(model.busy || model.payload == nil)
                    Button(role: .destructive) { model.confirmUninstall = true } label: {
                        Label("Удалить", systemImage: "trash")
                    }.disabled(model.busy)
                    Button { model.confirmReboot = true } label: {
                        Label("Перезагрузить ГУ", systemImage: "restart")
                    }.disabled(model.busy)
                    Button { model.saveLogs() } label: {
                        Label("Сохранить диагностические логи", systemImage: "ladybug")
                    }.disabled(model.busy)
                    if let url = model.shareURL {
                        ShareLink(item: url) { Label("Поделиться логами", systemImage: "square.and.arrow.up") }
                    }
                    if model.busy { ProgressView("Выполняется…") }
                }

                Section("Журнал") {
                    ScrollViewReader { proxy in
                        ScrollView {
                            VStack(alignment: .leading, spacing: 2) {
                                ForEach(Array(model.lines.enumerated()), id: \.offset) { idx, line in
                                    Text(line).font(.system(.caption, design: .monospaced))
                                        .textSelection(.enabled).id(idx)
                                }
                            }.frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(height: 240)
                        .onChange(of: model.lines.count) { _, _ in
                            if let last = model.lines.indices.last { proxy.scrollTo(last, anchor: .bottom) }
                        }
                    }
                }
            }
            .navigationTitle("Установщик CarPlay/AA")
            .fileImporter(isPresented: $model.importing, allowedContentTypes: [.zip], allowsMultipleSelection: false) { result in
                if case .success(let urls) = result, let url = urls.first { model.importZip(url) }
            }
            .confirmationDialog("Удалить Android Auto / CarPlay с NBT?", isPresented: $model.confirmUninstall, titleVisibility: .visible) {
                Button("Удалить", role: .destructive) { model.uninstall() }
                Button("Отмена", role: .cancel) {}
            }
            .confirmationDialog("Перезагрузить головное устройство?", isPresented: $model.confirmReboot, titleVisibility: .visible) {
                Button("Перезагрузить", role: .destructive) { model.reboot() }
                Button("Отмена", role: .cancel) {}
            }
        }
    }
}
