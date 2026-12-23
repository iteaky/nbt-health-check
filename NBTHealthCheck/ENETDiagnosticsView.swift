import SwiftUI
import Foundation
import Network

// A short, one-request connection on the wired interface only. No session changes,
// security access, reset, programming, or diagnostic fault clearing.
private final class ENETExchange {
    private let queue = DispatchQueue(label: "nbt.enet.read")
    private let connection: NWConnection
    private let request: ENETRead
    private var decoder = ENETFrameDecoder()
    private var completion: ((String, Bool) -> Void)?
    private var timer: DispatchWorkItem?
    private var sent = false

    init(host: String, request: ENETRead) {
        self.request = request
        let params = NWParameters.tcp
        params.requiredInterfaceType = .wiredEthernet
        connection = NWConnection(host: NWEndpoint.Host(host), port: 6801, using: params)
    }

    func run() async -> (String, Bool) {
        await withCheckedContinuation { continuation in
            queue.async {
                self.completion = { text, valid in continuation.resume(returning: (text, valid)) }
                let timeout = DispatchWorkItem { [weak self] in self?.finish("Тайм-аут: нет подтверждённого ответа", false) }
                self.timer = timeout
                self.queue.asyncAfter(deadline: .now() + 6, execute: timeout)
                self.connection.stateUpdateHandler = { [weak self] state in
                    guard let self = self else { return }
                    switch state {
                    case .ready:
                        guard !self.sent else { return }
                        guard self.connection.currentPath?.usesInterfaceType(.wiredEthernet) == true else {
                            self.finish("Нет подтверждённого маршрута Ethernet", false)
                            return
                        }
                        self.sent = true
                        self.connection.send(content: self.request.frame, completion: .contentProcessed { [weak self] error in
                            guard let self = self else { return }
                            if let error = error { self.finish("Ошибка отправки: " + error.localizedDescription, false) }
                            else { self.receive() }
                        })
                    case .failed(let error): self.finish("Ошибка ENET: " + error.localizedDescription, false)
                    case .cancelled: self.finish("Соединение закрыто", false)
                    default: break
                    }
                }
                self.connection.start(queue: self.queue)
            }
        }
    }

    private func receive() {
        guard completion != nil else { return }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, complete, error in
            guard let self = self, self.completion != nil else { return }
            if let error = error { self.finish(error.localizedDescription, false); return }
            do {
                if let data = data {
                    for frame in try self.decoder.append(data) {
                        switch ENETCore.reply(frame, to: self.request) {
                        case .ignore, .pending: continue
                        case .negative(let code):
                            self.finish("Блок ответил отказом (NRC " + ENETCore.hex([code]) + ")", false)
                            return
                        case .malformed: self.finish("Неподдерживаемый формат ответа", false); return
                        case .value(let value): self.finish(value, true); return
                        }
                    }
                }
                if complete { self.finish("Соединение закрыто без полного ответа", false) }
                else { self.receive() }
            } catch { self.finish("Некорректный кадр HSFZ", false) }
        }
    }

    private func finish(_ message: String, _ valid: Bool) {
        guard let callback = completion else { return }
        completion = nil
        timer?.cancel()
        timer = nil
        connection.stateUpdateHandler = nil
        connection.cancel()
        callback(message, valid)
    }
}

struct ENETDiagnosticsView: View {
    @State private var host = "169.254.1.1"
    @State private var running = false
    @State private var results: [ENETRead: String] = [:]
    @State private var verified: Set<ENETRead> = []
    @State private var stationary = false
    @State private var task: Task<Void, Never>?
    private var report: String {
        "ENET HSFZ — опытная диагностика, только чтение\n" +
        ENETRead.allCases.map { $0.title + ": " + ($0 == .vin && verified.contains(.vin) ? "[скрыт]" : (results[$0] ?? "Не проверено")) }.joined(separator: "\n")
    }

    var body: some View {
        NavigationStack {
            List {
                Section("Подключение") {
                    TextField("IPv4 шлюза ZGW", text: $host)
                        .keyboardType(.numbersAndPunctuation)
                        .autocorrectionDisabled().textInputAutocapitalization(.never)
                        .disabled(running)
                    Text("По умолчанию типичный адрес ZGW. Требуется ENET и разрешение локальной сети. Не путать IP шлюза с IP головного устройства.")
                        .font(.caption).foregroundStyle(.secondary)
                    Toggle("Автомобиль стоит, зажигание включено, другие диагностические приложения закрыты", isOn: $stationary)
                        .disabled(running)
                    Button {
                        runChecks()
                    } label: {
                        Label("Прочитать данные ENET", systemImage: "cable.connector")
                    }.disabled(running || !stationary || !ENETCore.validHost(host))
                    if running {
                        ProgressView("Диагностика…")
                        Button("Остановить") { task?.cancel() }
                    }
                    Text("Только запросы чтения. Экспериментальная поддержка F-series; не проверено на реальном автомобиле.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section("Подтверждённые блоки") {
                    LabeledContent("ZGW", value: verified.contains(.vin) || verified.contains(.integration) ? "Есть ответ" : "Не подтверждён")
                    LabeledContent("HU_NBT / HU", value: ENETRead.allCases.contains(where: { $0.target == 0x63 && verified.contains($0) }) ? "Есть ответ" : "Не подтверждён")
                }
                Section("Результаты") {
                    ForEach(ENETRead.allCases, id: \.self) { read in
                        VStack(alignment: .leading, spacing: 6) {
                            Label(read.title, systemImage: verified.contains(read) ? "checkmark.circle" : "circle")
                            Text(results[read] ?? "Не проверено")
                                .font(.footnote.monospaced()).textSelection(.enabled)
                        }
                    }
                    Text("SVK и I-Level пока отображаются в исходном HEX; не являются доказательством версии iDrive или совместимости CarPlay. Отсутствие записей по маске 0C не исключает других ошибок.")
                        .font(.caption).foregroundStyle(.secondary)
                    if !results.isEmpty {
                        ShareLink(item: report) { Label("Поделиться отчётом (без VIN)", systemImage: "square.and.arrow.up") }
                    }
                }
            }.navigationTitle("ENET без SSH")
        }
        .onDisappear { task?.cancel() }
    }

    @MainActor private func runChecks() {
        guard ENETCore.validHost(host), stationary, !running else { return }
        running = true
        results = [:]
        verified = []
        let address = host
        task = Task {
            defer { running = false; task = nil }
            for read in ENETRead.allCases {
                if Task.isCancelled { break }
                let (message, valid) = await ENETExchange(host: address, request: read).run()
                if Task.isCancelled { break }
                results[read] = message
                if valid { verified.insert(read) }
                // Do not repeatedly probe a gateway that did not respond at all.
                if read == .vin && !valid && message.hasPrefix("Тайм-аут") { break }
            }
        }
    }
}
