import SwiftUI
import Network
import CryptoKit
import UniformTypeIdentifiers

final class LinkObserver: ObservableObject {
    @Published private(set) var status = "Проверка…"
    @Published private(set) var wired = false
    private let monitor = NWPathMonitor()
    init() {
        monitor.pathUpdateHandler = { [weak self] path in
            let wired = path.usesInterfaceType(.wiredEthernet)
            let status = path.status == .satisfied ? (wired ? "Ethernet активен" : "Активна другая сеть") : "Сетевой маршрут недоступен"
            DispatchQueue.main.async {
                self?.wired = wired
                self?.status = status
            }
        }
        monitor.start(queue: DispatchQueue(label: "link-monitor"))
    }
    deinit { monitor.cancel() }
}

@main
struct NBTHealthCheckApp: App {
    var body: some Scene {
        WindowGroup {
            TabView {
                Dashboard().tabItem { Label("Диагностика", systemImage: "waveform.path.ecg") }
                ReleaseCatalog().tabItem { Label("Версии", systemImage: "square.stack") }
                IntegrityView().tabItem { Label("Файлы", systemImage: "checkmark.shield") }
            }
        }
    }
}

struct Dashboard: View {
    @StateObject private var link = LinkObserver()
    @AppStorage("firmware") private var firmware = "NBT_O16255A"
    @AppStorage("baseline") private var baseline = ""
    @AppStorage("current") private var current = ""
    @AppStorage("notes") private var notes = ""
    private let checks = ["ConnectedDrive", "BMW Online", "My BMW: данные", "Дистанционное управление", "Автоматическое время", "Файрвол (по доверенной диагностике)", "Режим сна", "CarPlay", "Навигация 6WB", "HUD", "Камера заднего вида", "Звук", "Звонки"]
    private let values = ["Не проверено", "Работает", "Не работает"]
    private var report: String {
        let header = "NBT Health Check\nПрошивка: \(firmware)\nСеть iPhone: \(link.status)\n"
        let lines = checks.map { name in
            "\(name): до — \(read(baseline, name)); после — \(read(current, name))"
        }
        return header + lines.joined(separator: "\n") + "\nЗаметки: \(notes)"
    }
    func read(_ raw: String, _ key: String) -> String {
        guard let data = raw.data(using: .utf8), let dict = try? JSONDecoder().decode([String:String].self, from: data) else { return values[0] }
        return dict[key] ?? values[0]
    }
    func update(_ raw: Binding<String>, _ key: String, _ value: String) {
        var dict = (try? JSONDecoder().decode([String:String].self, from: Data(raw.wrappedValue.utf8))) ?? [:]
        dict[key] = value
        if let data = try? JSONEncoder().encode(dict), let encoded = String(data: data, encoding: .utf8) { raw.wrappedValue = encoded }
    }
    var body: some View {
        NavigationStack {
            List {
                Section {
                    Label(link.status, systemImage: link.wired ? "cable.connector" : "network")
                        .foregroundStyle(link.wired ? Color.green : Color.secondary)
                    Text("Статус сети iPhone, не подтверждение связи с NBT.")
                        .font(.caption).foregroundStyle(.secondary)
                    TextField("Версия прошивки", text: $firmware)
                        .autocorrectionDisabled().textInputAutocapitalization(.never)
                } header: { Text("Автомобиль") }
                Section {
                    let checked = checks.filter { read(current, $0) != values[0] }.count
                    ProgressView(value: Double(checked), total: Double(checks.count))
                    Text("После: проверено \(checked) из \(checks.count)")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section {
                    ForEach(checks, id: \.self) { check in
                        VStack(alignment: .leading, spacing: 8) {
                            Text(check).font(.headline)
                            Picker("До", selection: Binding(get: {read(baseline, check)}, set: {update($baseline, check, $0)})) {
                                ForEach(values, id: \.self) { Text($0).tag($0) }
                            }
                            Picker("После", selection: Binding(get: {read(current, check)}, set: {update($current, check, $0)})) {
                                ForEach(values, id: \.self) { Text($0).tag($0) }
                            }
                        }.padding(.vertical, 4)
                    }
                } header: { Text("Проверки до и после") } footer: {
                    Text("Результаты вводятся вручную после проверки. Приложение не изменяет настройки автомобиля.")
                }
                Section("Заметки") {
                    TextEditor(text: $notes).frame(minHeight: 100)
                }
                Section {
                    ShareLink(item: report) { Label("Поделиться отчётом", systemImage: "square.and.arrow.up") }
                }
            }
            .navigationTitle("NBT Health Check")
        }
    }
}

struct ReleaseInfo: Codable, Identifiable {
    var id: String { tagName }
    let tagName: String
    let name: String?
    let publishedAt: Date?
    let prerelease: Bool
    enum CodingKeys: String, CodingKey {
        case tagName = "tag_name", name, publishedAt = "published_at", prerelease
    }
}

struct Branch: Identifiable {
    let id: String
    let title: String
    let detail: String
    let snapshot: String
    let isPreview: Bool

    static let all: [Branch] = [
        .init(id: "JayJay3071/nbt-android-auto", title: "JayJay", detail: "CarPlay, USB-аудио, 6WB. Два слота версий.", snapshot: "v2026.12.14", isPreview: true),
        .init(id: "valinet/nbt-aacp", title: "Valinet", detail: "CarPlay, USB-аудио, навигация в приборной панели.", snapshot: "v2026.12.14.48-be19f03d", isPreview: false),
        .init(id: "superfun2k26/nbt-android-auto-with-HUD", title: "Superfun2k26", detail: "Фокус на HUD и 6WB. Сборка тестировалась с Android.", snapshot: "NBT-AA-2026.12.07-final", isPreview: false)
    ]
}

@MainActor
final class CatalogModel: ObservableObject {
    @Published var entries: [String: [ReleaseInfo]] = [:]
    @Published var errors: [String: String] = [:]
    @Published var loading = false
    @Published var lastUpdated: Date?
    func refresh() async {
        guard !loading else { return }
        loading = true
        errors = [:]
        defer { loading = false }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        for branch in Branch.all {
            guard let url = URL(string: "https://api.github.com/repos/\(branch.id)/releases?per_page=5") else { continue }
            do {
                var request = URLRequest(url: url)
                request.timeoutInterval = 15
                request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
                let (data, response) = try await URLSession.shared.data(for: request)
                guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                    throw URLError(.badServerResponse)
                }
                entries[branch.id] = try decoder.decode([ReleaseInfo].self, from: data)
                lastUpdated = Date()
            } catch {
                errors[branch.id] = "Не удалось обновить сведения. Показаны сохранённые данные или снимок."
            }
        }
    }
}

struct ReleaseCatalog: View {
    @StateObject private var model = CatalogModel()
    @AppStorage("candidateBranch") private var candidate = "JayJay3071/nbt-android-auto"
    var body: some View {
        NavigationStack {
            List {
                Section {
                    Text("Каталог предназначен для сравнения релизов. Он не загружает установочные пакеты и не изменяет NBT.")
                        .font(.subheadline)
                    if let updated = model.lastUpdated {
                        Text("Обновление сведений: \(updated.formatted(date: .abbreviated, time: .shortened))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                ForEach(Branch.all) { branch in
                    Section {
                        Text(branch.detail).foregroundStyle(.secondary)
                        if let releases = model.entries[branch.id], !releases.isEmpty {
                            ForEach(releases) { release in
                                HStack(alignment: .firstTextBaseline) {
                                    Text(release.tagName).font(.subheadline.monospaced())
                                    Spacer()
                                    if release.prerelease {
                                        Text("Preview").font(.caption).foregroundStyle(.orange)
                                    }
                                }
                            }
                        } else {
                            HStack {
                                Text(branch.snapshot).font(.subheadline.monospaced())
                                Spacer()
                                if branch.isPreview { Text("Preview").foregroundStyle(.orange).font(.caption) }
                            }
                            Text("Снимок на 22.12.2026").font(.caption).foregroundStyle(.secondary)
                        }
                        if let error = model.errors[branch.id] {
                            Text(error).font(.caption).foregroundStyle(.secondary)
                        }
                        Button {
                            candidate = branch.id
                        } label: {
                            Label(candidate == branch.id ? "Выбран для сравнения" : "Выбрать для сравнения",
                                  systemImage: candidate == branch.id ? "checkmark.circle.fill" : "circle")
                        }
                    } header: {
                        Text(branch.title)
                    }
                }
            }
            .navigationTitle("Версии CarPlay")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    if model.loading {
                        ProgressView()
                    } else {
                        Button { Task { await model.refresh() } } label: {
                            Image(systemName: "arrow.clockwise")
                        }.accessibilityLabel("Обновить релизы")
                    }
                }
            }
            .refreshable { await model.refresh() }
        }
    }
}

struct FileDigest {
    let name: String
    let size: Int64
    let hex: String
    static func calculate(_ url: URL) throws -> FileDigest {
        let granted = url.startAccessingSecurityScopedResource()
        defer { if granted { url.stopAccessingSecurityScopedResource() } }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var sha = SHA256()
        var size: Int64 = 0
        while let block = try handle.read(upToCount: 1024 * 1024), !block.isEmpty {
            size += Int64(block.count)
            sha.update(data: block)
        }
        let hex = sha.finalize().map { String(format: "%02x", $0) }.joined()
        return FileDigest(name: url.lastPathComponent, size: size, hex: hex)
    }
}

struct IntegrityView: View {
    @State private var importing = false
    @State private var working = false
    @State private var digest: FileDigest?
    @State private var expected = ""
    @State private var error: String?
    private var normalized: String { expected.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
    private var isExpectedValid: Bool {
        normalized.count == 64 && normalized.allSatisfy { "0123456789abcdef".contains($0) }
    }
    var body: some View {
        NavigationStack {
            List {
                Section {
                    Button {
                        importing = true
                    } label: {
                        Label("Выбрать локальный файл", systemImage: "doc.badge.plus")
                    }.disabled(working)
                    if working { ProgressView("Вычисление SHA-256") }
                    if let error { Text(error).foregroundStyle(.red) }
                } footer: {
                    Text("Файл читается локально, не распаковывается, не запускается и не отправляется в автомобиль.")
                }
                if let digest {
                    Section("Результат") {
                        Text(digest.name)
                        Text(ByteCountFormatter.string(fromByteCount: digest.size, countStyle: .file))
                            .foregroundStyle(.secondary)
                        Text(digest.hex).font(.footnote.monospaced()).textSelection(.enabled)
                        ShareLink(item: "\(digest.name)\nSHA-256: \(digest.hex)")
                    }
                    Section("Сравнение с доверенной суммой") {
                        TextField("64 символа SHA-256", text: $expected)
                            .autocorrectionDisabled().textInputAutocapitalization(.never)
                            .font(.footnote.monospaced())
                        if isExpectedValid {
                            let match = normalized == digest.hex
                            Label(match ? "Суммы совпадают" : "Суммы различаются",
                                  systemImage: match ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                                .foregroundStyle(match ? Color.green : Color.red)
                        } else if !expected.isEmpty {
                            Text("Нужны 64 шестнадцатеричных символа.").foregroundStyle(.secondary)
                        }
                    } footer: {
                        Text("Совпадение контрольной суммы подтверждает только идентичность файла с доверенным эталоном, а не его безопасность или совместимость.")
                    }
                }
            }
            .navigationTitle("Целостность файлов")
            .fileImporter(isPresented: $importing, allowedContentTypes: [.data], allowsMultipleSelection: false) { result in
                do {
                    guard let url = try result.get().first else { return }
                    working = true
                    error = nil
                    digest = nil
                    Task {
                        do {
                            let loaded = try await Task.detached(priority: .userInitiated) { try FileDigest.calculate(url) }.value
                            digest = loaded
                        } catch {
                            self.error = "Не удалось прочитать файл."
                        }
                        working = false
                    }
                } catch {
                    self.error = "Не удалось открыть выбранный файл."
                }
            }
        }
    }
}
