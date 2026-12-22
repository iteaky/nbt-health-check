import SwiftUI
import Foundation

struct VirtualLabView: View {
    @AppStorage("virtualLabStateV1") private var stored = ""
    @State private var family: DemoFamily = .valinet
    @State private var revision = 1
    @State private var simulateFailure = false
    @State private var showReset = false

    private var state: DemoState {
        (try? JSONDecoder().decode(DemoState.self, from: Data(stored.utf8))) ?? DemoState()
    }
    private var candidate: DemoVersion { DemoVersion(family: family, revision: revision) }
    private var log: String {
        "DEMO — локальная симуляция, не автомобиль\n" + state.events.map {
            "\($0.date.formatted()) | \($0.operation) | \($0.result)"
        }.joined(separator: "\n")
    }

    private func run(_ operation: DemoOperation) {
        var next = state
        next.apply(operation, candidate: candidate, fail: simulateFailure)
        if let data = try? JSONEncoder().encode(next),
           let json = String(data: data, encoding: .utf8) { stored = json }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Label("Локальная симуляция", systemImage: "testtube.2")
                        .foregroundStyle(.orange)
                    Text("Тестовые версии вымышлены. Экран не подключается к NBT, не использует SSH и не устанавливает CarPlay на автомобиль.")
                        .font(.subheadline)
                }
                Section("Демо-конфигурация") {
                    Picker("Семейство", selection: $family) {
                        ForEach(DemoFamily.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    Picker("Тестовая версия", selection: $revision) {
                        ForEach(1...3, id: \.self) { Text("DEMO \($0)").tag($0) }
                    }
                    Toggle("Смоделировать ошибку", isOn: $simulateFailure)
                }
                Section("Виртуальное состояние") {
                    LabeledContent("Активная", value: state.current?.description ?? "Нет")
                    LabeledContent("Предыдущая", value: state.previous?.description ?? "Нет")
                }
                Section("Операции симуляции") {
                    ForEach(DemoOperation.allCases, id: \.self) { operation in
                        Button(operation.rawValue) { run(operation) }
                            .disabled(!state.can(operation, candidate: candidate))
                    }
                }
                Section("Журнал симуляции") {
                    if state.events.isEmpty {
                        Text("Операций пока нет").foregroundStyle(.secondary)
                    }
                    ForEach(state.events) { event in
                        VStack(alignment: .leading, spacing: 4) {
                            Label(event.operation, systemImage: event.success ? "checkmark.circle" : "exclamationmark.triangle")
                                .foregroundStyle(event.success ? Color.green : Color.orange)
                            Text(event.result).font(.subheadline)
                            Text(event.date.formatted(date: .abbreviated, time: .shortened))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if !state.events.isEmpty {
                        ShareLink(item: log) { Label("Экспорт демо-журнала", systemImage: "square.and.arrow.up") }
                    }
                    Button("Сбросить симулятор", role: .destructive) { showReset = true }
                }
            }
            .navigationTitle("Симулятор установки")
            .confirmationDialog("Удалить только локальные тестовые записи?", isPresented: $showReset, titleVisibility: .visible) {
                Button("Сбросить демо", role: .destructive) { stored = "" }
                Button("Отмена", role: .cancel) {}
            }
        }
    }
}
