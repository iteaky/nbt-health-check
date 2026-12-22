import Foundation

// Local fictional records only. No packages, connections, credentials or vehicle IO.
enum DemoFamily: String, CaseIterable, Codable, Hashable {
    case jayJay = "JayJay"
    case valinet = "Valinet"
    case superfun = "Superfun"
}

struct DemoVersion: Codable, Equatable {
    let family: DemoFamily
    let revision: Int
    var description: String { "\(family.rawValue) — DEMO \(revision)" }
    var valid: Bool { (1...3).contains(revision) }
}

enum DemoOperation: String, CaseIterable, Hashable {
    case install = "Установка (демо)"
    case update = "Обновление (демо)"
    case remove = "Удаление (демо)"
    case rollback = "Откат (демо)"
}

struct DemoEvent: Codable, Identifiable {
    let id: UUID
    let date: Date
    let operation: String
    let result: String
    let success: Bool
}

struct DemoState: Codable {
    private(set) var current: DemoVersion? = nil
    private(set) var previous: DemoVersion? = nil
    private(set) var events: [DemoEvent] = []

    func can(_ operation: DemoOperation, candidate: DemoVersion) -> Bool {
        switch operation {
        case .install: return current == nil && candidate.valid
        case .update: return current != nil && candidate.valid && current != candidate
        case .remove: return current != nil
        case .rollback: return current != nil && previous != nil
        }
    }

    @discardableResult
    mutating func apply(_ operation: DemoOperation, candidate: DemoVersion, fail: Bool = false) -> Bool {
        guard can(operation, candidate: candidate) else {
            record(operation, "Недопустимый переход. Состояние не изменилось.", false)
            return false
        }
        guard !fail else {
            record(operation, "Смоделированная ошибка. Состояние не изменилось.", false)
            return false
        }
        switch operation {
        case .install:
            current = candidate
            previous = nil
        case .update:
            previous = current
            current = candidate
        case .remove:
            current = nil
            previous = nil
        case .rollback:
            let old = current
            current = previous
            previous = old
        }
        record(operation, current.map { "Виртуально активна: \($0.description)" } ?? "Виртуальная установка удалена", true)
        return true
    }

    private mutating func record(_ operation: DemoOperation, _ result: String, _ success: Bool) {
        events.insert(DemoEvent(id: UUID(), date: Date(), operation: operation.rawValue, result: result, success: success), at: 0)
        if events.count > 50 { events.removeLast(events.count - 50) }
    }
}
