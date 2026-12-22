import Foundation

enum AuditChange: String, CaseIterable {
    case regression = "Ухудшилось"
    case improvement = "Улучшилось"
    case stillFailing = "Не устранено"
    case unchanged = "Без изменений"
    case unknown = "Недостаточно данных"

    static func compare(before: String, after: String) -> Self {
        switch (before, after) {
        case ("Работает", "Не работает"): return .regression
        case ("Не работает", "Работает"): return .improvement
        case ("Не работает", "Не работает"): return .stillFailing
        case ("Работает", "Работает"): return .unchanged
        default: return .unknown
        }
    }
}

struct AuditSummary {
    let changes: [AuditChange]
    var regressions: Int { changes.filter { $0 == .regression }.count }
    var improvements: Int { changes.filter { $0 == .improvement }.count }
    var stillFailing: Int { changes.filter { $0 == .stillFailing }.count }
    var unknown: Int { changes.filter { $0 == .unknown }.count }
}
