import Foundation
let states = ["Работает", "Не работает", "Не проверено"]
let expected: [[AuditChange]] = [
    [.unchanged, .regression, .unknown],
    [.improvement, .stillFailing, .unknown],
    [.unknown, .unknown, .unknown]
]
for (i, before) in states.enumerated() {
    for (j, after) in states.enumerated() {
        precondition(AuditChange.compare(before: before, after: after) == expected[i][j])
    }
}
precondition(AuditChange.compare(before: "invalid", after: "Работает") == .unknown)
let summary = AuditSummary(changes: expected.flatMap { $0 })
precondition(summary.regressions == 1 && summary.improvements == 1 && summary.stillFailing == 1 && summary.unknown == 5)
print("11 comparison and summary assertions passed")
