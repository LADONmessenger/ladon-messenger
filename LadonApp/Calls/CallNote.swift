//
//  CallNote.swift
//  Ladon — what stays of a call: a local entry in the chat.
//
//  It is stored like a message of that chat, so it is encrypted at rest,
//  disappears with the chat's timer and goes with every wipe. It is never sent.
//

import Foundation

struct CallNote: Equatable {
    enum Outcome: String { case outgoing, incoming, missed, unanswered }

    private static let marker = "\u{E000}LADON-CALL-NOTE:"

    let outcome: Outcome
    /// Whole minutes, at least one, of a call that was answered; else 0.
    let minutes: Int

    init(outcome: Outcome, seconds: Int = 0) {
        self.outcome = outcome
        minutes = seconds > 0 ? max(1, Int((Double(seconds) / 60).rounded())) : 0
    }

    init?(content: String) {
        let fields = content.dropFirst(Self.marker.count).split(separator: ":")
        guard Self.isNote(content), fields.count == 2, let outcome = Outcome(rawValue: String(fields[0])),
              let minutes = Int(fields[1]), minutes >= 0 else { return nil }
        self.outcome = outcome
        self.minutes = minutes
    }

    static func isNote(_ content: String) -> Bool { content.hasPrefix(marker) }

    var content: String { "\(Self.marker)\(outcome.rawValue):\(minutes)" }

    var systemImage: String {
        switch outcome {
        case .outgoing, .unanswered: "phone.arrow.up.right"
        case .incoming, .missed: "phone.arrow.down.left"
        }
    }
}
