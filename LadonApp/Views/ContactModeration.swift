//
//  ContactModeration.swift
//  Ladon — block and report a contact, from the chat list and from the chat.
//

import SwiftUI

/// A contact's name in the chat header, marked as a menu.
struct ContactMenuName: View {
    let name: String

    var body: some View {
        HStack(spacing: 5) {
            Text(verbatim: name)
                .font(.manrope(16, .bold, relativeTo: .headline))
                .foregroundColor(LadonTheme.textPrimary)
                .lineLimit(1)
            Image(systemName: "chevron.down")
                .font(.system(size: 10, weight: .bold))
                .foregroundColor(LadonTheme.inkMuted)
                .accessibilityHidden(true)
        }
    }
}

/// The confirmations behind "Block" and "Report", and what they do.
struct ContactModeration: ViewModifier {
    @Binding var blockCandidate: Conversation?
    @Binding var reportCandidate: Conversation?
    /// Called after the contact was blocked.
    var onBlocked: () -> Void = {}
    @State private var failure: String?
    @Environment(\.openURL) private var openURL

    func body(content: Content) -> some View {
        content
            .alert("Block Contact?", isPresented: Binding(
                get: { blockCandidate != nil },
                set: { if !$0 { blockCandidate = nil } }
            )) {
                Button("Cancel", role: .cancel) { blockCandidate = nil }
                Button("Block", role: .destructive) {
                    if let c = blockCandidate, let rid = ConversationListView.contactRid(c) { _ = block(rid) }
                    blockCandidate = nil
                }
            } message: {
                Text("This contact can no longer send you messages. Your other contacts receive your new key automatically.")
            }
            .alert("Report Contact?", isPresented: Binding(
                get: { reportCandidate != nil },
                set: { if !$0 { reportCandidate = nil } }
            )) {
                Button("Cancel", role: .cancel) { reportCandidate = nil }
                Button("Report", role: .destructive) {
                    if let c = reportCandidate, let rid = ConversationListView.contactRid(c) { report(rid) }
                    reportCandidate = nil
                }
            } message: {
                Text("The contact is blocked and an email to info@ladon.app opens. Messages are end-to-end encrypted, so we cannot read them: describe in the email what happened. Nothing is sent automatically.")
            }
            .alert("Error", isPresented: Binding(
                get: { failure != nil },
                set: { if !$0 { failure = nil } }
            )) {
                Button("OK", role: .cancel) { failure = nil }
            } message: {
                Text(failure ?? "")
            }
    }

    private func block(_ rid: RecipientIdV2) -> Bool {
        CallManager.shared.contactGone(rid.description, chatStays: true)
        do { try DeliveryRotationV2.block(rid) }
        catch {
            SecureLogger.error("[ContactModeration] block failed: \(error)")
            failure = LanguageManager.localized("Could not block this contact. Please try again.")
            return false
        }
        onBlocked()
        return true
    }

    /// Report = block, then a mail draft to us. Nothing about the contact or
    /// the chat goes into the draft: the user writes what happened, and the
    /// mail leaves through their own mail app, not through the relays.
    private func report(_ rid: RecipientIdV2) {
        guard BlockListV2.contains(rid) || block(rid),
              let url = URL(string: "mailto:info@ladon.app?subject=LADON%20messenger%20report") else { return }
        openURL(url) { accepted in
            if !accepted {
                failure = LanguageManager.localized("The contact is blocked. No mail app is set up: please write to info@ladon.app.")
            }
        }
    }
}
