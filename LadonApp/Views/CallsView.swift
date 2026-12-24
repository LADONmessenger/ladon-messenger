//
//  CallsView.swift
//  Ladon — the "Calls" tab: recent calls, for as long as each chat's timer
//  keeps them, and everyone who can be called.
//

import SwiftUI

struct CallsView: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @Environment(\.locale) private var locale
    @State private var contacts: [Conversation] = []
    @State private var verified: Set<String> = []
    @State private var target: Conversation?

    private struct Recent: Identifiable {
        let id: String
        let conversation: Conversation
        let note: CallNote
        let expires: Date
    }

    var body: some View {
        NavigationStack {
            ZStack {
                MeshBackground()
                VStack(spacing: 0) {
                    HStack(spacing: 8) {
                        PulsingLogo(size: 28)
                        Text("Calls")
                            .font(.manrope(34, .extrabold))
                            .tracking(LadonTheme.titleTracking(34))
                            .foregroundColor(LadonTheme.textPrimary)
                        Spacer()
                    }
                    .padding(.horizontal, 20)
                    .padding(.top, 20)
                    .padding(.bottom, 16)
                    ScrollView {
                        VStack(spacing: 24) {
                            TimelineView(.periodic(from: .now, by: 1)) { context in
                                recentSection(at: context.date)
                            }
                            if contacts.isEmpty { empty } else { contactSection }
                        }
                        .padding(.horizontal, 14)
                        .padding(.bottom, 24)
                    }
                }
            }
            .toolbar(.hidden, for: .navigationBar)
        }
        .modifier(CallStarter(target: $target))
        .onAppear(perform: load)
        .onReceive(NotificationCenter.default.publisher(for: .init("NewMessagesReceived"))) { _ in load() }
        .onReceive(NotificationCenter.default.publisher(for: .disappearingTimerChanged)) { _ in load() }
        .onReceive(NotificationCenter.default.publisher(for: .emergencyMemoryWipe)) { _ in contacts = [] }
    }

    private func load() {
        guard let all = try? EncryptedDatabase.shared.loadConversations() else { return }
        contacts = all
            .filter { PeerStoreV2.exists(forContactId: $0.recipientID) }
            .sorted { $0.contactName.localizedCaseInsensitiveCompare($1.contactName) == .orderedAscending }
        verified = Set(contacts.filter(CallManager.isVerified).map(\.id))
    }

    // MARK: Recent

    private func recents(at now: Date) -> [Recent] {
        contacts.flatMap { conversation in
            InMemoryMessageStore.shared.messages(for: conversation.recipientID).compactMap { message -> Recent? in
                guard let note = CallNote(content: message.contentString) else { return nil }
                let expires = message.timestamp.addingTimeInterval(TimeInterval(conversation.disappearingTimer.rawValue))
                return expires > now ? Recent(id: message.id, conversation: conversation, note: note, expires: expires) : nil
            }
        }
        .sorted { $0.expires > $1.expires }
    }

    @ViewBuilder private func recentSection(at now: Date) -> some View {
        let recents = recents(at: now)
        if !recents.isEmpty {
            GlassSection(header: "Recent", footer: "Each entry disappears with the timer of its chat.") {
                ForEach(recents) { recent in
                    if recent.id != recents.first?.id { CardDivider() }
                    row(recent.conversation) {
                        CallNoteLabel(note: recent.note)
                    } trailing: {
                        HStack(spacing: 5) {
                            Text(Duration.seconds(max(1, recent.expires.timeIntervalSince(now).rounded(.up))).formatted(
                                .units(allowed: [.minutes, .seconds], width: .narrow, maximumUnitCount: 2).locale(locale)))
                                .font(.jbMono(11, relativeTo: .caption2))
                                .tracking(0.44)
                                .monospacedDigit()
                            Image(systemName: "timer").font(.system(size: 11)).accessibilityHidden(true)
                        }
                        .foregroundColor(LadonTheme.inkMuted)
                    }
                }
            }
        }
    }

    // MARK: Contacts

    private var contactSection: some View {
        GlassSection(header: "Contacts") {
            ForEach(contacts) { contact in
                if contact.id != contacts.first?.id { CardDivider() }
                row(contact) {
                    (verified.contains(contact.id) ? Text("Verified contact") : Text("Not verified contact"))
                        .font(.manrope(14, verified.contains(contact.id) ? .regular : .semibold, relativeTo: .subheadline))
                        .foregroundColor(verified.contains(contact.id) ? LadonTheme.textSecondary : LadonTheme.coralInk)
                } trailing: {
                    Button { target = contact } label: {
                        Image(systemName: "phone")
                            .font(.system(size: 17, weight: .medium))
                            .foregroundColor(LadonTheme.greenInk)
                            .modifier(HeaderCircle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Call \(contact.contactName)")
                }
            }
        }
    }

    private var empty: some View {
        VStack(spacing: 12) {
            PairingBadge(systemImage: "phone")
            Text("No one to call yet")
                .font(.manrope(19, .extrabold, relativeTo: .headline))
                .foregroundColor(LadonTheme.textPrimary)
            Text("Add a contact under Messages first.")
                .font(.manrope(15, relativeTo: .subheadline))
                .foregroundColor(LadonTheme.textSecondary)
        }
        .multilineTextAlignment(.center)
        .padding(.top, 80)
    }

    private func row(_ conversation: Conversation, @ViewBuilder detail: () -> some View, @ViewBuilder trailing: () -> some View) -> some View {
        HStack(spacing: 12) {
            Text(String(conversation.contactName.prefix(1)).uppercased())
                .font(.manrope(17, .extrabold))
                .foregroundColor(LadonTheme.textSecondary)
                .frame(width: 46, height: 46)
                .background(Circle().fill(LadonTheme.paper2))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: conversation.contactName)
                    .font(.manrope(16, .bold, relativeTo: .headline))
                    .foregroundColor(LadonTheme.textPrimary)
                    .lineLimit(1)
                detail()
            }
            Spacer()
            trailing()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 13)
    }
}

/// "Outgoing · 2 min", "Missed" … as in the list of recent calls.
struct CallNoteLabel: View {
    let note: CallNote

    var body: some View {
        Label { text } icon: { Image(systemName: note.systemImage) }
            .font(.manrope(14, relativeTo: .subheadline))
            .foregroundColor(note.outcome == .missed ? LadonTheme.coralInk : LadonTheme.textSecondary)
    }

    private var text: Text {
        switch note.outcome {
        case .outgoing: Text("Outgoing · \(note.minutes) min")
        case .incoming: note.minutes > 0 ? Text("Incoming · \(note.minutes) min") : Text("Declined")
        case .missed: Text("Missed")
        case .unanswered: Text("No answer")
        }
    }
}

/// What stays of a call inside the chat. Goes, like a message, when the chat's
/// timer has run out — also while the chat is open.
struct CallNoteRow: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    let note: CallNote
    let messageID: String
    let expires: Date
    @State private var isGone = false

    var body: some View {
        if !isGone {
            line.task(id: expires) {
                try? await Task.sleep(for: .seconds(max(0, expires.timeIntervalSinceNow)))
                guard !Task.isCancelled else { return }
                withAnimation { isGone = true }
                NotificationCenter.default.post(name: NSNotification.Name("DeleteMessage"), object: nil,
                                                userInfo: ["messageID": messageID, "authToken": ChatViewModel.deleteAuthToken])
            }
        }
    }

    private var line: some View {
        HStack(spacing: 8) {
            Image(systemName: "phone").font(.system(size: 12, weight: .semibold))
            Group {
                if note.minutes > 0 { Text("Call · \(note.minutes) min") } else if note.outcome == .missed { Text("Missed call") } else { Text("Call · not answered") }
            }
            .font(.jbMono(11, .medium, relativeTo: .caption2))
            .tracking(1)
            .textCase(.uppercase)
            Image(systemName: "timer").font(.system(size: 11)).accessibilityHidden(true)
        }
        .foregroundColor(note.outcome == .missed ? LadonTheme.coralInk : LadonTheme.inkMuted)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }
}
