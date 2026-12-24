import SwiftUI
import UIKit
import CryptoKit
import VisionKit
import AVFoundation
import UserNotifications

struct ConversationListView: View {
    // Creates the dependency that makes this view repaint when the
    // appearance changes. LadonTheme's colours are static reads, so
    // without it SwiftUI sees no reason to call body again and the view
    // keeps the previous mode's colours. Unused on purpose.
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @StateObject private var viewModel = ConversationListViewModel()
    @ObservedObject private var messageStore = InMemoryMessageStore.shared
    @ObservedObject private var inviteRouter = InviteRouter.shared
    @EnvironmentObject private var appState: AppState
    @State private var showingNewChat = false
    @State private var showDeleteAllConfirmation = false
    /// Chat whose contact the user asked to block (confirmation pending).
    @State private var blockCandidate: Conversation?
    /// Deleting one chat removes its keys for good: asked first, like "Delete All".
    @State private var deleteCandidate: Conversation?
    /// Why the last block/unblock failed (shown once).
    @State private var blockError: String?
    /// Chat whose contact the user asked to report (confirmation pending).
    @State private var reportCandidate: Conversation?
    @Environment(\.openURL) private var openURL
    @State private var navigationPath = NavigationPath()
    
    var body: some View {
        NavigationStack(path: $navigationPath) {
            VStack(spacing: 0) {
                // Top action row: trash (left) + new-chat (right), above the title.
                HStack {
                    if viewModel.conversations.isEmpty {
                        // Nothing to delete: same circle shape, greyed out, not tappable.
                        ZStack {
                            Circle().fill(LadonTheme.cardBackground.opacity(0.6))
                            Circle().strokeBorder(LadonTheme.onSurface(0.14), lineWidth: 1)
                            Image(systemName: "trash")
                                .font(.system(size: 17, weight: .regular))
                                .foregroundColor(LadonTheme.onSurface(0.3))
                        }
                        .frame(width: 44, height: 44)
                    } else {
                        Button(role: .destructive, action: { showDeleteAllConfirmation = true }) {
                            ZStack {
                                // ladon.app: ghost circle, coral glyph
                                Circle().fill(LadonTheme.cardBackground.opacity(0.6))
                                Circle().strokeBorder(LadonTheme.onSurface(0.14), lineWidth: 1)
                                Image(systemName: "trash")
                                    .font(.system(size: 17, weight: .regular))
                                    .foregroundColor(LadonTheme.coralInk)
                            }
                            .frame(width: 44, height: 44)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Delete All Chats?")
                    }
                    Spacer()
                    Button(action: { showingNewChat = true }) {
                        ZStack {
                            // ladon.app: the one green action, soft green glow
                            Circle().fill(LadonTheme.brandGreen)
                                .shadow(color: LadonTheme.brandGreen.opacity(0.45), radius: 15, y: 10)
                            Image(systemName: "plus")
                                .font(.system(size: 18, weight: .bold))
                                .foregroundColor(LadonTheme.onGreen)
                        }
                        .frame(width: 44, height: 44)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("New Chat")
                }
                .padding(.horizontal, 20)
                .padding(.top, 8)

                // Custom large title with pulsing logo directly next to "Messages"
                HStack(alignment: .center, spacing: 10) {
                    if !viewModel.conversations.isEmpty {
                        PulsingLogo(size: 28)
                    }
                    Text("Messages")
                        .font(.manrope(34, .extrabold))
                        .tracking(LadonTheme.titleTracking(34))
                        .foregroundColor(LadonTheme.textPrimary)
                    Spacer()
                }
                .padding(.horizontal, 20)
                .padding(.top, 14)
                .padding(.bottom, 12)
                HStack {
                    TorStatusTagPill()
                    Spacer()
                }
                .padding(.horizontal, 20)
                .padding(.bottom, 18)
                
                if viewModel.conversations.isEmpty {
                    // Empty state
                    VStack(spacing: 30) {
                        Spacer()
                        
                        Button(action: { showingNewChat = true }) {
                            VStack(spacing: 8) {
                                PulsingLogo(size: 64)
                                    .padding(.bottom, 32)
                                
                                // Manrope like every title (ladon.app).
                                Text("No Conversations")
                                    .font(.manrope(26, .extrabold, relativeTo: .title2))
                                    .tracking(LadonTheme.titleTracking(26))
                                    .foregroundColor(LadonTheme.textPrimary)
                                
                                Text("Tap to start a new chat")
                                    .font(.manrope(16.5, relativeTo: .body))
                                    .foregroundColor(LadonTheme.textSecondary)
                            }
                        }
                        
                        Spacer()
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    List {
                        ForEach(Array(viewModel.conversations.enumerated()), id: \.element.id) { index, conversation in
                            let candidateIDs = Set([conversation.recipientID, conversation.id, conversation.relayRecipientID].compactMap { $0 })
                            let unread = messageStore.unreadCount(forAnyOf: candidateIDs)
                            NavigationLink(value: conversation) {
                                ConversationRow(conversation: conversation, unreadCount: unread)
                                    .staggerIn()
                            }
                            // Exactly one background per row: the rows form one
                            // card (ladon.app).
                            .listRowBackground(ChatCardRowBackground(isFirst: index == 0,
                                                                     isLast: index == viewModel.conversations.count - 1))
                            .listRowInsets(EdgeInsets(top: 0, leading: 34, bottom: 0, trailing: 34))
                            // Long press: block/unblock (V2 contacts) and the
                            // same delete as the swipe.
                            .contextMenu {
                                if let rid = Self.contactRid(conversation) {
                                    if BlockListV2.contains(rid) {
                                        Button {
                                            unblock(rid)
                                        } label: {
                                            Label("Unblock", systemImage: "hand.raised.slash")
                                        }
                                    } else {
                                        Button(role: .destructive) {
                                            blockCandidate = conversation
                                        } label: {
                                            Label("Block", systemImage: "hand.raised")
                                        }
                                    }
                                    Button(role: .destructive) {
                                        reportCandidate = conversation
                                    } label: {
                                        Label("Report", systemImage: "exclamationmark.bubble")
                                    }
                                }
                                Button(role: .destructive) {
                                    deleteCandidate = conversation
                                } label: {
                                    Label("Delete", systemImage: "trash")
                                }
                            }
                        }
                        .onDelete(perform: deleteConversation)
                        .listRowSeparator(.hidden)
                    }
                    .listStyle(.plain)
                    .scrollContentBackground(.hidden)
                    .refreshable {
                        // Pull to refresh
                        await viewModel.loadConversations()
                    }
                }
            }
            .background(MeshBackground())
            .toolbar(.hidden, for: .navigationBar)
            .navigationDestination(for: Conversation.self) { conversation in
                ChatView(conversation: conversation)
            }
            .onChange(of: navigationPath) { _, path in
                appState.isChatOpen = !path.isEmpty
            }
            .sheet(isPresented: $showingNewChat) {
                NewChatView(viewModel: viewModel, onConversationCreated: { conversation in
                    showingNewChat = false
                    
                    // Navigate to chat after sheet is fully dismissed
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
                        navigationPath.append(conversation)
                    }
                })
            }
            // Stage B: incoming invite-link → accept sheet. It stays up while the
            // app is locked: the lock window (LockWindowPresenter) covers it, and
            // hiding it would drop the invite and its "send my link back" step as
            // soon as the user switches to the messenger the link came from.
            .sheet(item: $inviteRouter.pending) { invite in
                InviteSheet(invite: invite, viewModel: viewModel, onOpenChat: { conversation in
                    inviteRouter.pending = nil
                    // Back to the list first: this chat may be open already.
                    navigationPath = NavigationPath()
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
                        navigationPath.append(conversation)
                    }
                })
            }
            // An open New Chat sheet would hold back the invite (iOS shows one
            // sheet at a time), so tapping the link would seem to do nothing.
            .onChange(of: inviteRouter.hasNews, closeNewChatForInvite)
            .alert("Invite link", isPresented: Binding(
                get: { inviteRouter.failure != nil },
                set: { if !$0 { inviteRouter.failure = nil } }
            )) {
                Button("OK", role: .cancel) { inviteRouter.failure = nil }
            } message: {
                Text(inviteRouter.failure ?? "")
            }
            .alert("Block Contact?", isPresented: Binding(
                get: { blockCandidate != nil },
                set: { if !$0 { blockCandidate = nil } }
            )) {
                Button("Cancel", role: .cancel) { blockCandidate = nil }
                Button("Block", role: .destructive) {
                    if let c = blockCandidate, let rid = Self.contactRid(c) { block(rid) }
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
                    if let c = reportCandidate, let rid = Self.contactRid(c) { report(rid) }
                    reportCandidate = nil
                }
            } message: {
                Text("The contact is blocked and an email to info@ladon.app opens. Messages are end-to-end encrypted, so we cannot read them: describe in the email what happened. Nothing is sent automatically.")
            }
            .alert("Error", isPresented: Binding(
                get: { blockError != nil },
                set: { if !$0 { blockError = nil } }
            )) {
                Button("OK", role: .cancel) { blockError = nil }
            } message: {
                Text(blockError ?? "")
            }
            .alert("Delete Chat?", isPresented: Binding(
                get: { deleteCandidate != nil },
                set: { if !$0 { deleteCandidate = nil } }
            )) {
                Button("Cancel", role: .cancel) { deleteCandidate = nil }
                Button("Delete", role: .destructive) {
                    if let c = deleteCandidate { viewModel.deleteConversation(c) }
                    deleteCandidate = nil
                }
            } message: {
                Text("The chat and this contact's keys are permanently deleted from this phone. To write to them again, you have to add them again.")
            }
            .alert("Error", isPresented: Binding(
                get: { viewModel.deleteError != nil },
                set: { if !$0 { viewModel.deleteError = nil } }
            )) {
                Button("OK", role: .cancel) { viewModel.deleteError = nil }
            } message: {
                Text(viewModel.deleteError ?? "")
            }
            .alert("Delete All Chats?", isPresented: $showDeleteAllConfirmation) {
                Button("Cancel", role: .cancel) { }
                Button("Delete All", role: .destructive) {
                    viewModel.deleteAllConversations()
                }
            } message: {
                Text("This action cannot be undone. All conversations will be permanently deleted.")
            }
            // P7-IOS-BUG-13: surface burst-rate-limit drops to the user.
            .alert("Some incoming messages skipped", isPresented: Binding(
                get: { viewModel.burstWarning != nil },
                set: { if !$0 { viewModel.burstWarning = nil } }
            )) {
                Button("OK", role: .cancel) { viewModel.burstWarning = nil }
            } message: {
                Text(viewModel.burstWarning ?? "")
            }
            .onAppear {
                Task {
                    // #1: loadConversations() now also reconciles rows from the
                    // message store; incoming messages arrive via the single V2
                    // receive loop + the NewMessagesReceived observer (no per-
                    // view fetch loop).
                    await viewModel.loadConversations()
                }
            }
        }
    }
    
    private func closeNewChatForInvite() {
        if inviteRouter.hasNews { showingNewChat = false }
    }

    private func deleteConversation(at offsets: IndexSet) {
        // Swipe deletes one row at a time; it is confirmed like the menu.
        if let index = offsets.first { deleteCandidate = viewModel.conversations[index] }
    }

    /// The recipient id of a V2 contact's chat (its id is the rid in hex).
    static func contactRid(_ conversation: Conversation) -> RecipientIdV2? {
        guard BlockingCodecV2.isRidHex(conversation.recipientID),
              let bytes = Data(hexString: conversation.recipientID) else { return nil }
        return RecipientIdV2(bytes: bytes)
    }

    private func block(_ rid: RecipientIdV2) {
        CallManager.shared.contactGone(rid.description, chatStays: true)
        do { try DeliveryRotationV2.block(rid) }
        catch {
            SecureLogger.error("[ConversationList] block failed: \(error)")
            blockError = LanguageManager.localized("Could not block this contact. Please try again.")
        }
    }

    /// Report = block, then a mail draft to us. Nothing about the contact or
    /// the chat goes into the draft: the user writes what happened, and the
    /// mail leaves through their own mail app, not through the relays.
    private func report(_ rid: RecipientIdV2) {
        if !BlockListV2.contains(rid) {
            block(rid)
            guard blockError == nil else { return }
        }
        guard let url = URL(string: "mailto:info@ladon.app?subject=LADON%20messenger%20report") else { return }
        openURL(url) { accepted in
            if !accepted {
                blockError = LanguageManager.localized("The contact is blocked. No mail app is set up: please write to info@ladon.app.")
            }
        }
    }

    private func unblock(_ rid: RecipientIdV2) {
        do { try DeliveryRotationV2.unblock(rid) }
        catch {
            SecureLogger.error("[ConversationList] unblock failed: \(error)")
            blockError = LanguageManager.localized("Could not unblock this contact. Please try again.")
        }
    }
}

/// One row of the chat card (ladon.app): card fill, 24 pt outer
/// radius, 1 px hairline. Each row draws its top edge (the card's
/// top, or the line to the row above) and its sides; only the last row also
/// draws the bottom — so the lines between rows are 1 px, never doubled.
struct ChatCardRowBackground: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    let isFirst: Bool
    let isLast: Bool
    private let radius: CGFloat = 24

    var body: some View {
        let shape = UnevenRoundedRectangle(
            topLeadingRadius: isFirst ? radius : 0,
            bottomLeadingRadius: isLast ? radius : 0,
            bottomTrailingRadius: isLast ? radius : 0,
            topTrailingRadius: isFirst ? radius : 0,
            style: .continuous)
        ZStack {
            shape.fill(LadonTheme.cardBackground)
            // Extended 1.5 pt below the row unless last, then clipped: the
            // bottom edge falls outside and is not drawn.
            shape.strokeBorder(LadonTheme.glassStroke, lineWidth: 1)
                .padding(.bottom, isLast ? 0 : -1.5)
        }
        .clipped()
        .padding(.horizontal, 16)
    }
}

struct ConversationRow: View {
    // Creates the dependency that makes this view repaint when the
    // appearance changes. LadonTheme's colours are static reads, so
    // without it SwiftUI sees no reason to call body again and the view
    // keeps the previous mode's colours. Unused on purpose.
    @Environment(\.colorScheme) private var ladonAppearanceTick
    let conversation: Conversation
    let unreadCount: Int
    
    var body: some View {
        HStack(spacing: 12) {
            // Avatar circle with initial (ladon.app): 46 pt, green tint while
            // unread, soft paper otherwise.
            ZStack {
                Circle()
                    .fill(unreadCount > 0 ? LadonTheme.brandGreenSoft : LadonTheme.paper2)
                    .frame(width: 46, height: 46)
                Text(String(conversation.contactName.prefix(1)).uppercased())
                    .font(.manrope(17, .extrabold))
                    .foregroundColor(unreadCount > 0 ? LadonTheme.greenDeep : LadonTheme.textSecondary)
            }
            
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline) {
                    Text(conversation.contactName)
                        .font(.manrope(16, .bold))
                        .foregroundColor(LadonTheme.textPrimary)
                    Spacer()
                    if let lastMessage = conversation.lastMessage {
                        // FIX iOS-F15: Quantisierte Zeitangabe — "recently" statt exaktem Zeitpunkt
                        // Verhindert Metadaten-Korrelation durch genaue Timestamps
                        Text(quantizedTimestamp(lastMessage.timestamp))
                            .font(.jbMono(11, relativeTo: .caption2))
                            .tracking(0.44)
                            .textCase(.uppercase)
                            .foregroundColor(LadonTheme.inkMuted)
                    }
                }
                
                HStack {
                    if let lastMessage = conversation.lastMessage {
                        Text(CallNote.isNote(lastMessage.contentString) ? "Call" : lastMessage.isOutgoing ? "You: Message" : "Message received")
                            .font(.manrope(14, unreadCount > 0 ? .semibold : .regular))
                            .foregroundColor(unreadCount > 0 ? LadonTheme.textPrimary : LadonTheme.textSecondary)
                            .lineLimit(1)
                            // FIX MED: Prevent VoiceOver from reading message preview aloud
                            .accessibilityLabel(lastMessage.isOutgoing ? "Sent message" : "New message")
                    }
                    Spacer()
                }
            }
            
            if unreadCount > 0 {
                Text("\(unreadCount)")
                    .font(.manrope(12, .extrabold))
                    .foregroundColor(LadonTheme.onGreen)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .frame(minWidth: 22, minHeight: 22)
                    .background(LadonTheme.brandGreen)
                    .clipShape(Capsule())
                    .accessibilityLabel("\(unreadCount) unread messages")
            }
        }
        .padding(.vertical, 13)
    }
    
    /// FIX UI-10: Coarsened time buckets — prevents metadata correlation via precise timestamps
    /// Showing exact minutes (e.g., "23 min ago") allows observers to correlate send/receive times.
    /// Now uses 15-minute buckets: "< 15 min", "< 30 min", "< 1h", then hours/days.
    private func quantizedTimestamp(_ date: Date) -> LocalizedStringKey {
        let seconds = abs(date.timeIntervalSinceNow)
        switch seconds {
        case 0..<60:        return "just now"
        case 60..<900:      return "< 15 min"
        case 900..<1800:    return "< 30 min"
        case 1800..<3600:   return "< 1h"
        case 3600..<86400:  return "\(Int(seconds / 3600))h ago"
        default:
            let days = Int(seconds / 86400)
            return days == 1 ? "yesterday" : "\(days)d ago"
        }
    }
}

/// Build + parse LADON invite links.
///
/// The form is a **Universal Link** `https://ladon.app/i#<ticket>` (ShortInviteV2):
/// tappable in any app, and the ticket sits in the `#` fragment, which is **never
/// sent to the server** (no metadata leak). Links from builds before short
/// invites carry the whole pairing code there, percent-encoded; both are read.
/// P8-AUDIT8-IOS-19: the legacy `ladon://add?code=…` custom scheme is gone —
/// no longer registered and no longer parsed. It never carried a valid v4
/// code (v4 dates from 02.10.2026, `make` emits https only since 31.05.2026),
/// and any web page or app could open it without the user choosing a link.
enum InviteLink {
    /// `reciprocal` = a "send my code back" link. The opener of a reciprocal link
    /// already had their code added by the sender, so no further send-back is needed.
    /// Encoded as the path: initial `/i`, reciprocal `/i/r`.
    static func make(_ invite: ShortInviteV2, reciprocal: Bool = false) -> String {
        // Letters, digits, `-` and `_` only: nothing to percent-encode.
        "https://ladon.app\(reciprocal ? "/i/r" : "/i")#\(invite.text)"
    }

    static func parse(_ url: URL) -> (code: String, reciprocal: Bool)? {
        let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
        // Universal Link: code in the fragment.
        if url.scheme?.lowercased() == "https",
           (url.host ?? "").lowercased() == "ladon.app" {
            let path = url.path.lowercased()
            if path.hasPrefix("/i"),
               let frag = comps?.percentEncodedFragment, !frag.isEmpty,
               let code = frag.removingPercentEncoding {
                return (code, path.hasPrefix("/i/r"))
            }
        }
        return nil
    }
}

/// Routes an incoming invite link to the UI. `onOpenURL` (in LadonApp)
/// validates + sets `pending`; ConversationListView presents the accept sheet.
@MainActor
final class InviteRouter: ObservableObject {
    static let shared = InviteRouter()
    private init() {}

    struct PendingInvite: Identifiable, Equatable {
        enum Content: Equatable {
            case short(ShortInviteV2)   // the code still has to be fetched (InviteSheet)
            case code(InviteCode)
        }
        let id = UUID()
        let content: Content
        let reciprocal: Bool    // true = opener already had their code sent back; no further send-back
    }

    /// A pairing code that passed validation.
    struct InviteCode: Equatable {
        let code: String        // "ladonv5:…" (PairingCodeV4)
        let recipientId: String // hex

        init(validating code: String) throws {
            self.code = code
            recipientId = try V2ContactAdder.validatedPeer(fromScannedKey: code).recipientId.description
        }
    }
    @Published var pending: PendingInvite?
    /// Why the last invite link was refused (expired, old, damaged, own code),
    /// so tapping it never silently does nothing.
    @Published var failure: String?
    /// A tapped link waits to be shown: the invite itself or why it was refused.
    var hasNews: Bool { pending != nil || failure != nil }

    /// Fail-closed: only a valid, non-self pairing code becomes a pending invite.
    /// A short link is validated the same way once InviteSheet has its code.
    func handle(_ url: URL) {
        guard let parsed = InviteLink.parse(url) else {
            // Our own invite path without a readable code (e.g. a messenger cut
            // off the `#…` part) — say so instead of doing nothing.
            if url.scheme?.lowercased() == "https", (url.host ?? "").lowercased() == "ladon.app",
               url.path.lowercased().hasPrefix("/i") {
                failure = LanguageManager.localized("This isn't a valid LADON messenger code.")
            }
            return
        }
        do {
            let content: PendingInvite.Content = if let short = ShortInviteV2.find(in: parsed.code) {
                .short(short)
            } else {
                .code(try InviteCode(validating: parsed.code))
            }
            failure = nil
            pending = PendingInvite(content: content, reciprocal: parsed.reciprocal)
        } catch let e as V2ContactAddError {
            failure = e.userMessage
        } catch {
            failure = LanguageManager.localized("This isn't a valid LADON messenger code.")
        }
    }
}

/// Errors surfaced while adding a V2 contact from a scanned/pasted key.
enum V2ContactAddError: Error {
    case invalidKey
    /// A code from before one-time prekeys — it cannot start a session.
    case oldCode
    /// The code's validity has passed; the owner has discarded its key.
    case expiredCode
    case selfAdd
    case identityUnavailable
    case storeFailed(String)
    /// The scanned key does not map to the contact we expected (reply-scan mismatch).
    case mismatch

    var userMessage: String {
        switch self {
        case .invalidKey:          return LanguageManager.localized("This isn't a valid LADON messenger code.")
        case .oldCode:             return LanguageManager.localized("This code is from an older version. Ask for a new one.")
        case .expiredCode:         return LanguageManager.localized("This code has expired. Ask for a new one.")
        case .selfAdd:             return LanguageManager.localized("This is your own code. Ask the other person for theirs.")
        case .identityUnavailable: return LanguageManager.localized("Could not verify your identity. Please try again.")
        case .storeFailed:         return LanguageManager.localized("Could not save this contact. Please try again.")
        case .mismatch:            return LanguageManager.localized("This code belongs to a different contact.")
        }
    }
}

/// Single, shared add-path for V2 contacts. Used by both the New-Chat scan flow
/// and ChatView's reply-scan so the validation + self-add guard + PeerStoreV2
/// persistence can never drift between the two entry points.
/// Pure contact-layer: no crypto / wire / ratchet changes.
enum V2ContactAdder {
    /// Validate a pairing code (`ladonv5:…`, see PairingCodeV4): format and
    /// owner signature, expiry
    /// hint, self-add guard, optional expected-recipient match. Returns the peer,
    /// the one-time prekey and the peer's delivery key WITHOUT persisting
    /// anything — used for immediate paste/scan feedback before the user commits.
    static func validatedCode(fromScannedKey raw: String, expectedRecipientId: String? = nil) throws -> (peer: PeerHandleV2, prekey: OneTimePrekeyPublicV2, deliveryKey: Data) {
        let code: PairingCodeV4
        do { code = try PairingCodeV4.parse(raw) }
        catch PairingCodeError.oldFormat { throw V2ContactAddError.oldCode }
        catch { throw V2ContactAddError.invalidKey }
        let nowRelay = ClockSyncV2.shared.nowSec()
        if code.isExpired(nowRelaySec: nowRelay) { throw V2ContactAddError.expiredCode }
        // P8-AUDIT8-IOS-30: no code we issue lives longer than an invite.
        if code.expiresImplausiblyLate(nowRelaySec: nowRelay) { throw V2ContactAddError.invalidKey }
        let hsigPk = code.hsigPk
        let recipientId = code.recipientId

        // FIX SELF-ADD: never add our own identity as a contact (would encrypt to
        // self; the message never reaches the intended peer). Fail-closed.
        let isSelf: Bool
        do {
            let own = try IdentityStoreV2.loadOrGenerate()
            isSelf = (own.recipientId == recipientId)
        } catch {
            throw V2ContactAddError.identityUnavailable
        }
        if isSelf { throw V2ContactAddError.selfAdd }

        // Reply-scan: the scanned code must belong to THIS conversation's peer.
        if let expected = expectedRecipientId, expected != recipientId.description {
            throw V2ContactAddError.mismatch
        }
        return (PeerHandleV2(recipientId: recipientId, recipientHsigPk: hsigPk), code.prekey, code.deliveryKey)
    }

    /// Validation only, peer handle only (callers that just need to check a code).
    static func validatedPeer(fromScannedKey raw: String, expectedRecipientId: String? = nil) throws -> PeerHandleV2 {
        try validatedCode(fromScannedKey: raw, expectedRecipientId: expectedRecipientId).peer
    }

    /// Validate + persist the peer (PeerStoreV2), its one-time prekey
    /// (PrekeyStoreV2 — an older code never replaces a newer one on file) and
    /// its delivery key (DeliveryKeyStoreV2 — the code carries the current
    /// one). Returns the derived recipient id.
    @discardableResult
    static func addPeer(fromScannedKey raw: String, expectedRecipientId: String? = nil) throws -> RecipientIdV2 {
        let (peer, prekey, deliveryKey) = try validatedCode(fromScannedKey: raw, expectedRecipientId: expectedRecipientId)
        do {
            try PeerStoreV2.store(peer: peer, forContactId: peer.recipientId.description)
            try PrekeyStoreV2.storePeer(prekey, forPeer: peer.recipientId.description)
            try DeliveryKeyStoreV2.storePeerKey(deliveryKey, for: peer.recipientId)
        } catch {
            throw V2ContactAddError.storeFailed(error.localizedDescription)
        }
        ShortInviteV2.discardOpened(code: raw)
        return peer.recipientId
    }
}

struct NewChatView: View {
    // Creates the dependency that makes this view repaint when the
    // appearance changes. LadonTheme's colours are static reads, so
    // without it SwiftUI sees no reason to call body again and the view
    // keeps the previous mode's colours. Unused on purpose.
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @Environment(\.dismiss) var dismiss
    @ObservedObject var viewModel: ConversationListViewModel
    @State private var recipientPublicKey = ""
    @State private var contactName = ""
    @State private var showScanner = false
    /// Our in-person code (PairingCodeV4, 10-minute one-time prekey), kept
    /// fresh while "Show my code" is visible.
    @StateObject private var inPersonCode = InPersonCodeModel()
    /// Invite codes (24-hour one-time prekey) are minted only when the user
    /// actually shares, so opening a screen never uses up a prekey slot.
    @State private var shareItem: ShareTextItem?
    @State private var isMintingInvite = false
    /// "Add their code" shows its checkmark only for a code that validates.
    @State private var remoteCodeValid = false
    /// Guards "Start chat" against a double tap during the push animation.
    @State private var isStarting = false

    /// Add-remotely flow: whether an invite was really shared, and any paste error.
    @State private var didShareInvite = false
    @State private var remoteError: String?
    @State private var isFetchingInvite = false
    @State private var conversationID = ""
    @State private var errorMessage: String?
    /// #UI guided add-flow navigation: scan → naming → verify.
    @State private var path: [AddStep] = []
    @State private var createdConversation: Conversation?

    // Guided add-flow order: scan their code → show MY code (so they can scan
    // me back) → name the contact → start chat.
    private enum AddStep: Hashable { case showMyCode, naming, remote, verify }

    // Callback for when conversation is created
    var onConversationCreated: ((Conversation) -> Void)? = nil
    
    var body: some View {
        NavigationStack(path: $path) {
            ZStack {
            MeshBackground()
            landingView
                .scrollContentBackground(.hidden)
                .navigationTitle("")
                .navigationBarTitleDisplayMode(.inline)
                .toolbarBackground(.hidden, for: .navigationBar)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { dismiss() }
                            .foregroundColor(LadonTheme.greenDeep)
                    }
                }
            }
            .tint(LadonTheme.greenDeep)
                .navigationDestination(for: AddStep.self) { step in
                    switch step {
                    case .showMyCode: showMyCodeStep
                    case .naming: namingStep
                    case .remote: remoteStep
                    case .verify: verifyStep
                    }
                }
                .sheet(item: $shareItem) { item in
                    ActivityShareSheet(text: item.text, onShared: { didShareInvite = true })
                        .presentationDetents([.medium, .large])
                }
                .sheet(isPresented: $showScanner, onDismiss: {
                    // A successful scan fills recipientPublicKey. It is validated
                    // right here (expired, old, own, damaged → message, no
                    // navigation) so a bad code never gets as far as naming.
                    // No automatic page jump otherwise: scan-first goes to the
                    // (deliberate) show-my-code step; show-first stays on it and
                    // the user taps "Continue". A cancelled scan leaves
                    // recipientPublicKey empty (no navigation).
                    guard !recipientPublicKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
                    // Closed while a pasted invite link was still being fetched.
                    guard ShortInviteV2.find(in: recipientPublicKey) == nil else { recipientPublicKey = ""; return }
                    do {
                        _ = try V2ContactAdder.validatedPeer(fromScannedKey: recipientPublicKey)
                    } catch {
                        recipientPublicKey = ""
                        errorMessage = (error as? V2ContactAddError)?.userMessage
                            ?? LanguageManager.localized("Couldn't read that code.")
                        return
                    }
                    if !path.contains(.showMyCode) {
                        path.append(.showMyCode)
                    }
                }) {
                    QRScannerView(scannedPublicKey: $recipientPublicKey)
                }
                .alert("Error", isPresented: Binding(
                    get: { errorMessage != nil },
                    set: { if !$0 { errorMessage = nil } }
                )) {
                    EmptyView()
                } message: {
                    Text(errorMessage ?? "")
                }
                .onAppear { generateNewConversationKeys() }
                // R19-V6 note: the codes held here are PUBLIC (identity key + the
                // public half of a one-time prekey; the QR is meant to be shown)
                // and MUST survive the scan → show-code → name → start
                // navigation. .onDisappear fires on push, so wiping here broke the
                // flow; we intentionally don't wipe. Private keys live in the
                // Keychain (IdentityStoreV2, PrekeyStoreV2), not in @State.
        }
    }

    // MARK: - Step 1: landing (two clear paths)

    private var landingView: some View {
        ScrollView {
            VStack(spacing: 12) {
                screenHeader(eyebrow: "Connect securely", title: "New Chat", titleSize: 34,
                             lead: "Scan someone's code, or show yours so they can add you.")

                actionCard(icon: "qrcode.viewfinder",
                           title: "Scan their code",
                           subtitle: "Add someone to chat",
                           prominent: true) {
                    recipientPublicKey = ""
                    showScanner = true
                }

                actionCard(icon: "qrcode",
                           title: "Show my code",
                           subtitle: "Let them add you",
                           prominent: false) {
                    recipientPublicKey = ""
                    path.append(.showMyCode)
                }

                actionCard(icon: "paperplane",
                           title: "Add remotely",
                           subtitle: "Invite someone who isn't here",
                           prominent: false) {
                    recipientPublicKey = ""
                    didShareInvite = false
                    remoteError = nil
                    path.append(.remote)
                }

                Spacer(minLength: 8)
            }
        }
    }

    private func actionCard(icon: String, title: LocalizedStringKey, subtitle: LocalizedStringKey,
                            prominent: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 14) {
                // ladon.app icon tile: 48 pt, 16 pt corners.
                Image(systemName: icon)
                    .font(.system(size: 22, weight: .medium))
                    .foregroundColor(prominent ? LadonTheme.onGreen : LadonTheme.greenInk)
                    .frame(width: 48, height: 48)
                    .background(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .fill(prominent ? Color.white.opacity(0.35) : LadonTheme.brandGreenSoft)
                    )
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.manrope(17, .extrabold, relativeTo: .headline))
                        .tracking(-0.34)
                        .foregroundColor(prominent ? LadonTheme.onGreen : LadonTheme.textPrimary)
                    Text(subtitle)
                        .font(.manrope(13, prominent ? .semibold : .regular, relativeTo: .caption))
                        .foregroundColor(prominent ? LadonTheme.onGreenMuted : LadonTheme.textSecondary)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(prominent ? LadonTheme.onGreen : LadonTheme.inkMuted)
            }
            .padding(18)
            .background {
                // ladon.app: green primary card / plain card, 24 pt corners.
                if prominent {
                    RoundedRectangle(cornerRadius: 24, style: .continuous)
                        .fill(LadonTheme.brandGreen)
                        .shadow(color: LadonTheme.brandGreen.opacity(0.45), radius: 15, y: 10)
                } else {
                    LadonCardBackground()
                }
            }
        }
        .buttonStyle(.plain)
        .padding(.horizontal)
    }

    // MARK: - Add remotely (invite over any app, paste theirs back)

    private static func inviteShareText(_ invite: ShortInviteV2) -> String {
        String(
            format: LanguageManager.localized(
                "Add me on LADON messenger — tap to connect:\n%@\n\nNo app yet? Install LADON messenger, then tap the link again."
            ),
            InviteLink.make(invite)
        )
    }

    /// Mint a fresh invite code (24-hour one-time prekey) and open the share
    /// sheet with it. Every share is a new code: each one opens one session.
    private func shareInvite() {
        guard !isMintingInvite else { return }
        isMintingInvite = true
        remoteError = nil
        Task {
            do {
                shareItem = ShareTextItem(text: Self.inviteShareText(try await ShortInviteV2.issue()))
            } catch {
                remoteError = LanguageManager.localized("Couldn't create your invite link. Check your connection and try again.")
            }
            isMintingInvite = false
        }
    }

    private var remoteStep: some View {
        ZStack {
        MeshBackground()
        ScrollView {
            VStack(spacing: 14) {
                PairingHeader(eyebrow: "Connect securely", title: Text("Add remotely"),
                              lead: Text("Swap invite links over any app. You each add the other, then you're connected."))

                // Card 1 — send your invite
                PairingCard {
                    HStack(spacing: 10) {
                        remoteCardIcon("paperplane")
                        remoteCardTitle("Send your invite link")
                        Spacer()
                        if didShareInvite { remoteStatus("Sent") }
                    }
                    Text("Share an invite link. They tap it to add you.").font(captionFont).foregroundColor(LadonTheme.textSecondary)
                    Text("The invite link works once and for 24 hours.").font(captionFont).foregroundColor(LadonTheme.textSecondary)
                    PairingPrimaryButton(title: "Share invite link", systemImage: "square.and.arrow.up",
                                         isBusy: isMintingInvite) { shareInvite() }
                        .disabled(isMintingInvite)
                }
                .padding(.horizontal)

                // Card 2 — add their invite
                PairingCard {
                    HStack(spacing: 10) {
                        remoteCardIcon("tray.and.arrow.down")
                        remoteCardTitle("Add their code")
                        Spacer()
                        if remoteCodeValid { remoteStatus("Recognised") }
                    }
                    Text("Tap the link they sent you. If nothing opens, copy their message and paste it here.").font(captionFont).foregroundColor(LadonTheme.textSecondary)
                    Button { pasteTheirCode() } label: {
                        PairingGhostLabel(title: "Paste from clipboard", systemImage: "doc.on.clipboard")
                    }
                    .buttonStyle(.plain)
                    TextEditor(text: $recipientPublicKey)
                        .accessibilityLabel("Their code")
                        .frame(height: 62).font(.jbMono(11.5, relativeTo: .caption))
                        .autocorrectionDisabled(true).textContentType(.none)
                        .scrollContentBackground(.hidden)
                        .padding(6)
                        .background(LadonTheme.paper2)
                        .cornerRadius(14)
                        .privacySensitive()
                        .onChange(of: recipientPublicKey) { _, newValue in
                            // A pasted link or whole message is reduced to the code in it.
                            recipientPublicKey = PairingCodeV4.extract(from: newValue)
                            if !newValue.isEmpty { remoteError = nil }
                            remoteCodeValid = (try? V2ContactAdder.validatedPeer(fromScannedKey: recipientPublicKey)) != nil
                        }
                        .fetchingShortInvite(in: $recipientPublicKey, isFetching: $isFetchingInvite, error: $remoteError)
                    if isFetchingInvite { FetchingInviteLabel() }
                    if let remoteError {
                        Text(remoteError).font(captionFont).foregroundColor(LadonTheme.coralInk)
                    }
                }
                .padding(.horizontal)

                prominentButton(title: "Continue", systemImage: "arrow.right") {
                    continueFromRemote()
                }
                .disabled(isFetchingInvite || recipientPublicKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                .padding(.horizontal)

                HStack(spacing: 6) {
                    Image(systemName: "lock.fill").font(.system(size: 11))
                    Text("You'll compare the safety number after connecting.")
                }
                .font(.manrope(12.5, relativeTo: .caption2))
                .foregroundColor(LadonTheme.inkMuted).padding(.top, 2)

                Spacer(minLength: 8)
            }
        }
        }
        .navigationTitle("")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.hidden, for: .navigationBar)
        .tint(LadonTheme.greenDeep)
    }

    private func pasteTheirCode() {
        let s = PairingCodeV4.extract(from: UIPasteboard.general.string ?? "")
        guard !s.isEmpty else { remoteError = LanguageManager.localized("Nothing on the clipboard — copy their code first."); return }
        guard ShortInviteV2.find(in: s) == nil else { recipientPublicKey = s; return }   // fetched by the field
        do {
            _ = try V2ContactAdder.validatedPeer(fromScannedKey: s)
            recipientPublicKey = s
            remoteError = nil
        } catch let e as V2ContactAddError {
            remoteError = e.userMessage
        } catch {
            remoteError = LanguageManager.localized("Couldn't read that code.")
        }
    }

    private func continueFromRemote() {
        do {
            _ = try V2ContactAdder.validatedPeer(fromScannedKey: recipientPublicKey)
            remoteError = nil
            path.append(.naming)
        } catch let e as V2ContactAddError {
            remoteError = e.userMessage
        } catch {
            remoteError = LanguageManager.localized("Couldn't read that code.")
        }
    }

    // MARK: - Step 2: show MY code so the peer can scan me back

    private var showMyCodeStep: some View {
        ZStack {
        MeshBackground()
        ScrollView {
            VStack(spacing: 16) {
                screenHeader(eyebrow: "Your Code", title: "Now show your code", titleSize: 28,
                             lead: "Let them scan this with their camera so they can add you back.")

                InPersonCodeCard(model: inPersonCode)

                // Remote add: an invite link with its own 24-hour code, minted
                // only when the user shares.
                if !inPersonCode.parts.isEmpty {
                    Button { shareInvite() } label: {
                        PairingGhostLabel(title: "Share invite link", systemImage: "square.and.arrow.up", isBusy: isMintingInvite)
                    }
                    .buttonStyle(.plain)
                    .disabled(isMintingInvite)
                    .padding(.horizontal)
                    if let remoteError {
                        Text(remoteError).font(captionFont).foregroundColor(LadonTheme.coralInk)
                    }
                }

                // "Continue" is always the label. First tap (no peer code yet)
                // opens the scanner; after a successful scan we stay on this screen
                // (no auto-jump) and show a confirmation — a second tap proceeds to
                // naming. Every step is an explicit tap.
                let needsTheirCode = recipientPublicKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                if !needsTheirCode {
                    Label("Code scanned", systemImage: "checkmark.circle.fill")
                        .font(.manrope(15, .semibold, relativeTo: .subheadline))
                        .foregroundColor(LadonTheme.greenInk)
                        .padding(.top, 4)
                }
                prominentButton(title: "Continue", systemImage: "arrow.right") {
                    if needsTheirCode {
                        showScanner = true
                    } else {
                        path.append(.naming)
                    }
                }
                .disabled(isMintingInvite)      // the share sheet is about to open here
                .padding(.horizontal)

                if needsTheirCode {
                    Text("Press Continue to scan their code.")
                        .font(.manrope(13.4, relativeTo: .caption))
                        .foregroundColor(LadonTheme.inkMuted)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal)
                }

                Spacer()
            }
        }
        }
        .navigationTitle("Show your code")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.hidden, for: .navigationBar)
        .tint(LadonTheme.greenDeep)
        .task { await inPersonCode.keepFresh() }
    }

    // MARK: - Step 3: name the scanned contact

    private var namingStep: some View {
        ZStack {
        MeshBackground()
        ScrollView {
            VStack(spacing: 18) {
                PairingHeader(eyebrow: "Code scanned", title: Text("Name this contact"))
                PairingFingerprint(text: scannedFingerprint)

                // The title already says "Name this contact".
                PairingNameField(text: $contactName, showsLabel: false)

                prominentButton(title: "Start chat", systemImage: "bubble.left.and.bubble.right") {
                    guard !isStarting else { return }
                    isStarting = true
                    startConversation()
                }
                .padding(.horizontal)

                Spacer()
            }
        }
        }
        .navigationTitle("Name contact")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.hidden, for: .navigationBar)
        .tint(LadonTheme.greenDeep)
    }

    /// First 16 hex digits of the scanned contact's id, grouped — the same
    /// fingerprint the invite screen shows. Empty if the code does not parse.
    private var scannedFingerprint: String {
        guard let code = try? PairingCodeV4.parse(recipientPublicKey) else { return "" }
        let h = code.recipientId.description.uppercased()
        return "\(h.prefix(4)) · \(h.dropFirst(4).prefix(4)) · \(h.dropFirst(8).prefix(4)) · \(h.dropFirst(12).prefix(4))"
    }

    private var displayName: String {
        let n = contactName.trimmingCharacters(in: .whitespacesAndNewlines)
        return n.isEmpty ? "Contact" : n
    }

    private func prominentButton(title: LocalizedStringKey, systemImage: String,
                                 action: @escaping () -> Void) -> some View {
        PairingPrimaryButton(title: title, systemImage: systemImage, action: action)
    }

    /// ladon.app screen head: eyebrow, large title, lead — left-aligned.
    private func screenHeader(eyebrow: LocalizedStringKey, title: LocalizedStringKey,
                              titleSize: CGFloat, lead: LocalizedStringKey) -> some View {
        PairingHeader(eyebrow: eyebrow, title: Text(title), titleSize: titleSize, lead: Text(lead))
    }

    /// Small print on these screens: Manrope 13.
    private var captionFont: Font { .manrope(13, relativeTo: .caption) }

    /// Card icon on "Add remotely": 40 pt green-tinted tile, like the New Chat cards.
    private func remoteCardIcon(_ systemImage: String) -> some View {
        Image(systemName: systemImage)
            .font(.system(size: 18, weight: .medium))
            .foregroundColor(LadonTheme.greenInk)
            .frame(width: 40, height: 40)
            .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(LadonTheme.brandGreenSoft))
    }

    private func remoteCardTitle(_ title: LocalizedStringKey) -> some View {
        Text(title)
            .font(.manrope(17, .extrabold, relativeTo: .headline))
            .tracking(-0.34)
            .foregroundColor(LadonTheme.textPrimary)
    }

    private func remoteStatus(_ title: LocalizedStringKey) -> some View {
        Label(title, systemImage: "checkmark")
            .font(.manrope(13, .semibold, relativeTo: .caption))
            .foregroundColor(LadonTheme.greenInk)
    }

    private func finish() {
        if let c = createdConversation {
            onConversationCreated?(c)
        } else {
            dismiss()
        }
    }
    
    private func generateNewConversationKeys() {
        // Fresh conversation ID for the contact being added. Our own codes are
        // issued by PairingCodeV4.issue (which also creates the V2 identity on
        // first use), each with a one-time prekey of its own.
        conversationID = UUID().uuidString
    }
    
    private func startConversation() {
        Task {
            #if DEBUG
            SecureLogger.debug("[ConversationList] 🆕 Starting new conversation with ID: \(conversationID)")
            #endif
            
            let trimmedName = contactName.trimmingCharacters(in: .whitespacesAndNewlines)
            // FIX UI-16: Sanitize contact name — limit length and strip control characters
            // FIX MED: Also strip RTL/LTR override characters (U+200E-200F, U+202A-202E, U+2066-2069)
            // that are NOT classified as isDefaultIgnorableCodePoint but enable UI spoofing
            let bidiOverrides: Set<Unicode.Scalar> = [
                "\u{200E}", "\u{200F}",  // LRM, RLM
                "\u{202A}", "\u{202B}", "\u{202C}", "\u{202D}", "\u{202E}",  // LRE, RLE, PDF, LRO, RLO
                "\u{2066}", "\u{2067}", "\u{2068}", "\u{2069}"   // LRI, RLI, FSI, PDI
            ]
            let sanitizedName = String(trimmedName
                .unicodeScalars
                .filter { !$0.properties.isDefaultIgnorableCodePoint && $0.value >= 0x20 && !bidiOverrides.contains($0) }
                .prefix(64)
                .map { Character($0) })
            let resolvedName = sanitizedName.isEmpty ? "New Contact" : sanitizedName
            // Tolerate stray whitespace/newlines from copy-paste — this is the only add-path.
            let trimmedKey = recipientPublicKey.trimmingCharacters(in: .whitespacesAndNewlines)

            // The only add-path: a pairing code (PairingCodeV4). Anything else —
            // including old `ladonv2:` codes — is refused by the adder with a
            // specific message.
            do {
                let recipientId: RecipientIdV2
                do {
                    // Shared validation + self-add guard + PeerStoreV2 persistence
                    // (identical path to ChatView's reply-scan — no security drift).
                    recipientId = try V2ContactAdder.addPeer(fromScannedKey: trimmedKey)
                } catch let e as V2ContactAddError {
                    await MainActor.run { errorMessage = e.userMessage; isStarting = false }
                    return
                } catch {
                    await MainActor.run { errorMessage = LanguageManager.localized("Could not add this contact. Please try again."); isStarting = false }
                    return
                }
                // Re-adding a known contact (e.g. with a fresh code) keeps its
                // existing chat instead of creating a second one.
                let existing = viewModel.conversations.first(where: { $0.recipientID == recipientId.description })
                var v2Conversation = existing
                    ?? Conversation(
                        id: conversationID,
                        recipientID: recipientId.description,
                        recipientPublicKey: Data(), // V2 contacts carry no V1 key
                        contactName: resolvedName
                    )
                viewModel.addConversation(v2Conversation)
                // A name typed here replaces the old one, and so does the
                // default when the app opened the chat itself (their message came first).
                if let existing, !sanitizedName.isEmpty || existing.hasAutoCreatedName {
                    viewModel.renameConversation(id: existing.id, to: resolvedName)
                    v2Conversation.contactName = resolvedName
                }
                // Build the session now with the invisible start message.
                PairingStartV2.send(toContactId: recipientId.description, code: trimmedKey)
                #if DEBUG
                SecureLogger.debug("[ConversationList] ✅ V2 contact added: \(recipientId.description.prefix(16))")
                #endif
                // Offer the safety-number comparison before the chat opens;
                // "Open chat" there calls finish() (fires onConversationCreated).
                await MainActor.run {
                    createdConversation = v2Conversation
                    path.append(.verify)
                }
            }
        }
    }

    // MARK: - Step 4: offer the safety-number comparison

    private var verifyStep: some View {
        ZStack {
        MeshBackground()
        ScrollView {
            VStack(spacing: 16) {
                PairingHeader(badge: AnyView(PairingBadge(systemImage: "checkmark")),
                              title: Text("\(displayName) added"),
                              lead: Text("Compare the safety number with them to be sure it's really them."))
                if let convo = createdConversation {
                    NavigationLink { SafetyNumbersView(conversation: convo) } label: {
                        PairingGhostLabel(title: "Verify safety number", systemImage: "checkmark.shield")
                    }
                    .padding(.horizontal)
                }
                prominentButton(title: "Open chat", systemImage: "bubble.left.and.bubble.right") {
                    finish()
                }
                .padding(.horizontal)
                Spacer()
            }
        }
        }
        .navigationTitle("Safety Number")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(true)
        .toolbarBackground(.hidden, for: .navigationBar)
        .tint(LadonTheme.greenDeep)
    }
}

extension View {
    /// Replaces a short invite in `text` with the pairing code it names, for the
    /// fields a link can be pasted into. On failure the field is emptied and
    /// `error` says why, so pasting again tries again.
    func fetchingShortInvite(in text: Binding<String>, isFetching: Binding<Bool>, error: Binding<String?>) -> some View {
        task(id: ShortInviteV2.find(in: text.wrappedValue)) {
            let short = ShortInviteV2.find(in: text.wrappedValue)
            isFetching.wrappedValue = short != nil
            guard let short else { return }
            // A cancelled task leaves the flag to the one that replaced it.
            defer { if !Task.isCancelled { isFetching.wrappedValue = false } }
            error.wrappedValue = nil
            do {
                let code = try await short.open()
                _ = try V2ContactAdder.validatedPeer(fromScannedKey: code)
                text.wrappedValue = code
            } catch let e as ShortInviteError {
                text.wrappedValue = ""
                error.wrappedValue = e.userMessage
            } catch let e as V2ContactAddError {
                text.wrappedValue = ""
                error.wrappedValue = e.userMessage
            } catch {
                // Cancelled: the field changed or the screen is gone.
            }
        }
    }
}

/// Shown while a pasted short invite is fetched.
struct FetchingInviteLabel: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick

    var body: some View {
        HStack(spacing: 8) {
            ProgressView().tint(LadonTheme.greenDeep)
            Text("Opening the invite…")
                .font(.manrope(13, relativeTo: .caption))
                .foregroundColor(LadonTheme.textSecondary)
        }
    }
}

/// What a tapped invite link opens. A short link names a code that still waits
/// on the relay, so it is fetched here first; then, and for a link that carries
/// its code, AcceptInviteView takes over.
struct InviteSheet: View {
    // Repaints on an appearance change, like the other views in this file.
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @Environment(\.dismiss) private var dismiss
    let invite: InviteRouter.PendingInvite
    @ObservedObject var viewModel: ConversationListViewModel
    var onOpenChat: (Conversation) -> Void

    @State private var fetched: InviteRouter.InviteCode?
    @State private var error: String?
    @State private var canRetry = false
    /// Counts up on "Try again", which restarts the fetch.
    @State private var attempt = 0

    var body: some View {
        switch invite.content {
        case .code(let code):
            acceptView(code)
        case .short(let short):
            if let fetched {
                acceptView(fetched)
            } else {
                loadingView.task(id: attempt) { await fetch(short) }
            }
        }
    }

    private func acceptView(_ code: InviteRouter.InviteCode) -> some View {
        AcceptInviteView(invite: code, reciprocal: invite.reciprocal, viewModel: viewModel, onOpenChat: onOpenChat)
    }

    private var loadingView: some View {
        NavigationStack {
            VStack(spacing: 16) {
                if let error {
                    PairingHeader(title: Text("Couldn't open the invite"), lead: Text(error))
                    if canRetry {
                        PairingPrimaryButton(title: "Try again", systemImage: "arrow.clockwise") {
                            self.error = nil
                            attempt += 1
                        }
                        .padding(.horizontal)
                    }
                } else {
                    PairingHeader(title: Text("Opening the invite…"),
                                  lead: Text("It is fetched over Tor. This can take a moment."))
                    ProgressView().tint(LadonTheme.greenDeep)
                }
                Spacer()
            }
            .background { MeshBackground() }
            .navigationTitle("Invite link").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
    }

    private func fetch(_ short: ShortInviteV2) async {
        do {
            fetched = try InviteRouter.InviteCode(validating: try await short.open())
        } catch let e as ShortInviteError {
            canRetry = e == .unreachable
            error = e.userMessage
        } catch let e as V2ContactAddError {
            canRetry = false
            error = e.userMessage
        } catch {
            // Cancelled: the sheet is gone.
        }
    }
}

// Stage B: accept an incoming invite — add them, then send your code back.
struct AcceptInviteView: View {
    // Creates the dependency that makes this view repaint when the
    // appearance changes. LadonTheme's colours are static reads, so
    // without it SwiftUI sees no reason to call body again and the view
    // keeps the previous mode's colours. Unused on purpose.
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @Environment(\.dismiss) var dismiss
    let invite: InviteRouter.InviteCode
    /// They already have our code: no further send-back.
    let reciprocal: Bool
    @ObservedObject var viewModel: ConversationListViewModel
    var onOpenChat: (Conversation) -> Void

    @State private var name = ""
    @State private var shareItem: ShareTextItem?
    @State private var isMintingCode = false
    @State private var error: String?
    @State private var added = false
    @State private var createdConvo: Conversation?
    /// Small print: Manrope 12.5.
    private var noteFont: Font { .manrope(12.5, relativeTo: .caption2) }

    private var fingerprint: String {
        let h = invite.recipientId.uppercased()
        guard h.count >= 16 else { return h }
        return "\(h.prefix(4)) · \(h.dropFirst(4).prefix(4)) · \(h.dropFirst(8).prefix(4)) · \(h.dropFirst(12).prefix(4))"
    }
    private var displayName: String {
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return n.isEmpty ? "New Contact" : n
    }
    private var avatarInitial: String { String(displayName.prefix(1)).uppercased() }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    if !added {
                        PairingHeader(badge: AnyView(avatar), title: Text("Add this contact?"),
                                      lead: Text("You were invited to LADON messenger. Add the person, then send your invite link back so you can both message."))
                        PairingFingerprint(text: fingerprint)
                        PairingNameField(text: $name)
                        ctaButton(title: "Add contact", systemImage: "person.badge.plus") { commitAdd() }
                    } else if reciprocal {
                        // They opened our invite first and already have our code → mutual is complete.
                        PairingHeader(badge: AnyView(PairingBadge(systemImage: "checkmark")),
                                      title: Text("\(displayName) added"),
                                      lead: Text("You're both connected — you can message each other now."))
                        if let convo = createdConvo {
                            NavigationLink { SafetyNumbersView(conversation: convo) } label: {
                                PairingGhostLabel(title: "Verify safety number", systemImage: "checkmark.shield")
                            }.padding(.horizontal)
                        }
                        Text("Added remotely — compare the safety number to be sure it's really them.")
                            .font(noteFont).foregroundColor(LadonTheme.inkMuted).multilineTextAlignment(.center).padding(.horizontal)
                        ctaButton(title: "Open chat", systemImage: "bubble.left.and.bubble.right") { openChat() }
                    } else {
                        PairingHeader(badge: AnyView(avatar), title: Text("\(displayName) added"),
                                      lead: Text("Now send your invite link back so \(displayName) can add you too. Then you can both message."))
                        // Mark the send-back link reciprocal so they don't get asked to
                        // send back again. Its code (24-hour one-time prekey) is minted on tap.
                        PairingPrimaryButton(title: "Send my invite link back", systemImage: "square.and.arrow.up",
                                             isBusy: isMintingCode) { sendMyCodeBack() }
                            .disabled(isMintingCode)
                            .padding(.horizontal)
                        Text("The invite link works once and for 24 hours.")
                            .font(noteFont).foregroundColor(LadonTheme.inkMuted).multilineTextAlignment(.center).padding(.horizontal)
                        if let convo = createdConvo {
                            NavigationLink { SafetyNumbersView(conversation: convo) } label: {
                                PairingGhostLabel(title: "Verify safety number", systemImage: "checkmark.shield")
                            }.padding(.horizontal)
                        }
                        Button("Open chat") { openChat() }
                            .font(.manrope(15, .semibold, relativeTo: .body))
                            .foregroundColor(LadonTheme.textSecondary).padding(.top, 2)
                    }

                    if let error {
                        Text(error).font(.manrope(13, relativeTo: .caption))
                            .foregroundColor(LadonTheme.coralInk).padding(.horizontal)
                    }
                    Spacer()
                }
            }
            .background { MeshBackground() }
            .navigationTitle("Invite link").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(added ? "Done" : "Cancel") { added ? openChat() : dismiss() }
                }
            }
            .sheet(item: $shareItem) { item in
                ActivityShareSheet(text: item.text)
                    .presentationDetents([.medium, .large])
            }
        }
    }

    private func ctaButton(title: LocalizedStringKey, systemImage: String, action: @escaping () -> Void) -> some View {
        PairingPrimaryButton(title: title, systemImage: systemImage, action: action)
            .padding(.horizontal)
    }

    /// 64 pt avatar in the design's unread-chat style (green tint, deep-green initial).
    private var avatar: some View {
        Text(avatarInitial)
            .font(.manrope(26, .extrabold, relativeTo: .title))
            .foregroundColor(LadonTheme.greenDeep)
            .frame(width: 64, height: 64)
            .background(Circle().fill(LadonTheme.brandGreenSoft))
    }

    /// Mint our code (24-hour one-time prekey) and share it as a reciprocal link.
    private func sendMyCodeBack() {
        guard !isMintingCode else { return }
        isMintingCode = true
        error = nil
        Task {
            do {
                shareItem = ShareTextItem(text: InviteLink.make(try await ShortInviteV2.issue(), reciprocal: true))
            } catch {
                self.error = LanguageManager.localized("Couldn't create your invite link. Check your connection and try again.")
            }
            isMintingCode = false
        }
    }

    private func commitAdd() {
        guard !added else { return }
        do {
            let rid = try V2ContactAdder.addPeer(fromScannedKey: invite.code)
            // A known contact keeps its existing chat; a name typed here replaces
            // the old one, and so does the default when the app opened the chat itself.
            let existing = viewModel.conversations.first(where: { $0.recipientID == rid.description })
            var convo = existing
                ?? Conversation(id: UUID().uuidString, recipientID: rid.description, recipientPublicKey: Data(), contactName: displayName)
            viewModel.addConversation(convo)
            if let existing, !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || existing.hasAutoCreatedName {
                viewModel.renameConversation(id: existing.id, to: displayName)
                convo.contactName = displayName
            }
            // Build the session now with the invisible start message.
            PairingStartV2.send(toContactId: rid.description, code: invite.code)
            createdConvo = convo
            added = true
            error = nil
        } catch let e as V2ContactAddError {
            error = e.userMessage
        } catch {
            self.error = LanguageManager.localized("Could not add this contact. Please try again.")
        }
    }

    private func openChat() {
        if let c = createdConvo { onOpenChat(c) }
        dismiss()
    }
}

// QR Code Scanner (placeholder - requires VisionKit)
struct QRScannerView: View {
    // Creates the dependency that makes this view repaint when the
    // appearance changes. LadonTheme's colours are static reads, so
    // without it SwiftUI sees no reason to call body again and the view
    // keeps the previous mode's colours. Unused on purpose.
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @Environment(\.dismiss) var dismiss
    @Binding var scannedPublicKey: String
    @State private var scannerUnavailableMessage: LocalizedStringKey?
    /// Camera permission missing: offer LADON messenger's own Settings page,
    /// where the camera switch is.
    @State private var cameraAccessMissing = false
    // FIX M-13: Show rejection reason when QR scan is invalid
    @State private var scanRejectionMessage: String?
    /// Two-part pairing codes: how many parts are in so far.
    @State private var partProgress: (have: Int, of: Int)?
    @State private var isFetchingInvite = false
    
    var body: some View {
        NavigationStack {
            ZStack {
            MeshBackground()
            ScrollView {
            VStack(spacing: 20) {
                Text("Scan their code")
                    .font(.manrope(20, .bold))
                    .foregroundColor(LadonTheme.textPrimary)
                    .padding(.top, 8)

                ZStack {
                    if DataScannerViewController.isSupported && DataScannerViewController.isAvailable {
                        DataScannerRepresentable(scannedText: $scannedPublicKey, pairingMode: true) {
                            dismiss()
                        } onScanRejected: { reason in
                            scanRejectionMessage = reason
                        } onPartProgress: { have, of in
                            partProgress = (have, of)
                            scanRejectionMessage = nil
                        }
                        .frame(height: 280)
                        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 18, style: .continuous)
                                .strokeBorder(LadonTheme.brandGreen.opacity(0.5), lineWidth: 2)
                        )
                        .overlay(
                            // Brand-green scan frame corners
                            ZStack {
                                VStack {
                                    HStack {
                                        scanCorner(rotation: 0)
                                        Spacer()
                                        scanCorner(rotation: 90)
                                    }
                                    Spacer()
                                    HStack {
                                        scanCorner(rotation: 270)
                                        Spacer()
                                        scanCorner(rotation: 180)
                                    }
                                }
                                .padding(20)
                            }
                            .allowsHitTesting(false)
                        )
                    } else {
                        RoundedRectangle(cornerRadius: 18, style: .continuous)
                            .fill(.ultraThinMaterial)
                            .opacity(0.55)
                            .overlay(
                                RoundedRectangle(cornerRadius: 18, style: .continuous)
                                    .strokeBorder(LadonTheme.glassStroke, lineWidth: 1)
                            )
                            .frame(height: 280)
                            .overlay(
                                VStack(spacing: 12) {
                                    Image(systemName: "qrcode")
                                        .font(.system(size: 50))
                                        .foregroundColor(LadonTheme.textSecondary)
                                    Text(scannerUnavailableMessage ?? "Camera not available")
                                        .font(.caption)
                                        .foregroundColor(LadonTheme.textSecondary)
                                    if cameraAccessMissing {
                                        Button("Open Settings") {
                                            if let url = URL(string: UIApplication.openSettingsURLString) {
                                                UIApplication.shared.open(url)
                                            }
                                        }
                                        .font(.caption.weight(.semibold))
                                        .foregroundColor(LadonTheme.greenDeep)
                                        .frame(minHeight: 44)
                                    }
                                }
                            )
                    }
                }
                .padding(.horizontal)
                .onAppear {
                    if !DataScannerViewController.isSupported {
                        scannerUnavailableMessage = "Scanner not supported on this device"
                    } else if !DataScannerViewController.isAvailable {
                        scannerUnavailableMessage = "Camera access required"
                        cameraAccessMissing = true
                    }
                }

                Text("Align the code within the frame")
                    .font(.caption)
                    .foregroundColor(LadonTheme.textSecondary)

                if let progress = partProgress, scanRejectionMessage == nil {
                    VStack(spacing: 6) {
                        ProgressView(value: Double(progress.have), total: Double(progress.of))
                            .tint(LadonTheme.greenDeep)
                        Text("Reading the code — keep the camera on it.")
                            .font(.caption)
                            .foregroundColor(LadonTheme.greenDeep)
                            .multilineTextAlignment(.center)
                    }
                    .padding(.horizontal)
                }

                // FIX M-13: Show rejection feedback to user
                if let rejectionMsg = scanRejectionMessage {
                    Text(rejectionMsg)
                        .font(.caption)
                        .foregroundColor(LadonTheme.coral)
                        .padding(.horizontal)
                }

                Text("Or paste their code:")
                    .font(.caption)
                    .foregroundColor(LadonTheme.textSecondary)

                TextEditor(text: $scannedPublicKey)
                    .frame(height: 100)
                    .font(.jbMono(12))
                    .scrollContentBackground(.hidden)
                    // FIX AUDIT-MAR-2026-12: Disable keyboard caching for key material input
                    .autocorrectionDisabled(true)
                    .textContentType(.none)
                    // A pasted link or whole message is reduced to the code in it.
                    .onChange(of: scannedPublicKey) { _, newValue in
                        scannedPublicKey = PairingCodeV4.extract(from: newValue)
                    }
                    .fetchingShortInvite(in: $scannedPublicKey, isFetching: $isFetchingInvite, error: $scanRejectionMessage)
                    .padding(8)
                    // Card field with the 14 % hairline.
                    .background(
                        RoundedRectangle(cornerRadius: 16, style: .continuous)
                            .fill(LadonTheme.cardBackground)
                            .overlay(
                                RoundedRectangle(cornerRadius: 16, style: .continuous)
                                    .strokeBorder(LadonTheme.onSurface(0.14), lineWidth: 1)
                            )
                    )
                    .padding(.horizontal)

                if isFetchingInvite { FetchingInviteLabel() }

                // The app's green pill, dimmed while there is no code yet.
                PairingPrimaryButton(title: "Confirm", systemImage: "checkmark") { dismiss() }
                    .disabled(isFetchingInvite || scannedPublicKey.isEmpty)
                    .opacity(isFetchingInvite || scannedPublicKey.isEmpty ? 0.45 : 1)
                    .padding(.horizontal)

                Spacer(minLength: 8)
            }
            .padding(.top, 16)
            .padding(.bottom, 32)
            }
            }
            .navigationTitle("Scan their code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(.hidden, for: .navigationBar)
            .tint(LadonTheme.greenDeep)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        dismiss()
                    }
                    .foregroundColor(LadonTheme.greenDeep)
                }
            }
        }
    }

    /// Brand-green L-shaped corner brackets for the scan frame overlay.
    private func scanCorner(rotation: Double) -> some View {
        ZStack {
            Path { p in
                p.move(to: CGPoint(x: 0, y: 24))
                p.addLine(to: CGPoint(x: 0, y: 4))
                p.addArc(center: CGPoint(x: 4, y: 4), radius: 4, startAngle: .degrees(180), endAngle: .degrees(270), clockwise: false)
                p.addLine(to: CGPoint(x: 24, y: 0))
            }
            .stroke(LadonTheme.brandGreen, style: StrokeStyle(lineWidth: 4, lineCap: .round))
            .frame(width: 28, height: 28)
        }
        .rotationEffect(.degrees(rotation))
    }
}

struct DataScannerRepresentable: UIViewControllerRepresentable {
    @Binding var scannedText: String
    /// true: collect and validate the parts of a pairing code
    /// (PairingCodeV4). false: hand every sanitized payload to the caller
    /// unchanged — the caller validates its own format.
    var pairingMode: Bool = false
    var didScan: () -> Void
    // FIX M-13: Callback for rejected QR scans so user gets feedback
    var onScanRejected: ((String) -> Void)?
    /// Called while a two-part pairing code is being collected.
    var onPartProgress: ((Int, Int) -> Void)?

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            // The pairing code is eight dense QR parts that change every half
            // second: favour reading accuracy and track the code frame by frame.
            qualityLevel: .accurate,
            recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: true,
            isHighlightingEnabled: true
        )
        scanner.delegate = context.coordinator
        do {
            try scanner.startScanning()
        } catch {
            #if DEBUG
            print("[Scanner] ⚠️ Failed to start scanning: \(error)")
            #endif
        }
        return scanner
    }

    func updateUIViewController(_ uiViewController: DataScannerViewController, context: Context) {
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        private let parent: DataScannerRepresentable
        /// Collects the alternating parts of a pairing code (PairingCodeV4).
        private let assembler = PairingCodeV4.QRAssembler()
        private var finished = false

        init(_ parent: DataScannerRepresentable) {
            self.parent = parent
        }

        // The pairing code alternates between its QR parts at the same spot on
        // screen. Whether VisionKit reports the next part as a NEW item or as an
        // UPDATE of the one it is tracking is not something to rely on — both
        // callbacks feed the same handler.
        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            addedItems.forEach(handle)
        }

        func dataScanner(_ dataScanner: DataScannerViewController, didUpdate updatedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            updatedItems.forEach(handle)
        }

        private func handle(_ item: RecognizedItem) {
            guard !finished, case .barcode(let barcode) = item,
                  let payload = barcode.payloadStringValue, !payload.isEmpty else { return }
            // FIX H-26 + CL-08: strip control / ignorable characters and bound the
            // length. A pairing-code QR part is at most 1,132 characters (PairingCodeV4 v5).
            let sanitized = String(payload.unicodeScalars
                .filter { $0.value >= 0x20 && !$0.properties.isDefaultIgnorableCodePoint }
                .prefix(2700))
            guard parent.pairingMode else {
                guard !sanitized.isEmpty else { return }
                finished = true
                parent.scannedText = sanitized
                parent.didScan()
                return
            }
            if PairingCodeV4.isLegacy(sanitized) {
                parent.onScanRejected?(LanguageManager.localized("This code is from an older version. Ask for a new one."))
                return
            }
            guard sanitized.hasPrefix(PairingCodeV4.qrPrefix) else {
                parent.onScanRejected?(LanguageManager.localized("This isn't a valid LADON messenger code."))
                return
            }
            switch assembler.add(sanitized) {
            case .incomplete(let have, let of):
                parent.onPartProgress?(have, of)
            case .complete(let code):
                finished = true
                parent.scannedText = code
                parent.didScan()
            case .rejected:
                parent.onScanRejected?(LanguageManager.localized("Couldn't read this code — hold steady and try again."))
            }
        }
    }
}

/// Our in-person pairing code, kept valid while a screen shows it (call
/// `keepFresh()` from that screen's `.task`, which cancels on disappear).
/// A code is shown for its lifetime minus `refreshMargin`, so whoever scans it
/// last still has that long to send the first message; returning to the
/// screen reuses a code still inside that window instead of minting another
/// one-time prekey. Used by New Chat and by the in-chat code exchange.
@MainActor
final class InPersonCodeModel: ObservableObject {
    @Published private(set) var parts: [String] = []
    @Published private(set) var error: String?
    private var issuedAt: Date?
    static let refreshMargin: TimeInterval = 2 * 60

    func keepFresh() async {
        let showFor = PrekeyStoreV2.inPersonLifetime - Self.refreshMargin
        while !Task.isCancelled {
            if let issued = issuedAt, !parts.isEmpty {
                let remaining = issued.addingTimeInterval(showFor).timeIntervalSinceNow
                if remaining > 0 {
                    try? await Task.sleep(for: .seconds(remaining))
                    continue
                }
            }
            let result = await Task.detached(priority: .userInitiated) { () -> Result<[String], Error> in
                Result { try PairingCodeV4.qrParts(ofCode: try PairingCodeV4.issue(.inPerson)) }
            }.value
            guard !Task.isCancelled else { return }
            switch result {
            case .success(let newParts):
                parts = newParts
                issuedAt = Date()
                error = nil
            case .failure(let failure):
                parts = []
                issuedAt = nil
                error = String(describing: failure)
                return
            }
        }
    }
}

/// The QR block for our in-person code: progress, error, or the alternating
/// code with its one-line explanation.
// MARK: - Pairing-flow building blocks
// Light (ladon.app, design screen "Show your code"): left-aligned head, green
// and ghost pills, cards — in both modes, on the mode's palette.

/// Screen head: optional badge, optional eyebrow, large title, optional lead.
struct PairingHeader: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    var badge: AnyView? = nil
    var eyebrow: LocalizedStringKey? = nil
    let title: Text
    var titleSize: CGFloat = 28
    var lead: Text? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let badge { badge.padding(.bottom, 6) }
            if let eyebrow { LadonEyebrow(text: eyebrow) }
            title
                .font(.manrope(titleSize, .extrabold, relativeTo: .largeTitle))
                .tracking(LadonTheme.titleTracking(titleSize))
                .foregroundColor(LadonTheme.textPrimary)
                .fixedSize(horizontal: false, vertical: true)
            if let lead {
                lead
                    .font(.manrope(16.5, relativeTo: .body))
                    .foregroundColor(LadonTheme.textSecondary)
                    .lineSpacing(3)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 24)
        .padding(.top, 8)
        .padding(.bottom, 10)
    }
}

/// 64 pt green-tinted circle with a green-ink symbol (design "Safety Number").
struct PairingBadge: View {
    let systemImage: String
    var body: some View {
        Image(systemName: systemImage)
            .font(.system(size: 26, weight: .semibold))
            .foregroundColor(LadonTheme.greenInk)
            .frame(width: 64, height: 64)
            .background(Circle().fill(LadonTheme.brandGreenSoft))
            .accessibilityHidden(true)
    }
}

/// Green pill with a soft green shadow.
struct PrimaryPillBackground: View {
    var body: some View {
        Capsule()
            .fill(LadonTheme.brandGreen)
            .shadow(color: LadonTheme.brandGreen.opacity(0.45), radius: 15, y: 10)
    }
}

/// Ghost pill: translucent card fill with a 14 % hairline.
struct GhostPillBackground: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    var body: some View {
        Capsule()
            .fill(LadonTheme.cardBackground.opacity(0.6))
            .overlay(Capsule().strokeBorder(LadonTheme.onSurface(0.14), lineWidth: 1))
    }
}

/// Primary action: design pill, Manrope 15.2 bold, ink text.
struct PairingPrimaryButton: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    let title: LocalizedStringKey
    let systemImage: String
    var isBusy = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Group {
                if isBusy {
                    ProgressView().tint(LadonTheme.onGreen)
                } else {
                    Label(title, systemImage: systemImage)
                }
            }
            .font(.manrope(15.2, .bold, relativeTo: .headline))
            .foregroundColor(LadonTheme.onGreen)
            .frame(maxWidth: .infinity)
            .padding(14)
            .background(PrimaryPillBackground())
        }
        .buttonStyle(.plain)
    }
}

/// Secondary action label (for a Button or a NavigationLink): design ghost
/// pill, Manrope 15.2 bold.
struct PairingGhostLabel: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    let title: LocalizedStringKey
    let systemImage: String
    var isBusy = false

    var body: some View {
        Group {
            if isBusy {
                ProgressView().tint(LadonTheme.greenDeep)
            } else {
                Label(title, systemImage: systemImage)
            }
        }
            .font(.manrope(15.2, .bold, relativeTo: .subheadline))
            .foregroundColor(LadonTheme.textPrimary)
            .frame(maxWidth: .infinity)
            .padding(13)
            .background(GhostPillBackground())
    }
}

/// A content card: 24 pt ladon.app card.
struct PairingCard<Content: View>: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 11) { content() }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background { LadonCardBackground() }
    }
}

/// The scanned contact's fingerprint (first 16 hex digits of its id).
struct PairingFingerprint: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    let text: String

    var body: some View {
        Text(text)
            .font(.jbMono(15, .medium, relativeTo: .body))
            .tracking(0.9)
            .foregroundColor(LadonTheme.textPrimary)
            .padding(16)
            .frame(maxWidth: .infinity)
            .background { LadonCardBackground() }
            .privacySensitive()
            .padding(.horizontal)
    }
}

/// "Name this contact" field: card field, 16 pt corners, 14 % hairline.
struct PairingNameField: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @Binding var text: String
    var showsLabel = true

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if showsLabel {
                Text("Name this contact")
                    .font(.manrope(14, .semibold, relativeTo: .subheadline))
                    .foregroundColor(LadonTheme.textSecondary)
            }
            TextField("Contact name", text: $text)
                .autocorrectionDisabled(true)
                .textContentType(.none)
                .font(.manrope(16, relativeTo: .body))
                .padding(.vertical, 14)
                .padding(.horizontal, 16)
                .background {
                    RoundedRectangle(cornerRadius: 16, style: .continuous)
                        .fill(LadonTheme.cardBackground)
                        .overlay(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .strokeBorder(LadonTheme.onSurface(0.14), lineWidth: 1)
                        )
                }
        }
        .padding(.horizontal)
    }
}

struct InPersonCodeCard: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @ObservedObject var model: InPersonCodeModel

    var body: some View {
        if let err = model.error {
            VStack(spacing: 6) {
                Image(systemName: "xmark.octagon").font(.system(size: 40)).foregroundColor(.red)
                Text("Couldn't load your code").font(.subheadline).foregroundColor(LadonTheme.textPrimary)
                Text(err).font(.caption2).foregroundColor(LadonTheme.textSecondary)
                    .multilineTextAlignment(.center).padding(.horizontal)
            }.padding(.vertical, 24)
        } else if model.parts.isEmpty {
            VStack(spacing: 8) {
                ProgressView()
                Text("Generating Post-Quantum code…")
                    .font(.caption).foregroundColor(LadonTheme.textSecondary)
            }.padding(40)
        } else {
            AlternatingQRView(parts: model.parts)
                .frame(width: 230, height: 230)
                .padding(16)
                // White in both modes: the QR code needs a light quiet zone.
                .background(Color.white)
                .cornerRadius(24)
                // ladon.app: card, hairline, soft shadow.
                .overlay(
                    RoundedRectangle(cornerRadius: 24, style: .continuous)
                        .strokeBorder(LadonTheme.glassStroke, lineWidth: 1)
                )
                .shadow(color: LadonTheme.shade(0.12), radius: 30, y: 18)
                .padding(.horizontal)
                .privacySensitive()
            Text("Works once. A fresh code appears every 10 minutes.")
                .font(.manrope(13, relativeTo: .caption))
                .foregroundColor(LadonTheme.inkMuted)
                .multilineTextAlignment(.center)
                .padding(.horizontal)
        }
    }
}

/// "Show my code" on its own, for the in-chat code exchange.
struct ShowMyCodeSheet: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model = InPersonCodeModel()

    var body: some View {
        NavigationStack {
            ZStack {
                MeshBackground()
                ScrollView {
                    VStack(spacing: 16) {
                        PairingHeader(eyebrow: "Your Code", title: Text("Now show your code"),
                                      lead: Text("Let them scan this with their camera so they can add you back."))
                        InPersonCodeCard(model: model)
                        Spacer()
                    }
                }
            }
            .navigationTitle("Show your code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(.hidden, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .tint(LadonTheme.greenDeep)
            .task { await model.keepFresh() }
        }
    }
}

/// Shows the parts of a pairing code one after another, half a second each, so
/// a scanner can collect them. The images are rendered once per code (off the
/// main thread); the timeline only switches which one is visible. While the
/// code is on screen and the app is active, the screen runs at full brightness
/// so the camera reads it at a distance; the user's level comes back after.
struct AlternatingQRView: View {
    let parts: [String]
    @Environment(\.scenePhase) private var scenePhase
    @State private var images: [UIImage] = []
    @State private var savedBrightness: CGFloat?
    private static let interval: TimeInterval = 0.5

    var body: some View {
        Group {
            if images.count == parts.count, !images.isEmpty {
                TimelineView(.periodic(from: .now, by: Self.interval)) { context in
                    let shown = Int(context.date.timeIntervalSinceReferenceDate / Self.interval) % images.count
                    VStack(spacing: 8) {
                        Image(uiImage: images[shown])
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                        HStack(spacing: 6) {
                            ForEach(images.indices, id: \.self) { i in
                                Circle()
                                    .fill(i == shown ? Color.black : Color.black.opacity(0.2))
                                    .frame(width: 6, height: 6)
                            }
                        }
                        .accessibilityHidden(true)
                    }
                }
            } else {
                ProgressView()
            }
        }
        .task(id: parts) {
            let source = parts
            let rendered = await Task.detached(priority: .userInitiated) {
                source.compactMap { QRCodeImage.render($0) }
            }.value
            images = rendered.count == source.count ? rendered : []
        }
        .onAppear(perform: raiseBrightness)
        .onDisappear(perform: restoreBrightness)
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { raiseBrightness() } else { restoreBrightness() }
        }
    }

    private var screen: UIScreen? {
        UIApplication.shared.connectedScenes.compactMap { ($0 as? UIWindowScene)?.screen }.first
    }

    private func raiseBrightness() {
        guard savedBrightness == nil, let screen else { return }
        savedBrightness = screen.brightness
        screen.brightness = 1
    }

    private func restoreBrightness() {
        guard let saved = savedBrightness, let screen else { return }
        screen.brightness = saved
        savedBrightness = nil
    }
}

/// A text to hand to the system share sheet.
struct ShareTextItem: Identifiable {
    let id = UUID()
    let text: String
}

/// The system share sheet for a text minted on demand (ShareLink needs its
/// item up front, which would mint a one-time code just by showing a screen).
struct ActivityShareSheet: UIViewControllerRepresentable {
    let text: String
    /// Called when the user really sent it, not when they cancelled.
    var onShared: () -> Void = {}
    func makeUIViewController(context: Context) -> UIActivityViewController {
        let vc = UIActivityViewController(activityItems: [text], applicationActivities: nil)
        // P8-AUDIT8-IOS-18: only invite links go through this sheet. "Copy"
        // would put the way to identity key, one-time prekey and delivery key
        // on the general pasteboard with no expiry and onto Universal
        // Clipboard; sending to another app works as before.
        vc.excludedActivityTypes = [.copyToPasteboard]
        vc.completionWithItemsHandler = { _, completed, _, _ in
            if completed { onShared() }
        }
        return vc
    }
    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

// QR Code Generator
struct QRCodeImage: View {
    // Creates the dependency that makes this view repaint when the
    // appearance changes. LadonTheme's colours are static reads, so
    // without it SwiftUI sees no reason to call body again and the view
    // keeps the previous mode's colours. Unused on purpose.
    @Environment(\.colorScheme) private var ladonAppearanceTick
    let data: String

    /// Render a QR code image for `string` (same settings as this view).
    /// Nonisolated and View-free, so it can run off the main thread.
    nonisolated static func render(_ string: String) -> UIImage? {
        renderQRCode(from: string)
    }

    var body: some View {
        if let qrImage = generateQRCode(from: data) {
            Image(uiImage: qrImage)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
        } else {
            VStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle")
                    .font(.system(size: 60))
                    .foregroundColor(.orange)
                Text("QR generation failed")
                    .font(.caption)
                Text("Payload: \(data.count) bytes")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
        }
    }

    private func generateQRCode(from string: String) -> UIImage? {
        renderQRCode(from: string)
    }
}

/// QR image for `string` (byte mode, correction level by size). A free,
/// nonisolated function so it can run off the main thread.
func renderQRCode(from string: String) -> UIImage? {
    guard let data = string.data(using: String.Encoding.utf8) else {
        #if DEBUG
        NSLog("[QR] ❌ string-to-utf8 failed (len=%d)", string.count)
        #endif
        return nil
    }
    #if DEBUG
    NSLog("[QR] generating, payload=%d bytes, prefix=%@", data.count, String(string.prefix(20)))
    #endif
    let filter = CIFilter(name: "CIQRCodeGenerator")
    filter?.setValue(data, forKey: "inputMessage")
    // Pairing-code parts (≤ 1,132 bytes) use "L": the smallest QR code, and
    // enough, since tag and signature reject any misread. A part is version 24
    // (113 modules) at L, version 28 (129 modules) at M — measured with
    // CIQRCodeGenerator on base64url data, 21.12.2026.
    let correctionLevel: String
    if data.count > 1000 {
        correctionLevel = "L"
    } else if data.count > 200 {
        correctionLevel = "M"
    } else {
        correctionLevel = "H"
    }
    filter?.setValue(correctionLevel, forKey: "inputCorrectionLevel")

    guard let outputImage = filter?.outputImage else {
        #if DEBUG
        NSLog("[QR] ❌ filter.outputImage = nil (correction=%@, payload=%d)", correctionLevel, data.count)
        #endif
        return nil
    }
    if outputImage.extent.width <= 0 || outputImage.extent.height <= 0 {
        #if DEBUG
        NSLog("[QR] ❌ outputImage extent zero (correction=%@, payload=%d)", correctionLevel, data.count)
        #endif
        return nil
    }
    // Scale up to ~800 px by a whole number with nearest-neighbour sampling, so
    // every module stays a sharp square of equal size.
    let scale = max(1, (800.0 / outputImage.extent.width).rounded(.down))
    let scaledImage = outputImage.samplingNearest().transformed(by: CGAffineTransform(scaleX: scale, y: scale))
    let context = CIContext()
    if let cgImage = context.createCGImage(scaledImage, from: scaledImage.extent) {
        #if DEBUG
        NSLog("[QR] ✅ generated %.0fx%.0f from %d bytes (correction=%@)",
              scaledImage.extent.width, scaledImage.extent.height, data.count, correctionLevel)
        #endif
        return UIImage(cgImage: cgImage)
    }
    #if DEBUG
    NSLog("[QR] ❌ createCGImage failed")
    #endif
    return nil
}

@MainActor
class ConversationListViewModel: ObservableObject {
    @Published var conversations: [Conversation] = []
    /// P7-IOS-BUG-13: surfaced to UI when the burst rate-limit drops
    /// an incoming first-contact. The ConversationListView observes
    /// this and shows it as the regular error banner.
    @Published var burstWarning: String?
    /// A chat that could not be deleted stays in the list and the user is told.
    @Published var deleteError: String?
    /// #1: single delivery observer (replaces the removed fetch loop's fetchTask).
    private var newMessagesObserver: NSObjectProtocol?
    private var chatActiveObserver: NSObjectProtocol?
    private var chatInactiveObserver: NSObjectProtocol?
    private var isChatActive = false
    private static let conversationsKey = "saved_conversations"
    
    // FIX VM-6: Rate limiting for auto-created conversations
    private var autoCreatedCount = 0
    private var autoCreateWindowStart = Date()
    // FIX M-32: Reduced from 10 to 5 per window to limit DoS via mass identity spam
    // FIX L-03 AUDIT-MAR-2026: Further reduced from 5 to 2 — receiving >2 new contacts/min is unrealistic
    // P7-IOS-BUG-13: was 2/min, which silently dropped legitimate
    // 3rd-incoming-contact bursts. Each incoming first-contact already
    // requires a valid recipient-targeted token signed by the sender's
    // bundle, so the cryptographic cost of spam is high. 10/min is well
    // above realistic legitimate bursts but still bounds a runaway
    // attacker (who'd need a fresh signing-key per attempt anyway).
    private static let maxAutoCreatePerWindow = 10
    private static let autoCreateWindowSeconds: TimeInterval = 60

    /// The list has been read from the database. Before that a sender missing
    /// from it says nothing: a known contact would become "Unverified contact"
    /// and that name would replace the real one. Messages wait in the store;
    /// `loadConversations` picks them up.
    private var hasLoaded = false
    private var unlockObserver: NSObjectProtocol?
    private var contactRenamedObserver: NSObjectProtocol?
    private var timerChangedObserver: NSObjectProtocol?

    init() {
        // All observers register with `queue: .main`, so they run on the
        // main thread at runtime. `MainActor.assumeIsolated` asserts that
        // and lets the closure body touch main-actor-isolated state without
        // strict-concurrency Sendable-closure warnings.
        chatActiveObserver = NotificationCenter.default.addObserver(
            forName: .chatViewActive,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.isChatActive = true
            }
        }

        chatInactiveObserver = NotificationCenter.default.addObserver(
            forName: .chatViewInactive,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.isChatActive = false
            }
        }

        // #1: single delivery entry point — react to messages delivered by the
        // V2 receive loop / push / auth one-shot (replaces the removed poll
        // loop). The store write already happened before this fires.
        newMessagesObserver = NotificationCenter.default.addObserver(
            forName: NSNotification.Name("NewMessagesReceived"),
            object: nil,
            queue: .main
        ) { [weak self] notification in
            MainActor.assumeIsolated {
                guard let self = self,
                      let messages = notification.userInfo?["messages"] as? [Message] else { return }
                self.handleDeliveredMessages(messages)
            }
        }

        unlockObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.protectedDataDidBecomeAvailableNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, !self.hasLoaded else { return }
                Task { await self.loadConversations() }
            }
        }

        contactRenamedObserver = NotificationCenter.default.addObserver(
            forName: .contactRenamed,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            MainActor.assumeIsolated {
                guard let self = self,
                      let info = notification.userInfo,
                      let conversationID = info["conversationID"] as? String,
                      let newName = info["newName"] as? String else { return }
                if let idx = self.conversations.firstIndex(where: { $0.id == conversationID }) {
                    self.conversations[idx].contactName = newName
                }
            }
        }

        // A chat's disappearing timer changed, by us or the contact (already stored).
        timerChangedObserver = NotificationCenter.default.addObserver(
            forName: .disappearingTimerChanged,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            MainActor.assumeIsolated {
                guard let self = self,
                      let info = notification.userInfo,
                      let recipientID = info["recipientID"] as? String,
                      let seconds = info["timer"] as? Int,
                      let timer = DisappearingTimer(rawValue: seconds) else { return }
                if let idx = self.conversations.firstIndex(where: { $0.recipientID == recipientID }) {
                    self.conversations[idx].disappearingTimer = timer
                }
            }
        }

        // FIX AUDIT-R18-F4: Observe emergencyMemoryWipe to clear social graph from RAM.
        // Without this, conversations (recipientIDs, contactNames) survive panic wipe.
        NotificationCenter.default.addObserver(
            forName: .emergencyMemoryWipe,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                // FIX M-02 AUDIT-MAR-2026: Overwrite contactNames before removeAll()
                // to eliminate social graph heap residue. Swift Small String Optimization
                // stores strings ≤15 UTF-8 bytes inline — overwriting zeros the actual memory.
                // Note: recipientID is a let constant (immutable) — it's a SHA256 hash,
                // not social-graph metadata, so skipping it is acceptable.
                guard let self = self else { return }
                for i in self.conversations.indices {
                    let len = self.conversations[i].contactName.count
                    self.conversations[i].contactName = String(repeating: "\0", count: max(len, 1))
                }
                self.conversations.removeAll()
            }
        }
    }
    
    func loadConversations() async {
        // FIX #2: Load conversations from encrypted SQLite database
        if UIApplication.shared.isProtectedDataAvailable { EncryptedDatabase.shared.openIfClosed() }
        do {
            let loaded = try EncryptedDatabase.shared.loadConversations()
            // Merge: keep any in-memory conversations not yet in DB
            var merged = loaded
            for existing in conversations {
                if !merged.contains(where: { $0.id == existing.id }) {
                    merged.append(existing)
                    // Try to persist the missing conversation
                    do {
                        try EncryptedDatabase.shared.storeConversation(existing)
                    } catch {
                        #if DEBUG
                        SecureLogger.debug("[ConversationListVM] ❌ Failed to persist merge: \(error)")
                        #endif
                    }
                }
            }
            conversations = merged
            hasLoaded = true
            #if DEBUG
            SecureLogger.debug("[ConversationListVM] ✅ Loaded \(merged.count) conversations (DB: \(loaded.count))")
            #endif
        } catch {
            #if DEBUG
            print("[ConversationListVM] ❌ DB load failed: \(error)")
            #endif
            // Fallback: try loading from legacy SecureUserDefaults (migration path)
            do {
                if let data = try SecureUserDefaults.shared.data(forKey: Self.conversationsKey) {
                    let legacyConversations = try JSONDecoder().decode([Conversation].self, from: data)
                    conversations = legacyConversations
                    // Migrate each conversation to encrypted DB
                    for convo in legacyConversations {
                        do {
                            try EncryptedDatabase.shared.storeConversation(convo)
                        } catch {
                            #if DEBUG
                            SecureLogger.debug("[ConversationListVM] ❌ Migration store failed: \(error)")
                            #endif
                        }
                    }
                    // Remove legacy storage after successful migration
                    SecureUserDefaults.shared.remove(forKey: Self.conversationsKey)
                    UserDefaults.standard.removeObject(forKey: Self.conversationsKey)
                    #if DEBUG
                    print("[ConversationListVM] ✅ Migrated \(legacyConversations.count) conversations to encrypted DB")
                    #endif
                }
            } catch {
                #if DEBUG
                print("[ConversationListVM] ❌ Legacy migration failed: \(error)")
                #endif
                // FIX H-12: REMOVED plaintext UserDefaults fallback.
                // Loading unencrypted conversations defeats the purpose of EncryptedDatabase.
                // If both encrypted DB and SecureUserDefaults fail, conversations are lost
                // (security over availability — prevents forensic social graph extraction).
            }
        }

        // #1: derive any conversation rows still missing from the store
        // (self-heals a NewMessagesReceived notification missed before this
        // view model registered its observer — e.g. an auth/push one-shot at
        // launch). Idempotent.
        reconcileConversationsFromStore()
    }

    /// Deleting a chat also deletes what would let it be continued: the
    /// session keys, the stored contact identity and any unused code of that
    /// contact — unless another chat still belongs to the same contact.
    /// Failures are logged (no ids); the chat itself is already gone.
    private func forgetContactKeysIfUnused(_ recipientIds: [String]) {
        for rid in Set(recipientIds) where !rid.isEmpty && !conversations.contains(where: { $0.recipientID == rid }) {
            CallManager.shared.contactGone(rid, chatStays: false)
            // Each part on its own, so one failure does not leave the others.
            do { try V2RatchetPayload.deleteSession(peerId: rid) }
            catch { SecureLogger.error("[ConversationListVM] session not removed: \(error)") }
            do { try PeerStoreV2.delete(forContactId: rid) }
            catch { SecureLogger.error("[ConversationListVM] contact identity not removed: \(error)") }
            do { try PrekeyStoreV2.forgetPeer(forPeer: rid) }
            catch { SecureLogger.error("[ConversationListVM] contact code not removed: \(error)") }
            // The contact's delivery key: with it gone, nothing more can be
            // sent to that contact until a fresh code is exchanged.
            if rid.count == LadonV2.recipientIdLen * 2, let bytes = Data(hexString: rid) {
                do { try DeliveryKeyStoreV2.deletePeerKey(RecipientIdV2(bytes: bytes)) }
                catch { SecureLogger.error("[ConversationListVM] contact delivery key not removed: \(error)") }
            }
        }
        // The list of verified contacts must not keep a deleted one.
        CallManager.shared.unlocked()
    }

    func addConversation(_ conversation: Conversation) {
        // Add new conversation to the list
        if !conversations.contains(where: { $0.id == conversation.id }) {
            conversations.append(conversation)
            // FIX #2: Store in encrypted SQLite DB
            do {
                try EncryptedDatabase.shared.storeConversation(conversation)
                #if DEBUG
                SecureLogger.debug("[ConversationListVM] ✅ Conversation stored in DB: \(conversation.id.prefix(16))")
                #endif
            } catch {
                #if DEBUG
                SecureLogger.debug("[ConversationListVM] ❌ Failed to store conversation in DB: \(error)")
                #endif
                // Conversation is still in memory, will be persisted on next saveConversations() call
            }
        }
    }
    
    func renameConversation(id: String, to name: String) {
        guard let idx = conversations.firstIndex(where: { $0.id == id }) else { return }
        conversations[idx].contactName = name
        do {
            try EncryptedDatabase.shared.storeConversation(conversations[idx])
        } catch {
            #if DEBUG
            SecureLogger.debug("[ConversationListVM] ❌ Failed to store renamed conversation: \(error)")
            #endif
        }
    }

    func deleteConversation(_ conversation: Conversation) {
        // Don't silently swallow deletion errors — the user must know if data
        // persists: a chat the database still holds stays in the list.
        do {
            try EncryptedDatabase.shared.deleteConversation(id: conversation.id)
            conversations.removeAll { $0.id == conversation.id }
            // Keys go only once the chat is really gone from the database —
            // otherwise the next launch would show a chat without keys.
            forgetContactKeysIfUnused([conversation.recipientID])
        } catch {
            SecureLogger.error("[ConversationListVM] deleting a chat failed: \(error)")
            deleteError = LanguageManager.localized("The chat could not be deleted. Please try again.")
        }
        // FIX HIGH-07: Clear decrypted messages from RAM — prevents forensic recovery
        // of plaintext after conversation deletion. Uses secure memset_s wiping.
        Task { @MainActor in
            InMemoryMessageStore.shared.clear(conversationID: conversation.id)
            // Also clear by recipientID in case messages are keyed differently
            InMemoryMessageStore.shared.clear(conversationID: conversation.recipientID)
        }
    }

    func deleteAllConversations() {
        // Delete all conversations
        let removed = conversations.map { $0.recipientID }
        // Don't silently swallow wipe errors — critical for security: the list
        // empties only once the database really did.
        do {
            try EncryptedDatabase.shared.deleteAllConversations()
            conversations = []
            forgetContactKeysIfUnused(removed)   // only once the chats are really gone
        } catch {
            SecureLogger.error("[ConversationListVM] deleting all chats failed: \(error)")
            deleteError = LanguageManager.localized("The chats could not be deleted. Please try again.")
        }
        // FIX HIGH-07: Securely wipe ALL decrypted messages from RAM
        Task { @MainActor in
            InMemoryMessageStore.shared.clearAll()
        }
    }
    
    private func saveConversations() {
        // FIX #2: Save each conversation individually to encrypted SQLite DB
        for conversation in conversations {
            do {
                try EncryptedDatabase.shared.storeConversation(conversation)
            } catch {
                #if DEBUG
                SecureLogger.debug("[ConversationListVM] ❌ Failed to save conversation: \(error)")
                #endif
            }
        }
    }

    // MARK: - #1 Receive delivery (replaces the removed poll loop)

    /// React to a delivered batch — posted by the single V2 receive loop, the
    /// push handler, or the auth one-shot. Each writes to the store BEFORE
    /// posting, so the messages are already durable when this fires.
    func handleDeliveredMessages(_ messages: [Message]) {
        ingest(messages: messages)

        // FIX PUSH-13: foreground local notification for incoming messages
        // while the user is on the conversation list (not inside a ChatView).
        // Remote APNs alerts are suppressed in willPresent, so this is the ONLY
        // foreground notification path for the list screen.
        let incomingCount = messages.filter { !$0.isOutgoing && !CallNote.isNote($0.contentString) }.count
        // Gate: only while the app is in the FOREGROUND and no ChatView is open.
        // The old poll loop was foreground-only (Tasks suspend in background),
        // so it never needed an explicit check. Now NewMessagesReceived can also
        // be posted from the BACKGROUND push path — without this guard we'd fire
        // a duplicate on top of SilentPushHandler's own background fallback (and
        // the server APNs alert). SilentPushHandler owns the background case.
        guard incomingCount > 0,
              !isChatActive,
              UIApplication.shared.applicationState == .active else { return }
        let content = UNMutableNotificationContent()
        // FIX NOTIF-01 / M-10: no title (keeps the app name out of the iOS
        // notification database), one constant body regardless of count — the
        // same key as the server's alert push, localised on the device.
        content.body = NSString.localizedUserNotificationString(forKey: "PUSH_NEW_ENCRYPTED_MESSAGE", arguments: nil)
        content.sound = .default
        content.badge = NSNumber(value: incomingCount)
        content.threadIdentifier = "m"
        let request = UNNotificationRequest(
            identifier: "m-\(UUID().uuidString)",
            content: content,
            trigger: nil  // nil trigger = shown immediately
        )
        UNUserNotificationCenter.current().add(request)
    }

    /// #1: Derive conversation rows from the message store. Self-heals a
    /// NewMessagesReceived notification missed before this view model
    /// registered its observer (e.g. an auth/push one-shot at launch).
    /// Idempotent — safe to call on every list appearance.
    private func reconcileConversationsFromStore() {
        ingest(messages: InMemoryMessageStore.shared.allMessagesSnapshot())
    }

    /// #1: Idempotently fold messages into the conversation list — auto-create
    /// rows for unknown senders (burst-limited), refresh relayRecipientID, and
    /// keep `lastMessage` pointing at the newest message. Accepts either a
    /// single delivered batch (hot path) or the whole store snapshot
    /// (reconcile). Persists once at the end.
    private func ingest(messages: [Message]) {
        guard !messages.isEmpty, hasLoaded else { return }
        var didChangeExisting = false

        for message in messages {
            let candidateIDs = Set([message.conversationID, message.senderStableID, message.senderCurrentID].compactMap { $0 })

            if let existingIndex = conversations.firstIndex(where: { convo in
                candidateIDs.contains(convo.id)
                || candidateIDs.contains(convo.recipientID)
                || (convo.relayRecipientID.map { candidateIDs.contains($0) } ?? false)
            }) {
                // M6 FIX: only update relayRecipientID for decrypted messages.
                if let senderCurrentID = message.senderCurrentID,
                   conversations[existingIndex].relayRecipientID != senderCurrentID {
                    conversations[existingIndex].relayRecipientID = senderCurrentID
                    didChangeExisting = true
                }
                // #1: newest-wins. Reconcile may visit messages out of order,
                // so only advance lastMessage when this one is at least as new.
                let isNewer = conversations[existingIndex].lastMessage
                    .map { message.timestamp >= $0.timestamp } ?? true
                if isNewer {
                    // H3 FIX: store lastMessage WITHOUT content (forensic
                    // hygiene); ConversationRow shows only a generic preview.
                    var sanitized = message
                    sanitized.content = Data()
                    conversations[existingIndex].lastMessage = sanitized
                    didChangeExisting = true
                }
                continue
            }

            // Auto-create a conversation for an unknown incoming sender.
            // FIX M-22: require a valid sender identity.
            let recipientID = message.senderStableID ?? message.conversationID
            let conversationID = message.senderStableID ?? message.conversationID
            guard !recipientID.isEmpty else {
                #if DEBUG
                print("[ConversationList] ⚠️ Skipping message with empty sender ID")
                #endif
                continue
            }

            // FIX VM-6: rate-limit auto-created conversations.
            let now = Date()
            if now.timeIntervalSince(autoCreateWindowStart) > Self.autoCreateWindowSeconds {
                autoCreatedCount = 0
                autoCreateWindowStart = now
            }
            guard autoCreatedCount < Self.maxAutoCreatePerWindow else {
                #if DEBUG
                print("[ConversationList] ⚠️ Rate limit: too many auto-created conversations, skipping")
                #endif
                // P7-IOS-BUG-13: surface the drop (ratchet already advanced).
                if burstWarning == nil {
                    burstWarning = "Burst rate-limit hit (>\(Self.maxAutoCreatePerWindow) new contacts/\(Int(Self.autoCreateWindowSeconds))s). Some incoming messages were not auto-created."
                }
                continue
            }
            autoCreatedCount += 1

            // FIX H3 + HIGH-168: empty recipientPublicKey until key exchange;
            // lastMessage stored without content.
            var sanitized = message
            sanitized.content = Data()
            let newConversation = Conversation(
                id: conversationID,
                recipientID: recipientID,
                recipientPublicKey: Data(),
                contactName: String(localized: "Unverified contact"),
                lastMessage: sanitized,
                relayRecipientID: message.senderCurrentID
            )
            addConversation(newConversation)  // persists itself
        }

        if didChangeExisting {
            saveConversations()
        }
    }

    deinit {
        if let observer = newMessagesObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        if let observer = chatActiveObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        if let observer = chatInactiveObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        // FIX VW-2: Remove contactRenamedObserver to prevent memory leak
        if let observer = contactRenamedObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        if let observer = timerChangedObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        if let observer = unlockObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }
}

extension Notification.Name {
    static let chatViewActive = Notification.Name("ChatViewActive")
    static let chatViewInactive = Notification.Name("ChatViewInactive")
    static let identityKeyChanged = Notification.Name("IdentityKeyChanged")
    static let messageDelivered = Notification.Name("MessageDelivered")
    static let contactRenamed = Notification.Name("ContactRenamed")
    /// A chat's disappearing timer changed: by us (ChatView) or by the contact
    /// (TIMER control message). Already stored.
    /// userInfo: "recipientID" (String), "timer" (Int seconds).
    static let disappearingTimerChanged = Notification.Name("DisappearingTimerChanged")
}

#Preview {
    ConversationListView()
}
