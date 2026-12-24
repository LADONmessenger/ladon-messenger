//
//  CallView.swift
//  Ladon — the call screen, in a window of its own above the app and its lock.
//

import SwiftUI
import UIKit

struct CallView: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @ObservedObject private var calls = CallManager.shared
    /// The app is locked: the call stays usable, but names nobody.
    let isAppLocked: Bool
    @State private var isCaptured = false
    /// A recorded or mirrored screen gets the same nameless view.
    private var isLocked: Bool { isAppLocked || isCaptured }
    @State private var showSafetyNumber = false

    var body: some View {
        if let call = calls.current {
            NavigationStack {
                ZStack {
                    MeshBackground()
                    VStack(spacing: 0) {
                        Spacer().frame(height: 52)
                        portrait(call)
                        title(call).padding(.top, 22)
                        if !call.verified { notVerified.padding(.top, 10) }
                        stateLine(call).padding(.top, 14)
                        Spacer(minLength: 24)
                        facts(call)
                        buttons(call).padding(.top, 20)
                    }
                    .padding(.horizontal, 14)
                    .padding(.bottom, 14)
                    ChatHeaderPillBackdrop()
                }
                .navigationBarTitleDisplayMode(.inline)
                .toolbarBackground(.hidden, for: .navigationBar)
                .toolbar { header(call) }
            }
            .sheet(isPresented: $showSafetyNumber) {
                NavigationStack { SafetyNumbersView(conversation: call.conversation) }
            }
            .onAppear { isCaptured = UIScreen.main.isCaptured }
            .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
                isCaptured = UIScreen.main.isCaptured
            }
            .onChange(of: isLocked) { _, locked in if locked { showSafetyNumber = false } }
        }
    }

    /// The line stands and both can speak.
    private func isStanding(_ call: CallManager.Current) -> Bool { call.phase == .talking && !call.interrupted }

    // MARK: Header

    @ToolbarContentBuilder private func header(_ call: CallManager.Current) -> some ToolbarContent {
        ToolbarItem(placement: .topBarLeading) {
            Button { calls.isMinimized = true } label: {
                Image(systemName: "chevron.down")
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundColor(LadonTheme.textPrimary)
                    .modifier(HeaderCircle())
            }
            .buttonStyle(.plain)
            .opacity(canMinimize(call) ? 1 : 0)
            .disabled(!canMinimize(call))
            .accessibilityLabel("Back to the chat")
        }
        .sharedBackgroundVisibility(.hidden)
        ToolbarItem(placement: .principal) {
            VStack(alignment: .leading, spacing: 1) {
                Text("Call")
                    .font(.manrope(16, .bold, relativeTo: .headline))
                    .foregroundColor(LadonTheme.textPrimary)
                HStack(spacing: 5) {
                    Circle().fill(isStanding(call) ? LadonTheme.brandGreen : LadonTheme.pending).frame(width: 5, height: 5)
                    (isStanding(call) ? Text("Encrypted · via Tor") : Text("Encrypted · connecting"))
                        .font(.jbMono(10, relativeTo: .caption2))
                        .tracking(1)
                        .textCase(.uppercase)
                }
                .foregroundColor(isStanding(call) ? LadonTheme.greenInk : LadonTheme.pending)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        ToolbarItem(placement: .topBarTrailing) {
            Image("LadonLogo")
                .resizable()
                .renderingMode(.template)
                .scaledToFit()
                .frame(width: 22, height: 22)
                .foregroundColor(LadonTheme.greenInk)
                .modifier(HeaderCircle())
                .accessibilityHidden(true)
        }
        .sharedBackgroundVisibility(.hidden)
    }

    private func canMinimize(_ call: CallManager.Current) -> Bool { !isLocked && call.phase != .incoming }

    // MARK: Who and what

    private func portrait(_ call: CallManager.Current) -> some View {
        Group {
            if isLocked {
                Image("LadonLogo").resizable().renderingMode(.template).scaledToFit().frame(width: 46, height: 46)
                    .foregroundColor(LadonTheme.greenInk)
            } else {
                Text(String(call.conversation.contactName.prefix(1)).uppercased())
                    .font(.manrope(42, .bold))
                    .foregroundColor(LadonTheme.textSecondary)
            }
        }
        .frame(width: 112, height: 112)
        .background(Circle().fill(LadonTheme.paper2))
        .overlay(Circle().strokeBorder(LadonTheme.onSurface(0.08), lineWidth: 1))
        .accessibilityHidden(true)
    }

    private func title(_ call: CallManager.Current) -> some View {
        (isLocked ? Text("LADON messenger Call") : Text(verbatim: call.conversation.contactName))
            .font(.manrope(34, .extrabold, relativeTo: .largeTitle))
            .tracking(LadonTheme.titleTracking(34))
            .foregroundColor(LadonTheme.textPrimary)
            .multilineTextAlignment(.center)
            .lineLimit(2)
            .minimumScaleFactor(0.6)
    }

    private var notVerified: some View {
        HStack(spacing: 7) {
            Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 13, weight: .semibold))
            Text("Not verified contact").font(.manrope(15, .bold, relativeTo: .subheadline))
        }
        .foregroundColor(LadonTheme.coralInk)
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(Capsule().fill(LadonTheme.coral.opacity(0.14)))
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private func stateLine(_ call: CallManager.Current) -> some View {
        switch call.phase {
        case .calling: LadonTagPill(text: "Calling", dot: true, active: false)
        case .ringing: LadonTagPill(text: "Ringing", dot: true)
        case .incoming: LadonTagPill(text: "Incoming call", dot: true)
        case .connecting:
            VStack(spacing: 12) {
                LadonTagPill(text: "Building the line", dot: true, active: false)
                Text("This takes a few seconds. You will hear a tone as soon as you can talk.")
                    .font(.manrope(15.5, relativeTo: .body))
                    .foregroundColor(LadonTheme.textSecondary)
                    .lineSpacing(3)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 28)
            }
        case .talking:
            VStack(spacing: 12) {
                CallClock(since: call.connectedAt).font(.jbMono(22, .medium, relativeTo: .title2))
                    .foregroundColor(LadonTheme.textPrimary)
                if call.interrupted { LadonTagPill(text: "Reconnecting", dot: true, active: false) }
            }
        }
    }

    /// Only what is true right now. The safety number cannot be opened while
    /// the app is locked, so the line for it stays away then.
    @ViewBuilder private func facts(_ call: CallManager.Current) -> some View {
        if isStanding(call) || call.verified || !isLocked {
            GlassSection {
                if isStanding(call) {
                    fact("End-to-end encrypted", "New post-quantum key for this call")
                    CardDivider()
                    fact("Directly through Tor", "No voice server, your IP stays hidden")
                    if call.verified || !isLocked { CardDivider() }
                }
                if call.verified {
                    fact("Contact verified", "You compared the safety number")
                } else if !isLocked {
                    Button { showSafetyNumber = true } label: {
                        HStack(spacing: 12) {
                            labels("Compare safety number", "Only then you know who is speaking", titleColor: LadonTheme.coralInk)
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundColor(LadonTheme.coralInk)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private func fact(_ title: LocalizedStringKey, _ subtitle: LocalizedStringKey) -> some View {
        HStack(spacing: 12) {
            labels(title, subtitle, titleColor: LadonTheme.textPrimary)
            Spacer()
            LadonCheckCircle()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .accessibilityElement(children: .combine)
    }

    private func labels(_ title: LocalizedStringKey, _ subtitle: LocalizedStringKey, titleColor: Color) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.manrope(15.5, .bold, relativeTo: .subheadline)).foregroundColor(titleColor)
            Text(subtitle).font(.caption).foregroundColor(LadonTheme.textSecondary)
        }
    }

    // MARK: Buttons

    @ViewBuilder private func buttons(_ call: CallManager.Current) -> some View {
        VStack(spacing: 12) {
            switch call.phase {
            case .incoming:
                PairingPrimaryButton(title: "Accept", systemImage: "phone") { calls.accept() }
                endButton("Decline")
            case .calling, .ringing:
                endButton("Cancel call")
            case .connecting, .talking:
                HStack(spacing: 12) {
                    toggle("Mute", "mic.slash", isOn: calls.isMuted) { calls.toggleMute() }
                    toggle("Speaker", "speaker.wave.2", isOn: calls.isOnSpeaker) { calls.toggleSpeaker() }
                }
                endButton("End call")
            }
        }
    }

    private func endButton(_ title: LocalizedStringKey) -> some View {
        Button { calls.hangUp() } label: {
            Label(title, systemImage: "phone.down.fill")
                .font(.manrope(15.2, .bold, relativeTo: .headline))
                .foregroundColor(LadonTheme.onGreen)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 16)
                .background(Capsule().fill(LadonTheme.coral))
        }
        .buttonStyle(.plain)
    }

    private func toggle(_ title: LocalizedStringKey, _ icon: String, isOn: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label(title, systemImage: icon)
                .font(.manrope(15, .bold, relativeTo: .headline))
                .foregroundColor(isOn ? LadonTheme.greenDeep : LadonTheme.textPrimary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .background { if isOn { Capsule().fill(LadonTheme.brandGreenSoft) } else { GhostPillBackground() } }
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }
}

/// Running time of the call, mm:ss.
struct CallClock: View {
    let since: Date?
    var body: some View {
        TimelineView(.periodic(from: since ?? .now, by: 1)) { context in
            Text(Duration.seconds(max(0, context.date.timeIntervalSince(since ?? context.date).rounded(.down)))
                .formatted(.time(pattern: .minuteSecond(padMinuteToLength: 2))))
                .tracking(1)
                .monospacedDigit()
        }
    }
}

/// Shown once, before the first call: what a call protects and what it does not.
struct FirstCallView: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @Environment(\.dismiss) private var dismiss
    let contactName: String
    let onCall: () -> Void

    var body: some View {
        ZStack {
            MeshBackground()
            VStack(spacing: 0) {
                ScrollView {
                    VStack(spacing: 14) {
                        PairingHeader(eyebrow: "Before your first call", title: Text("What a call protects"), titleSize: 34,
                                      lead: Text("Your voices are protected like your messages. One thing is different."))
                            .padding(.horizontal, -14)
                        card("lock", "Your voices are encrypted", "We, your provider and Apple cannot listen in.")
                        card("eye.slash", "Your IP stays hidden", "The other person does not see it either.")
                        card("clock", "Time and length can be visible",
                             "Your provider may recognise that you are calling, and for how long.", isWarning: true)
                    }
                    .padding(.horizontal, 14)
                    .padding(.top, 28)
                }
                VStack(spacing: 12) {
                    PairingPrimaryButton(title: "Call \(contactName)", systemImage: "phone") {
                        dismiss()
                        onCall()
                    }
                    Button { dismiss() } label: {
                        Text("Write instead")
                            .font(.manrope(15, .bold, relativeTo: .headline))
                            .foregroundColor(LadonTheme.textPrimary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 14)
                            .background { GhostPillBackground() }
                    }
                    .buttonStyle(.plain)
                }
                .padding(14)
            }
        }
    }

    private func card(_ icon: String, _ title: LocalizedStringKey, _ text: LocalizedStringKey, isWarning: Bool = false) -> some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: icon)
                .font(.system(size: 20, weight: .medium))
                .foregroundColor(isWarning ? LadonTheme.coralInk : LadonTheme.greenInk)
                .frame(width: 48, height: 48)
                .background(RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(isWarning ? LadonTheme.coral.opacity(0.14) : LadonTheme.brandGreenSoft))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.manrope(17, .extrabold, relativeTo: .headline)).tracking(-0.34).foregroundColor(LadonTheme.textPrimary)
                Text(text).font(.manrope(14.5, relativeTo: .subheadline)).foregroundColor(LadonTheme.textSecondary).lineSpacing(2)
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(16)
        .background { LadonCardBackground(cornerRadius: 24) }
        .accessibilityElement(children: .combine)
    }
}

/// Starts a call; before the very first one it shows `FirstCallView`.
struct CallStarter: ViewModifier {
    @Binding var target: Conversation?
    @AppStorage("app.ladon.firstCallNoticeSeen") private var noticeSeen = false
    @State private var asking: Conversation?

    func body(content: Content) -> some View {
        content
            .onChange(of: target) { _, conversation in
                guard let conversation else { return }
                target = nil
                if noticeSeen { start(conversation) } else { asking = conversation }
            }
            .sheet(item: $asking) { conversation in
                FirstCallView(contactName: conversation.contactName) {
                    noticeSeen = true
                    start(conversation)
                }
            }
    }

    private func start(_ conversation: Conversation) {
        Task { await CallManager.shared.call(conversation) }
    }
}

/// The call window: above the app and its lock screen, below the privacy
/// window of the task switcher.
@MainActor
final class CallWindowPresenter {
    static let shared = CallWindowPresenter()
    private var window: UIWindow?

    func show<V: View>(_ view: V) {
        if let host = window?.rootViewController as? UIHostingController<AnyView> {
            host.rootView = AnyView(view)
            return
        }
        guard let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene else { return }
        // An open keyboard stays above every window and would cover the call's buttons.
        scene.windows.forEach { $0.endEditing(true) }
        let w = UIWindow(windowScene: scene)
        w.rootViewController = UIHostingController(rootView: AnyView(view))
        w.windowLevel = .alert + 0.5
        w.isHidden = false
        window = w
        AppDelegate.protectFromScreenshots(w)
    }

    func hide() {
        window?.isHidden = true
        window = nil
    }
}
