//
//  DemoChatView.swift
//  Ladon — the demo chat: everything a chat can do, tried alone on one iPhone.
//
//  Nothing here touches keys, the message store or the network. The demo is a
//  contact of its own type, so it can never be mistaken for, or sent to, a
//  real one, and every screen says that it is a demo.
//

import AVFoundation
import PhotosUI
import SwiftUI
import UIKit

/// Navigation value of the demo chat.
struct DemoChatRoute: Hashable {}

/// The demo chat's messages, in memory only.
@MainActor
final class DemoChat: ObservableObject {
    static let shared = DemoChat()

    @Published private(set) var messages: [Message] = []
    @Published private(set) var images: [String: UIImage] = [:]
    @Published var timer: DisappearingTimer = .fiveMinutes { didSet { removeExpired() } }
    @Published var isBlocked = false
    @Published var isVerified = false
    private var textReplies = 0

    /// Settings → "Show demo chat"; also "Hide" on the row itself.
    static let hiddenKey = "app.ladon.demoChatHidden"

    private init() {
        // The bubble's countdown ran out: same signal as in a real chat.
        NotificationCenter.default.addObserver(forName: NSNotification.Name("DeleteMessage"), object: nil, queue: .main) { [weak self] note in
            guard let id = note.userInfo?["messageID"] as? String else { return }
            MainActor.assumeIsolated { self?.remove(id) }
        }
        // Like the real chats: nothing stays in memory once the iPhone is
        // locked or everything is wiped. People may try the demo with real photos.
        for name in [UIApplication.protectedDataWillBecomeUnavailableNotification, .emergencyMemoryWipe] {
            NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.clear() }
            }
        }
    }

    /// Greets whenever the chat is opened empty, e.g. after the timer ran out.
    func open() {
        removeExpired()
        guard messages.isEmpty else { return }
        textReplies = 0
        add("Hi! I'm the demo. Try anything here, it all stays on your iPhone.")
        add("Write to me, send a photo, or tap the phone at the top for a demo call.")
    }

    func send(_ text: String) {
        messages.append(Message(id: UUID().uuidString, content: text, timestamp: Date(), isOutgoing: true,
                                conversationID: "demo", deliveryStatus: .delivered))
        let replies = ["Got it. In a real chat, only you and your contact could read that.",
                       "See the timer next to this message? When it runs out, the message is gone.",
                       "Tap the logo at the top: there you compare the safety number with a real contact.",
                       "Ready for a real chat? Go back and tap + to add someone."]
        reply(replies[min(textReplies, replies.count - 1)])
        textReplies += 1
    }

    func send(_ image: UIImage) {
        let message = Message(id: UUID().uuidString, content: "", timestamp: Date(), isOutgoing: true,
                              conversationID: "demo", deliveryStatus: .delivered)
        images[message.id] = image
        messages.append(message)
        reply("Nice photo. In a real chat it travels encrypted and without its location.")
    }

    private func reply(_ key: String) {
        Task {
            try? await Task.sleep(for: .seconds(1.2))
            guard !isBlocked else { return }
            add(key)
        }
    }

    private func add(_ key: String) {
        messages.append(Message(id: UUID().uuidString, content: LanguageManager.localized(key), timestamp: Date(),
                                isOutgoing: false, conversationID: "demo"))
    }

    /// A bubble only counts down while it is on screen.
    private func removeExpired() {
        let limit = Date().addingTimeInterval(-TimeInterval(timer.rawValue))
        messages.filter { $0.timestamp <= limit }.forEach { remove($0.id) }
    }

    func remove(_ id: String) {
        if let index = messages.firstIndex(where: { $0.id == id }) {
            messages[index].content.securelyWipe()
            messages.remove(at: index)
        }
        images[id] = nil
    }

    func clear() {
        for index in messages.indices { messages[index].content.securelyWipe() }
        messages = []
        images = [:]
    }
}

/// The demo in the chat list: a card of its own below the real chats.
struct DemoChatRow: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick

    var body: some View {
        HStack(spacing: 12) {
            Image("LadonLogo")
                .resizable()
                .renderingMode(.template)
                .scaledToFit()
                .frame(width: 22, height: 22)
                .foregroundColor(LadonTheme.greenInk)
                .frame(width: 46, height: 46)
                .background(Circle().fill(LadonTheme.brandGreenSoft))
            VStack(alignment: .leading, spacing: 2) {
                Text("Demo")
                    .font(.manrope(16, .bold))
                    .foregroundColor(LadonTheme.textPrimary)
                Text("Try chats and calls on your own")
                    .font(.manrope(14, .regular))
                    .foregroundColor(LadonTheme.textSecondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
            Image(systemName: "chevron.right")
                .font(.system(size: 14, weight: .semibold))
                .foregroundColor(Color(.tertiaryLabel))
        }
        .padding(.vertical, 13)
        .accessibilityElement(children: .combine)
    }
}

struct DemoChatView: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @ObservedObject private var demo = DemoChat.shared
    @ObservedObject private var calls = CallManager.shared
    @State private var text = ""
    @State private var showCall = false
    @State private var showSafetyNumber = false
    @State private var photoItem: PhotosPickerItem?
    @State private var microphoneMissing = false
    @State private var showReportNote = false

    var body: some View {
        ZStack {
            MeshBackground()
            VStack(spacing: 0) {
                notice
                messageList
                composer
            }
            ChatHeaderPillBackdrop()
        }
        .navigationTitle("Demo")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar(.hidden, for: .tabBar)
        .toolbarBackground(.hidden, for: .navigationBar)
        .scrollEdgeEffectHidden(true, for: .top)
        .toolbar {
            ToolbarItem(placement: .principal) { title }
            ToolbarItem(placement: .topBarTrailing) { trailingButtons }
                .sharedBackgroundVisibility(.hidden)
        }
        .onAppear { demo.open() }
        .onChange(of: photoItem) { _, item in
            guard let item else { return }
            photoItem = nil
            Task { await send(item) }
        }
        .fullScreenCover(isPresented: $showCall) { DemoCallView() }
        .sheet(isPresented: $showSafetyNumber) { DemoSafetyNumberView() }
        .alert("Microphone", isPresented: $microphoneMissing) {
            Button("Open Settings") {
                if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
            }
            Button("OK", role: .cancel) {}
        } message: {
            Text("Allow the microphone for LADON messenger in Settings to make calls.")
        }
        .alert("Report Contact?", isPresented: $showReportNote) {
            Button("OK", role: .cancel) { demo.isBlocked = true }
        } message: {
            Text("In a real chat, the contact is blocked and an email to info@ladon.app opens. You describe in it what happened. The demo only blocks.")
        }
    }

    private var title: some View {
        Menu {
            if demo.isBlocked {
                Button { demo.isBlocked = false } label: { Label("Unblock", systemImage: "hand.raised.slash") }
            } else {
                Button(role: .destructive) { demo.isBlocked = true } label: { Label("Block", systemImage: "hand.raised") }
            }
            Button(role: .destructive) { showReportNote = true } label: { Label("Report", systemImage: "exclamationmark.bubble") }
        } label: {
          VStack(alignment: .leading, spacing: 1) {
            ContactMenuName(name: "Demo")
            Text("Local · not sent")
                .font(.jbMono(10, relativeTo: .caption2))
                .tracking(1)
                .textCase(.uppercase)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
                .foregroundColor(LadonTheme.textSecondary)
          }
          .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityLabel("Demo")
        .accessibilityHint("Block or report")
    }

    private var trailingButtons: some View {
        HStack(spacing: -14) {
            Button { Task { await startCall() } } label: {
                Image(systemName: "phone")
                    .font(.system(size: 17, weight: .medium))
                    .foregroundColor(LadonTheme.greenInk)
                    .modifier(HeaderCircle())
            }
            .disabled(demo.isBlocked || calls.isInCall)
            .accessibilityLabel("Demo call")
            Menu {
                ForEach(DisappearingTimer.allCases, id: \.self) { timer in
                    Button { demo.timer = timer } label: {
                        HStack {
                            Text(timer.displayName)
                            if demo.timer == timer { Image(systemName: "checkmark") }
                        }
                    }
                }
            } label: {
                Text(demo.timer.shortName)
                    .font(.jbMono(11, .medium, relativeTo: .caption2))
                    .foregroundColor(LadonTheme.coralInk)
                    .modifier(HeaderCircle())
            }
            .accessibilityLabel("Message timer")
            Button { showSafetyNumber = true } label: {
                Image("LadonLogo")
                    .resizable()
                    .renderingMode(.template)
                    .scaledToFit()
                    .frame(width: 22, height: 22)
                    .foregroundColor(LadonTheme.greenInk)
                    .modifier(HeaderCircle())
            }
            .accessibilityLabel("Safety number")
        }
        .offset(x: 10)
    }

    private var notice: some View {
        HStack(spacing: 12) {
            Image(systemName: "iphone")
                .font(.system(size: 14, weight: .semibold))
                .foregroundColor(LadonTheme.greenInk)
                .accessibilityHidden(true)
            Text("This is a demo. It runs only on your iPhone, nothing is sent.")
                .font(.manrope(13.5, relativeTo: .footnote))
                .foregroundColor(LadonTheme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(.vertical, 12)
        .padding(.horizontal, 14)
        .background(RoundedRectangle(cornerRadius: 18, style: .continuous).fill(LadonTheme.paper2))
        .padding(.horizontal, 16)
        .padding(.top, 14)
    }

    private var messageList: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 12) {
                    ForEach(demo.messages) { message in
                        Group {
                            if let image = demo.images[message.id] {
                                DemoPhotoBubble(message: message, image: image, timer: demo.timer)
                            } else {
                                MessageBubble(message: message, disappearingTimer: demo.timer)
                                    .id(demo.timer)
                            }
                        }
                        .id(message.id)
                    }
                }
                .padding()
            }
            .scrollDismissesKeyboard(.interactively)
            .onChange(of: demo.messages.count) { _, _ in
                guard let last = demo.messages.last else { return }
                withAnimation { proxy.scrollTo(last.id, anchor: .bottom) }
            }
        }
    }

    @ViewBuilder private var composer: some View {
        if demo.isBlocked { blockedBar } else { inputBar }
    }

    private var blockedBar: some View {
        VStack(spacing: 10) {
            Button { demo.isBlocked = false } label: {
                Label("Unblock", systemImage: "hand.raised.slash")
                    .font(.subheadline.weight(.semibold))
                    .foregroundColor(LadonTheme.textPrimary)
                    .frame(maxWidth: .infinity)
                    .padding(10)
                    .background(RoundedRectangle(cornerRadius: LadonTheme.cornerRadiusMedium, style: .continuous)
                        .fill(LadonTheme.cardBackgroundSolid))
            }
            .buttonStyle(.plain)
            Text("You blocked this contact. Unblock to send messages.")
                .font(.manrope(13, relativeTo: .caption))
                .foregroundColor(LadonTheme.textSecondary)
                .multilineTextAlignment(.center)
        }
        .padding()
    }

    private var inputBar: some View {
        HStack(spacing: 8) {
            PhotosPicker(selection: $photoItem, matching: .images) {
                Image(systemName: "plus")
                    .font(.system(size: 17, weight: .medium))
                    .foregroundColor(LadonTheme.textSecondary)
                    .frame(width: 38, height: 38)
                    .background(Circle().fill(LadonTheme.background))
                    .contentShape(Rectangle().inset(by: -3))
            }
            .accessibilityLabel("Attach media")
            QuickPathTextField(text: $text, placeholder: LanguageManager.localized("Message"), onCommit: send)
                .frame(height: 36)
                .padding(.horizontal, 2)
            Button(action: send) {
                Image(systemName: "arrow.up")
                    .font(.system(size: 16, weight: .bold))
                    .foregroundColor(LadonTheme.onGreen)
                    .frame(width: 40, height: 40)
                    .background(Circle().fill(LadonTheme.brandGreen.opacity(text.isEmpty ? 0.45 : 1)))
            }
            .disabled(text.isEmpty)
            .accessibilityLabel("Send")
        }
        .padding(6)
        .background {
            ZStack {
                Capsule().stroke(LadonTheme.brandGreen.opacity(0.08), lineWidth: 16)
                Capsule().fill(LadonTheme.cardBackground)
                    .shadow(color: LadonTheme.shade(0.10), radius: 24, y: 16)
                Capsule().strokeBorder(LadonTheme.onSurface(0.14), lineWidth: 1)
            }
        }
        .padding()
    }

    private func send() {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        demo.send(trimmed)
        text = ""
    }

    private func send(_ item: PhotosPickerItem) async {
        guard let data = try? await item.loadTransferable(type: Data.self),
              let image = await UIImage(data: data)?.byPreparingThumbnail(ofSize: CGSize(width: 1200, height: 1200)) else { return }
        demo.send(image)
    }

    private func startCall() async {
        guard await AVAudioApplication.requestRecordPermission() else { return microphoneMissing = true }
        guard !calls.isInCall else { return }
        showCall = true
    }
}

/// A photo sent in the demo; it disappears with the chat's timer.
private struct DemoPhotoBubble: View {
    let message: Message
    let image: UIImage
    let timer: DisappearingTimer

    var body: some View {
        VStack(alignment: .trailing, spacing: 4) {
            Image(uiImage: image)
                .resizable()
                .scaledToFill()
                .frame(width: 220, height: 220)
                .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                .accessibilityLabel("Photo")
            Text(message.timestamp, format: .dateTime.hour().minute())
                .font(.jbMono(10.5, relativeTo: .caption2))
                .foregroundColor(LadonTheme.inkMuted)
                .padding(.horizontal, 6)
        }
        .frame(maxWidth: .infinity, alignment: .trailing)
        .task(id: timer) {
            let left = message.timestamp.addingTimeInterval(TimeInterval(timer.rawValue)).timeIntervalSinceNow
            do { try await Task.sleep(for: .seconds(max(0, left))) } catch { return }
            withAnimation { DemoChat.shared.remove(message.id) }
        }
    }
}

/// Plays the microphone back a moment later. In memory only.
private final class DemoEcho: @unchecked Sendable {
    private let engine = AVAudioEngine()
    private let delay = AVAudioUnitDelay()
    private let mixer = AVAudioMixerNode()
    /// Starting the sound takes a moment, so it never runs on the main thread.
    private let queue = DispatchQueue(label: "app.ladon.demo.echo", qos: .userInitiated)
    private var stopped = false             // queue
    private var observer: NSObjectProtocol? // queue

    /// False if the sound could not be started.
    func start() async -> Bool {
        await withCheckedContinuation { done in
            queue.async {
                do { try self.startEngine(); done.resume(returning: true) } catch { done.resume(returning: false) }
            }
        }
    }

    private struct NoInput: Error {}

    private func startEngine() throws {
        guard !stopped else { throw NoInput() }
        try CallAudio.prepareSession()
        try AVAudioSession.sharedInstance().setActive(true)
        // Echo cancellation keeps the speaker out of the microphone, so the
        // voice comes back once and not in a loop.
        try engine.inputNode.setVoiceProcessingEnabled(true)
        let input = engine.inputNode.outputFormat(forBus: 0)
        guard input.sampleRate > 0, input.channelCount > 0,
              let mono = AVAudioFormat(standardFormatWithSampleRate: input.sampleRate, channels: 1) else { throw NoInput() }
        delay.delayTime = 1.2
        delay.feedback = 0
        delay.wetDryMix = 100
        engine.attach(mixer)
        engine.attach(delay)
        engine.connect(engine.inputNode, to: mixer, format: input)
        engine.connect(mixer, to: delay, format: mono)
        engine.connect(delay, to: engine.mainMixerNode, format: mono)
        // Headphones or echo cancellation: iOS reconfigures the audio, which stops the engine.
        observer = NotificationCenter.default.addObserver(forName: .AVAudioEngineConfigurationChange, object: engine, queue: nil) { [weak self] _ in
            self?.queue.async { self?.restart() }
        }
        try engine.start()
    }

    private func restart() {
        guard !stopped, !engine.isRunning else { return }
        let input = engine.inputNode.outputFormat(forBus: 0)
        // Connecting without an input ends the app; iOS reports again once it is back.
        guard input.sampleRate > 0, input.channelCount > 0 else { return }
        engine.disconnectNodeInput(mixer)
        engine.connect(engine.inputNode, to: mixer, format: input)
        try? engine.start()
    }

    /// `keepSession`: a real call is coming in and iOS already gave it the sound.
    func stop(keepSession: Bool) {
        queue.async {
            self.stopped = true
            if let observer = self.observer { NotificationCenter.default.removeObserver(observer) }
            self.engine.stop()
            if !keepSession { try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation) }
        }
    }

    func setMuted(_ muted: Bool) { queue.async { self.engine.inputNode.isVoiceProcessingInputMuted = muted } }

    func setSpeaker(_ on: Bool) {
        queue.async { try? AVAudioSession.sharedInstance().overrideOutputAudioPort(on ? .speaker : .none) }
    }
}

/// The demo call: the call screen's layout, with facts that are true here.
struct DemoCallView: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @ObservedObject private var calls = CallManager.shared
    @State private var echo = DemoEcho()
    @State private var isMuted = false
    @State private var isOnSpeaker = false
    @State private var start = Date()
    @State private var soundFailed = false

    var body: some View {
        ZStack {
            MeshBackground()
            VStack(spacing: 0) {
                Spacer().frame(height: 64)
                Image("LadonLogo")
                    .resizable()
                    .renderingMode(.template)
                    .scaledToFit()
                    .frame(width: 46, height: 46)
                    .foregroundColor(LadonTheme.greenInk)
                    .frame(width: 112, height: 112)
                    .background(Circle().fill(LadonTheme.brandGreenSoft))
                    .accessibilityHidden(true)
                Text("Demo call")
                    .font(.manrope(34, .extrabold, relativeTo: .largeTitle))
                    .tracking(LadonTheme.titleTracking(34))
                    .foregroundColor(LadonTheme.textPrimary)
                    .padding(.top, 22)
                CallClock(since: start)
                    .font(.jbMono(22, .medium, relativeTo: .title2))
                    .foregroundColor(LadonTheme.textPrimary)
                    .padding(.top, 14)
                (soundFailed ? Text("The microphone could not be started. Please end the demo call and try again.")
                             : Text("Say something. You hear your own voice a moment later."))
                    .font(.manrope(15.5, relativeTo: .body))
                    .foregroundColor(LadonTheme.textSecondary)
                    .lineSpacing(3)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 28)
                    .padding(.top, 14)
                Spacer(minLength: 24)
                GlassSection {
                    fact("Stays on this iPhone", "The demo call connects to nobody")
                    CardDivider()
                    fact("Nothing is recorded", "Your voice is played back once")
                    CardDivider()
                    fact("Real calls go through Tor", "From iPhone to iPhone, new key each time")
                }
                VStack(spacing: 12) {
                    HStack(spacing: 12) {
                        toggle("Mute", "mic.slash", $isMuted)
                        toggle("Speaker", "speaker.wave.2", $isOnSpeaker)
                    }
                    Button { dismiss() } label: {
                        Label("End call", systemImage: "phone.down.fill")
                            .font(.manrope(15.2, .bold, relativeTo: .headline))
                            .foregroundColor(LadonTheme.onGreen)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 16)
                            .background(Capsule().fill(LadonTheme.coral))
                    }
                    .buttonStyle(.plain)
                }
                .padding(.top, 20)
            }
            .padding(.horizontal, 14)
            .padding(.bottom, 14)
        }
        .task { soundFailed = !(await echo.start()) }
        .onDisappear { echo.stop(keepSession: calls.needsTor) }
        .onChange(of: isMuted) { _, muted in echo.setMuted(muted) }
        .onChange(of: isOnSpeaker) { _, on in echo.setSpeaker(on) }
        // The microphone is for real calls only while the app is not in use,
        // and a real call takes the sound over.
        .onChange(of: scenePhase) { _, phase in if phase == .background { dismiss() } }
        .onChange(of: calls.isInCall) { _, inCall in if inCall { dismiss() } }
    }

    private func fact(_ title: LocalizedStringKey, _ subtitle: LocalizedStringKey) -> some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.manrope(15.5, .bold, relativeTo: .subheadline)).foregroundColor(LadonTheme.textPrimary)
                Text(subtitle).font(.caption).foregroundColor(LadonTheme.textSecondary)
            }
            Spacer()
            LadonCheckCircle()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .accessibilityElement(children: .combine)
    }

    private func toggle(_ title: LocalizedStringKey, _ icon: String, _ isOn: Binding<Bool>) -> some View {
        Button { isOn.wrappedValue.toggle() } label: {
            Label(title, systemImage: icon)
                .font(.manrope(15, .bold, relativeTo: .headline))
                .foregroundColor(isOn.wrappedValue ? LadonTheme.greenDeep : LadonTheme.textPrimary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .background { if isOn.wrappedValue { Capsule().fill(LadonTheme.brandGreenSoft) } else { GhostPillBackground() } }
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn.wrappedValue ? .isSelected : [])
    }
}

/// What the safety number is for, with an example number.
struct DemoSafetyNumberView: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var demo = DemoChat.shared

    var body: some View {
        ZStack {
            MeshBackground()
            VStack(spacing: 0) {
                ScrollView {
                    VStack(spacing: 18) {
                        PairingHeader(eyebrow: "Example", title: Text("Safety number"), titleSize: 34,
                                      lead: Text("With a real contact you both see the same number. If it matches, nobody is in between."))
                        Text(verbatim: "12345 67890 12345 67890\n12345 67890 12345 67890\n12345 67890 12345 67890")
                            .font(.jbMono(17, .medium, relativeTo: .body))
                            .foregroundColor(LadonTheme.textPrimary)
                            .lineSpacing(8)
                            .multilineTextAlignment(.center)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 22)
                            .background { LadonCardBackground(cornerRadius: 24) }
                            .accessibilityLabel("Example number")
                        if demo.isVerified {
                            LadonTagPill(text: "Verified", dot: true)
                        }
                    }
                    .padding(.horizontal, 14)
                    .padding(.top, 28)
                }
                VStack(spacing: 12) {
                    PairingPrimaryButton(title: demo.isVerified ? "Done" : "The numbers match", systemImage: "checkmark") {
                        if demo.isVerified { dismiss() } else { withAnimation { demo.isVerified = true } }
                    }
                }
                .padding(14)
            }
        }
    }
}
