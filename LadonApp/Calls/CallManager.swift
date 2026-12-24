//
//  CallManager.swift
//  Ladon — the one call of the app: who, in which state, and what the user
//  can do. Ties together the chat (offer), Tor (one-time address), the session,
//  the sound and iOS (CallSystem), which every call goes through.
//

import AudioToolbox
import AVFoundation
import CallKit
import Foundation
import UIKit

@MainActor
final class CallManager: ObservableObject {
    static let shared = CallManager()

    enum Phase { case calling, ringing, incoming, connecting, talking }

    struct Current {
        let callId: Data
        /// The call as iOS knows it.
        let systemId: UUID
        /// iOS knows it as a call the user placed: also after both called each
        /// other and this phone took the other one's call.
        var placedForSystem = false
        /// Without a name while the phone is locked; filled in on unlock.
        var conversation: Conversation
        let verified: Bool
        let outgoing: Bool
        var phase: Phase
        var connectedAt: Date?
        /// No line right now; the call goes on once one is back.
        var interrupted = false
    }

    @Published private(set) var current: Current?
    /// The user went back to the chat while the call goes on.
    @Published var isMinimized = false
    @Published private(set) var isMuted = false
    @Published private(set) var isOnSpeaker = false
    /// Why the last call did not work out; shown once by the root view.
    @Published var notice: String?

    /// A one-time address nobody knows yet, published in advance because a new
    /// one takes several seconds to spread.
    private struct Address { let id: UUID; let onion: String; let listener: CallListener }
    private var spare: Address?
    private var inUse: Address?
    /// iOS rings already, but the offer is not here yet: a push says no more
    /// than that someone calls.
    private struct Waiting {
        let systemId: UUID
        var answered = false
        var declined = false
        /// iOS keeps the phone silent (Focus): a missed call, not a declined one.
        var silent = false
    }
    private var waiting: Waiting?
    /// An offer that was here before its push; that push must not ring again.
    private var offerBeforePush: Date?
    /// The offer is valid for 60 s; the phone rings about as long as any other.
    private static let pushPatience = 40.0

    private var preparing: Task<Void, Never>?
    /// Last words over the chat that have not left yet.
    private var telling = 0
    private var starting = false

    private var session: CallSession?
    private var audio: CallAudio?
    /// iOS has switched the sound on for us.
    private var soundIsOn = false
    private var routeObserver: NSObjectProtocol?
    /// Calls that were offered or cancelled, with their sender.
    private var seenCalls: [(rid: String, callId: Data)] = []
    private var torObserver: NSObjectProtocol?
    private var wipeObserver: NSObjectProtocol?

    private init() {
        torObserver = NotificationCenter.default.addObserver(forName: .init("TorStateChanged"), object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in await self?.prepareAddress() }
        }
        wipeObserver = NotificationCenter.default.addObserver(forName: .emergencyMemoryWipe, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.session?.hangUp()
                self?.end(.hungUp, leavesNote: false)
                self?.giveUpWaiting("wiped")
            }
        }
        // The speaker can also be chosen on the call screen of iOS.
        routeObserver = NotificationCenter.default.addObserver(forName: AVAudioSession.routeChangeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.routeChanged() }
        }
    }

    var isInCall: Bool { current != nil }
    /// Also while iOS rings for a call that is still being fetched. Tor must
    /// not be parked then.
    var needsTor: Bool { current != nil || waiting != nil }

    // MARK: Start and answer

    func call(_ conversation: Conversation) async {
        guard current == nil, !starting else { return }
        starting = true
        defer { starting = false }
        guard PaywallNetworkGate.isOpen, TorController.shared.circuitEstablished else {
            return notice = LanguageManager.localized("Calls need the secure connection. Please try again in a moment.")
        }
        guard await AVAudioApplication.requestRecordPermission() else {
            return notice = LanguageManager.localized("Allow the microphone for LADON messenger in Settings to make calls.")
        }
        await prepareAddress()
        guard current == nil else { return }
        guard let address = spare,
              let peer = try? PeerStoreV2.load(forContactId: conversation.recipientID),
              !BlockListV2.contains(peer.recipientId),
              let own = Self.ownRid,
              let client = await V2SessionManager.shared.client,
              let callId = CallSession.randomBytes(CallV1.callIdLen),
              let secret = CallSession.randomBytes(CallV1.secretLen),
              let key = try? CallKey(HKEMKeyPairV2.generate()) else {
            return notice = LanguageManager.localized("The call could not be started. Please try again.")
        }
        guard current == nil else { return }
        spare = nil
        inUse = address
        let offer = CallOfferV1(callId: callId, hkemPk: key.publicKey, secret: secret, onion: address.onion,
                                expiresAt: ClockSyncV2.shared.nowSec() + CallV1.offerLifetimeSec)
        let systemId = UUID()
        begin(callId: callId, systemId: systemId, with: conversation, verified: Self.isVerified(conversation), outgoing: true, phase: .calling)
        session = .outgoing(offer: offer, key: key, ownRid: own, peerRid: peer.recipientId.bytes,
                            transport: Self.transport, onEvent: handler(for: callId))
        guard await CallSystem.shared.startOutgoing(systemId) else {
            session?.hangUp()
            return end(.failed)
        }
        guard current?.callId == callId else { return }
        current?.placedForSystem = true
        await V2SessionManager.shared.clearWayForCall()
        // Twice, because a change of Tor's connection cuts off what is on its way.
        for _ in 1...2 where current?.callId == callId {
            do {
                _ = try await client.sendMessage(to: peer, messageBody: Data(ControlMessageV2.call(offer).utf8), isControl: true, isCall: true)
                return
            } catch {
                SecureLogger.error("[CALL] offer not sent: \(error)")
                SecureLogger.torDiag("[CALL] offer not sent")
            }
        }
        if current?.callId == callId { end(.failed) }
    }

    func accept() {
        guard let call = current, call.phase == .incoming else { return }
        Task { if await !CallSystem.shared.answer(call.systemId) { hangUp() } }
    }

    func hangUp() {
        guard let call = current else { return }
        Task { if await !CallSystem.shared.end(call.systemId) { hangUpNow() } }
    }

    private func hangUpNow() {
        guard let call = current, let session else { return }
        if !session.hangUp() { tellOverChat(call) }
    }

    func toggleMute() {
        guard let call = current else { return }
        Task { _ = await CallSystem.shared.mute(call.systemId, !isMuted) }
    }

    func toggleSpeaker() {
        isOnSpeaker.toggle()
        applyRoute()
    }

    // MARK: From iOS

    /// A push rang. False if it belongs to a call that is here already.
    func pushed(_ id: UUID) -> Bool {
        if let early = offerBeforePush, Date().timeIntervalSince(early) < 10 {
            offerBeforePush = nil
            return false
        }
        guard !needsTor else { return false }
        waiting = Waiting(systemId: id)
        Task {
            try? await Task.sleep(for: .seconds(Self.pushPatience))
            // Whoever accepted already waits as long as the offer is valid.
            giveUp(id, in: waiting?.answered == true ? Double(CallV1.offerLifetimeSec) - Self.pushPatience : 0, "no offer")
        }
        Task { await fetchOffer(for: id) }
        return true
    }

    private func fetchOffer(for id: UUID) async {
        let time = BackgroundTime("CallOffer")
        defer { time.end() }
        // The last known state may be out of date (a renewal overnight), so the
        // answer of StoreKit gets a moment.
        let asked = Date()
        var answered: Date?
        while !PaywallNetworkGate.isOpen {
            guard Date().timeIntervalSince(asked) < 5 else { return giveUp(id, in: 0, "no subscription") }
            try? await Task.sleep(for: .milliseconds(100))
        }
        while waiting?.systemId == id {
            // Every time: Tor may just have been put away when the push came.
            _ = await TorController.shared.waitUntilUsable(timeoutSeconds: 10)
            // Not waited for: a fetch that hangs is replaced by a later turn.
            Task { await V2SessionManager.shared.fetchForCall(rangAt: asked) }
            try? await Task.sleep(for: .seconds(3))
            // The offer lay at the exit before the push left. An exit that
            // answers without one means somebody rings with nothing to say.
            if answered == nil, await V2SessionManager.shared.lastFetched > asked { answered = Date() }
            if let answered, Date().timeIntervalSince(answered) > 8 { return giveUp(id, in: 0, "no valid offer at the exit") }
        }
    }

    private func giveUp(_ id: UUID, in seconds: Double, _ why: String) {
        Task {
            try? await Task.sleep(for: .seconds(seconds))
            if waiting?.systemId == id { giveUpWaiting(why) }
        }
    }

    /// The push was not followed by a valid call: stop ringing.
    private func giveUpWaiting(_ why: String) {
        guard let w = waiting else { return }
        waiting = nil
        SecureLogger.torDiag("[CALL] ringing stopped: \(why)")
        if !w.declined, !w.silent { CallSystem.shared.ended(w.systemId, reason: .failed) }
        Task { await putAway(nil) }
    }

    func systemAnswered(_ id: UUID) {
        if waiting?.systemId == id { return waiting!.answered = true }
        guard current?.systemId == id, current?.phase == .incoming else { return }
        connect()
    }

    /// The user ended or declined it on the call screen, or iOS did (nil: all).
    func systemEnded(_ id: UUID?) {
        if let w = waiting, id == nil || w.systemId == id { return waiting!.declined = true }
        guard let call = current, id == nil || call.systemId == id else { return }
        hangUpNow()
    }

    /// iOS did not let it ring. The caller is not told: it rings out there.
    func systemSilent(_ id: UUID) {
        if waiting?.systemId == id { return waiting!.silent = true }
        guard current?.systemId == id else { return }
        session?.abandon()
        end(.unanswered)
    }

    func systemMuted(_ on: Bool) {
        isMuted = on
        session?.setMuted(on)
    }

    func soundAllowed(_ on: Bool) {
        soundIsOn = on
        if on, let audio { audio.resume() } else { startAudio() }
    }

    // MARK: From the chat

    /// An authenticated offer from a contact that is not blocked.
    func received(_ offer: CallOfferV1, from rid: RecipientIdV2) {
        guard offer.isCurrent(at: ClockSyncV2.shared.nowSec()), !isSeen(offer.callId, from: rid) else {
            // An old call may lie before the one that rings; that one follows at
            // once. An expired offer is never the one that rings.
            if let id = waiting?.systemId, isSeen(offer.callId, from: rid) { giveUp(id, in: 4, "offer cancelled or repeated") }
            return SecureLogger.torDiag("[CALL] offer refused: expired, cancelled or repeated")
        }
        remember(offer.callId, from: rid)
        guard let own = Self.ownRid, let conversation = Self.contact(rid) else {
            return SecureLogger.torDiag("[CALL] offer refused: not a contact")
        }
        let verified = Self.isVerified(conversation)
        let w = waiting
        waiting = nil
        if w == nil { offerBeforePush = Date() }
        if w?.silent == true {
            Task { await putAway(nil) }
            return addNote(CallNote(outcome: .missed), to: conversation)
        }
        var answerAtOnce = w?.answered ?? false
        var systemId = w?.systemId ?? UUID()
        var crossed = false
        if let call = current, call.conversation.recipientID == rid.description, !call.outgoing || call.phase == .talking {
            // Whoever calls again has given up the call from before, even if
            // that word never got here.
            session?.abandon()
            end(.lost)
        }
        if let call = current {
            // Both called each other: the call of the smaller identity stands,
            // so both phones choose the same one.
            guard call.outgoing, call.phase != .talking, call.conversation.recipientID == rid.description,
                  rid.description < RecipientIdV2(bytes: own).description else {
                return addNote(CallNote(outcome: .missed), to: conversation)
            }
            // For iOS it stays the one call the user started.
            systemId = call.systemId
            crossed = call.placedForSystem
            session?.hangUp()
            end(.hungUp, leavesNote: false, tellsSystem: false)
            answerAtOnce = true
        }
        begin(callId: offer.callId, systemId: systemId, with: conversation, verified: verified, outgoing: false, phase: .incoming)
        session = .incoming(offer: offer, ownRid: own, peerRid: rid.bytes, dialsAtOnce: verified && w?.declined == false,
                            transport: Self.transport, onEvent: handler(for: offer.callId))
        current?.placedForSystem = crossed
        if w?.declined == true { return hangUpNow() }
        // Also for a call that was accepted before its caller was known.
        if w != nil { CallSystem.shared.show(systemId, verified: verified) }
        if answerAtOnce { return connect() }
        guard w == nil else { return }
        Task {
            // Found late: the caller may have given up, and that word follows at once.
            if offer.expiresAt < ClockSyncV2.shared.nowSec() + CallV1.offerLifetimeSec - 5 { try? await Task.sleep(for: .seconds(1.5)) }
            guard current?.callId == offer.callId, await CallSystem.shared.ring(systemId, verified: verified) else { return }
            // Only now: a phone that stays silent does not show that it is online.
            if verified, current?.callId == offer.callId { session?.dial() }
        }
    }

    /// The user accepted.
    private func connect() {
        guard let callId = current?.callId else { return }
        Task {
            // The question cannot be answered on a locked phone; the offer runs out then.
            guard await AVAudioApplication.requestRecordPermission() else {
                notice = LanguageManager.localized("Allow the microphone for LADON messenger in Settings to make calls.")
                return hangUp()
            }
            guard current?.callId == callId, current?.phase == .incoming else { return }
            current?.phase = .connecting
            startAudio()
            session?.answer()
        }
    }

    func receivedEnd(of callId: Data, from rid: RecipientIdV2) {
        guard let call = current, call.callId == callId, call.conversation.recipientID == rid.description else {
            // It can overtake its own offer, which must not ring any more then.
            return remember(callId, from: rid)
        }
        session?.endedByPeer()
    }

    private func isSeen(_ callId: Data, from rid: RecipientIdV2) -> Bool {
        seenCalls.contains { $0.rid == rid.description && $0.callId == callId }
    }

    /// The last eight of every contact, so nobody pushes out what another one cancelled.
    private func remember(_ callId: Data, from rid: RecipientIdV2) {
        let same = seenCalls.filter { $0.rid == rid.description }.suffix(7)
        seenCalls = seenCalls.filter { $0.rid != rid.description }.suffix(120) + same + [(rid.description, callId)]
    }

    /// The contact was blocked or deleted: no call with them goes on. It ends
    /// here and now, because a note written later would bring a deleted chat back.
    func contactGone(_ rid: String, chatStays: Bool) {
        guard current?.conversation.recipientID == rid else { return }
        hangUpNow()
        end(.hungUp, leavesNote: chatStays)
    }

    private func tellOverChat(_ call: Current) {
        telling += 1
        Task {
            defer { telling -= 1 }
            guard let peer = try? PeerStoreV2.load(forContactId: call.conversation.recipientID),
                  let client = await V2SessionManager.shared.client else { return }
            _ = try? await client.sendMessage(to: peer, messageBody: Data(ControlMessageV2.callEnd(callId: call.callId).utf8), isControl: true)
        }
    }

    // MARK: Course of the call

    private func begin(callId: Data, systemId: UUID, with conversation: Conversation, verified: Bool, outgoing: Bool, phase: Phase) {
        (isMuted, isOnSpeaker, isMinimized, notice) = (false, false, false, nil)
        current = Current(callId: callId, systemId: systemId, conversation: conversation, verified: verified, outgoing: outgoing, phase: phase)
        UIApplication.shared.isIdleTimerDisabled = true
    }

    /// As soon as the user has called or accepted and iOS allows the sound,
    /// whichever comes last. Nothing of it is sent before the call stands.
    private func startAudio() {
        guard soundIsOn, audio == nil, let phase = current?.phase, phase != .incoming else { return }
        let audio = CallAudio()
        do {
            try audio.start()
        } catch {
            audio.stop()
            SecureLogger.error("[CALL] audio could not start: \(error)")
            hangUpNow()
            end(.failed)
            return notice = LanguageManager.localized("The microphone could not be started.")
        }
        self.audio = audio
        session?.attach(audio)
        applyRoute()
    }

    private func handler(for callId: Data) -> @Sendable (CallSession.Event) -> Void {
        { event in Task { @MainActor in CallManager.shared.handle(event, of: callId) } }
    }

    private func handle(_ event: CallSession.Event, of callId: Data) {
        guard current?.callId == callId else { return }
        switch event {
        case .ringing: current?.phase = .ringing
        case .connected: startTalking()
        case .lineLost: current?.interrupted = true
        case .lineBack: current?.interrupted = false
        case .ended(let reason): end(reason)
        }
    }

    /// After a change between Wi-Fi and mobile data Tor holds on to connections
    /// of the old network and takes long to notice that they are dead. `lost`:
    /// that network is gone, so they are. Otherwise they often live on, and
    /// nothing is touched until the other side falls silent.
    func networkChanged(lost: Bool) {
        guard let callId = current?.callId else { return }
        Task {
            if !lost { guard await isSilent(callId, for: 2, within: 60) else { return } }
            guard current?.callId == callId else { return }
            if await TorController.shared.reconnectForCall() {
                session?.networkChanged()
                guard await isSilent(callId, for: 8, within: 8.5) else { return }
            }
            await TorController.shared.ensureUsable(trigger: "network changed during a call", forceRebind: true)
            if current?.callId == callId { session?.networkChanged() }
        }
    }

    /// Whether nothing arrives from the other side for `limit` seconds, from now
    /// on. A call that never stood gets longer: its first line takes seconds.
    private func isSilent(_ callId: Data, for limit: Double, within patience: Double) async -> Bool {
        let began = CallLine.now
        while current?.callId == callId, let session, CallLine.now - began < patience {
            let sign = session.lastSign
            if CallLine.now - max(sign ?? 0, began) > (sign == nil ? max(limit, 8) : limit) { return true }
            try? await Task.sleep(for: .milliseconds(250))
        }
        return false
    }

    /// Called side, once the call stands: an address for the caller to dial
    /// should it change its network. Only the caller learns it, inside the call.
    private func offerAddress(for callId: Data) async {
        await prepareAddress(forCall: true)
        guard current?.callId == callId, inUse == nil, let address = spare else { return }
        spare = nil
        inUse = address
        session?.offerAddress(address.onion)
    }

    private func startTalking() {
        current?.phase = .talking
        current?.connectedAt = Date()
        if let call = current, call.placedForSystem { CallSystem.shared.connected(call.systemId) }
        UIApplication.shared.isIdleTimerDisabled = false
        AudioServicesPlaySystemSound(Self.connectedSound)
        Task { await logQuality(of: session) }
        if let call = current, !call.outgoing { Task { await offerAddress(for: call.callId) } }
    }

    private func end(_ reason: CallSession.End, leavesNote: Bool = true, tellsSystem: Bool = true) {
        guard let call = current else { return }
        if tellsSystem {
            let told: CXCallEndedReason = switch reason {
            case .unanswered: .unanswered
            case .failed, .lost: .failed
            case .hungUp, .declined: .remoteEnded
            }
            CallSystem.shared.ended(call.systemId, reason: told)
        }
        audio?.stop()
        session?.abandon()
        (audio, session, current) = (nil, nil, nil)
        (isMinimized, isMuted, isOnSpeaker) = (false, false, false)
        UIDevice.current.isProximityMonitoringEnabled = false
        UIApplication.shared.isIdleTimerDisabled = false
        let seconds = call.connectedAt.map { max(1, Int(Date().timeIntervalSince($0))) } ?? 0
        let outcome: CallNote.Outcome = call.outgoing ? (seconds > 0 ? .outgoing : .unanswered)
            : (seconds > 0 || reason == .hungUp ? .incoming : .missed)
        if leavesNote { addNote(CallNote(outcome: outcome, seconds: seconds), to: call.conversation) }
        switch reason {
        case .declined: notice = LanguageManager.localized("The call was declined.")
        case .unanswered: if call.outgoing { notice = LanguageManager.localized("No answer.") }
        case .lost: notice = LanguageManager.localized("The connection was lost.")
        case .failed: notice = LanguageManager.localized("The call could not be started. Please try again.")
        case .hungUp: break
        }
        SecureLogger.torDiag("[CALL] over: \(reason) after \(seconds) s")
        let address = inUse
        inUse = nil
        Task { await putAway(address) }
    }

    /// Without a call iOS may suspend the app at once; its address and Tor
    /// still have to be put away.
    private func putAway(_ address: Address?) async {
        let time = BackgroundTime("CallCleanUp")
        defer { time.end() }
        // The last frames and a last word over the chat still leave.
        try? await Task.sleep(for: .seconds(1))
        for _ in 0..<80 where telling > 0 { try? await Task.sleep(for: .milliseconds(250)) }
        await retire(address)
        guard !needsTor else { return }
        if UIApplication.shared.applicationState == .background {
            await enteredBackground()
            await TorController.shared.prepareForBackground()
        } else {
            await prepareAddress()
        }
    }

    private static let connectedSound: SystemSoundID = 1057

    private func routeChanged() {
        guard audio != nil else { return }
        isOnSpeaker = AVAudioSession.sharedInstance().currentRoute.outputs.contains { $0.portType == .builtInSpeaker }
        UIDevice.current.isProximityMonitoringEnabled = !isOnSpeaker
    }

    private func applyRoute() {
        audio?.setSpeaker(isOnSpeaker)
        UIDevice.current.isProximityMonitoringEnabled = audio != nil && !isOnSpeaker
    }

    private func logQuality(of session: CallSession?) async {
        while let session, self.session === session {
            try? await Task.sleep(for: .seconds(5))
            SecureLogger.torDiag("[CALL] \(session.lineCount) line(s), one-way delay \(session.delay.map(String.init) ?? "?") ms")
        }
    }

    // MARK: One-time addresses

    /// Keeps one unused address ready while the app is in front; a call that
    /// stands may need one behind the lock screen, too. Whoever asks while one
    /// is being made waits for that one.
    func prepareAddress(forCall: Bool = false) async {
        if let preparing { return await preparing.value }
        let task = Task { await makeAddress(forCall: forCall) }
        preparing = task
        await task.value
        preparing = nil
    }

    private func makeAddress(forCall: Bool) async {
        guard spare == nil, TorController.shared.circuitEstablished, PaywallNetworkGate.isOpen, Self.ownRid != nil,
              forCall || UIApplication.shared.applicationState != .background else { return }
        let id = UUID()
        guard let listener = CallListener(handler: { line in
            // An address leads to its own call only, never to the next one.
            let session = DispatchQueue.main.sync {
                MainActor.assumeIsolated { CallManager.shared.inUse?.id == id ? CallManager.shared.session : nil }
            }
            if let session { session.accept(line) } else { line.close() }
        }) else { return }
        guard let onion = await TorController.shared.publishCallAddress(localPort: listener.port) else { return listener.stop() }
        let address = Address(id: id, onion: onion, listener: listener)
        // Too late if the app was left meanwhile: it must not stay reachable.
        guard forCall && isInCall || UIApplication.shared.applicationState != .background else { return await retire(address) }
        spare = address
    }

    /// Nothing of the app is reachable while it is not in use.
    func enteredBackground() async {
        let address = spare
        spare = nil
        await retire(address)
    }

    private func retire(_ address: Address?) async {
        guard let address else { return }
        address.listener.stop()
        await TorController.shared.removeCallAddress(address.onion)
    }

    private static let transport = CallSession.Transport(
        socksPort: {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated { TorController.shared.circuitEstablished ? TorController.shared.socksPort : nil }
            }
        },
        forgetAddresses: { Task { @MainActor in await TorController.shared.forgetOnionDescriptors() } })

    // MARK: Contacts and notes

    private static var ownRid: Data? {
        (try? IdentityStoreV2.load())?.recipientId.bytes
    }

    /// The contact behind an authenticated offer. Names are unreadable while the
    /// phone is locked, contacts are not.
    private static func contact(_ rid: RecipientIdV2) -> Conversation? {
        let id = rid.description
        guard PeerStoreV2.exists(forContactId: id) else { return nil }
        // Not even a look at the database: opening it fails for the whole run then.
        guard UIApplication.shared.isProtectedDataAvailable else {
            return Conversation(id: id, recipientID: id, recipientPublicKey: Data(), contactName: "")
        }
        return (try? EncryptedDatabase.shared.loadConversations())?.first { $0.recipientID == id }
    }

    /// The app was unlocked: names are readable, and what a locked phone may
    /// need later is brought up to date.
    func unlocked() {
        guard UIApplication.shared.isProtectedDataAvailable else { return }
        EncryptedDatabase.shared.openIfClosed()
        guard let contacts = try? EncryptedDatabase.shared.loadConversations() else { return }
        if let id = current?.conversation.recipientID, let known = contacts.first(where: { $0.recipientID == id }) {
            current?.conversation = known
        }
        VerifiedPeersV2.store(Set(contacts.filter(Self.isVerifiedInDatabase).map(\.recipientID)))
    }

    static func isVerified(_ conversation: Conversation) -> Bool {
        UIApplication.shared.isProtectedDataAvailable ? isVerifiedInDatabase(conversation) : VerifiedPeersV2.contains(conversation.recipientID)
    }

    /// As on the safety-number screen: verified, and still the same key.
    private static func isVerifiedInDatabase(_ conversation: Conversation) -> Bool {
        let status = EncryptedDatabase.shared.getVerificationStatus(contactID: conversation.recipientID)
        guard status.verified, let peer = try? PeerStoreV2.load(forContactId: conversation.recipientID) else { return false }
        return status.lastKnownKey.map { $0.isEmpty || $0 == peer.recipientHsigPk } ?? true
    }

    /// Stored as a message of the chat, so it follows the chat's timer.
    private func addNote(_ note: CallNote, to conversation: Conversation) {
        guard PeerStoreV2.exists(forContactId: conversation.recipientID) else { return }
        let message = Message(id: UUID().uuidString, content: note.content, timestamp: Date(), isOutgoing: note.outcome != .missed,
                              conversationID: conversation.recipientID)
        InMemoryMessageStore.shared.addMessages([message])
        NotificationCenter.default.post(name: NSNotification.Name("NewMessagesReceived"), object: nil, userInfo: ["messages": [message]])
    }
}

/// Extra time in the background. iOS ends an app that keeps it for too long, so
/// it is given back when iOS asks.
@MainActor
private final class BackgroundTime {
    private var id = UIBackgroundTaskIdentifier.invalid

    init(_ name: String) {
        id = UIApplication.shared.beginBackgroundTask(withName: name) { [weak self] in self?.end() }
    }

    func end() {
        guard id != .invalid else { return }
        UIApplication.shared.endBackgroundTask(id)
        id = .invalid
    }
}
