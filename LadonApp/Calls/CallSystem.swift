//
//  CallSystem.swift
//  Ladon — the iOS side of a call: a push wakes the app, iOS rings, shows its
//  call screen on the locked phone and switches the sound on and off (CallKit).
//
//  The push is empty. iOS demands that the phone rings before anything is known
//  about the call, so it rings as "LADON messenger Call"; no name ever goes to
//  iOS, and nothing enters the phone's call history.
//

import AVFoundation
import CallKit
import PushKit
import UIKit

@MainActor
final class CallSystem: NSObject {
    static let shared = CallSystem()

    private let provider: CXProvider
    private let controller = CXCallController()
    private let registry = PKPushRegistry(queue: .main)
    private var token: Data?
    private var mayAsk = false

    override private init() {
        let c = CXProviderConfiguration()
        c.supportsVideo = false
        c.maximumCallsPerCallGroup = 1
        c.maximumCallGroups = 1
        c.supportedHandleTypes = [.generic]
        c.includesCallsInRecents = false
        c.ringtoneSound = "CallRing.caf"
        provider = CXProvider(configuration: c)
        super.init()
        provider.setDelegate(self, queue: nil)
        registry.delegate = self
    }

    // MARK: Push

    /// At every launch: iOS hands a call push only to an app that asked for it.
    /// Polling-only mode wants nothing from Apple, so it rings in the open app only.
    /// That setting is unreadable while the phone is locked; what it said last is
    /// kept where it can be read then. Unknown means no.
    func start() {
        do {
            if UIApplication.shared.isProtectedDataAvailable {
                let pollingOnly = try SecureUserDefaults.shared.data(forKey: SilentPushHandler.pollingOnlyModeKey)?.first ?? 0
                mayAsk = pollingOnly == 0
                try DeliveryKeyStoreV2.storeItem(Data([mayAsk ? 1 : 0]), account: Self.mayAskAccount)
            } else {
                mayAsk = try DeliveryKeyStoreV2.loadItem(account: Self.mayAskAccount) == Data([1])
            }
        } catch {
            mayAsk = false
            SecureLogger.error("[CALL] push setting unknown — no call pushes: \(error)")
        }
        // Without an account, before onboarding or after an emergency wipe, there is nobody to call.
        if (try? IdentityStoreV2.load()) == nil { mayAsk = false }
        registry.desiredPushTypes = mayAsk ? [.voIP] : []
    }

    private static let mayAskAccount = "callpush"

    /// The push relay keeps tokens in memory only, so this runs on every return.
    func uploadToken() {
        guard let token, mayAsk else { return }
        Task {
            do {
                try await V2SessionManager.shared.registerPushTokenV2(token, sandbox: SilentPushHandler.isSandboxAPNs, forCalls: true)
                SecureLogger.torDiag("[CALL] call push registered")
            } catch {
                SecureLogger.error("[CALL] call push not registered: \(error)")
                SecureLogger.torDiag("[CALL] call push not registered yet")
            }
        }
    }

    // MARK: Telling iOS

    /// False if iOS keeps the phone silent. `verified` is nil while the caller
    /// is not known yet.
    @discardableResult
    func ring(_ id: UUID, verified: Bool?) async -> Bool {
        do {
            try await provider.reportNewIncomingCall(with: id, update: update(verified: verified))
            SecureLogger.torDiag("[CALL] iOS rings")
            return true
        } catch {
            // Focus, Do Not Disturb, or a call iOS does not allow now.
            SecureLogger.torDiag("[CALL] iOS does not ring: \(error)")
            CallManager.shared.systemSilent(id)
            return false
        }
    }

    /// Once the offer is here: whether the caller is a verified contact.
    func show(_ id: UUID, verified: Bool) { provider.reportCall(with: id, updated: update(verified: verified)) }

    /// Never the contact's name. iOS shows a single line (12 Pro, 23.12.2026),
    /// so the warning takes the place of the title.
    private func update(verified: Bool?) -> CXCallUpdate {
        let title = LanguageManager.localized("LADON messenger Call")
        let u = CXCallUpdate()
        u.remoteHandle = CXHandle(type: .generic, value: title)
        u.localizedCallerName = verified == false ? LanguageManager.localized("Not verified contact") : title
        u.hasVideo = false
        u.supportsHolding = false
        u.supportsGrouping = false
        u.supportsUngrouping = false
        u.supportsDTMF = false
        return u
    }

    func startOutgoing(_ id: UUID) async -> Bool {
        let handle = CXHandle(type: .generic, value: LanguageManager.localized("LADON messenger Call"))
        return await request(CXStartCallAction(call: id, handle: handle))
    }

    func connected(_ id: UUID) { provider.reportOutgoingCall(with: id, connectedAt: nil) }
    func ended(_ id: UUID, reason: CXCallEndedReason) { provider.reportCall(with: id, endedAt: nil, reason: reason) }

    // What the user does in the app goes through iOS as well, so both agree.
    func answer(_ id: UUID) async -> Bool { await request(CXAnswerCallAction(call: id)) }
    func end(_ id: UUID) async -> Bool { await request(CXEndCallAction(call: id)) }
    func mute(_ id: UUID, _ on: Bool) async -> Bool { await request(CXSetMutedCallAction(call: id, muted: on)) }

    private func request(_ action: CXAction) async -> Bool {
        do {
            try await controller.request(CXTransaction(action: action))
            return true
        } catch {
            SecureLogger.error("[CALL] iOS refused \(type(of: action)): \(error)")
            return false
        }
    }

    /// `mustReport`: iOS ends the app unless this push rings.
    private func pushed(mustReport: Bool, done: @escaping () -> Void) {
        let id = UUID()
        let isNew = CallManager.shared.pushed(id)
        SecureLogger.torDiag("[CALL] push, app \(UIApplication.shared.applicationState.rawValue), new \(isNew), must ring \(mustReport)")
        guard isNew || mustReport else { return done() }
        Task {
            await ring(id, verified: nil)
            if !isNew { ended(id, reason: .answeredElsewhere) }
            done()
        }
    }
}

extension CallSystem: @preconcurrency PKPushRegistryDelegate {
    func pushRegistry(_ registry: PKPushRegistry, didUpdate credentials: PKPushCredentials, for type: PKPushType) {
        token = credentials.token
        SecureLogger.torDiag("[CALL] call push token received")
        uploadToken()
    }

    func pushRegistry(_ registry: PKPushRegistry, didInvalidatePushTokenFor type: PKPushType) { token = nil }

    @available(iOS 26.4, *)
    func pushRegistry(_ registry: PKPushRegistry, didReceiveIncomingVoIPPushWith payload: PKPushPayload, metadata: PKVoIPPushMetadata,
                      withCompletionHandler completion: @escaping () -> Void) {
        pushed(mustReport: metadata.mustReport, done: completion)
    }

    /// Before iOS 26.4 every call push has to ring.
    func pushRegistry(_ registry: PKPushRegistry, didReceiveIncomingPushWith payload: PKPushPayload, for type: PKPushType,
                      completion: @escaping () -> Void) {
        pushed(mustReport: true, done: completion)
    }
}

extension CallSystem: @preconcurrency CXProviderDelegate {
    func providerDidReset(_ provider: CXProvider) { CallManager.shared.systemEnded(nil) }

    func provider(_ provider: CXProvider, perform action: CXStartCallAction) {
        prepareSound()
        provider.reportOutgoingCall(with: action.callUUID, startedConnectingAt: nil)
        action.fulfill()
    }

    func provider(_ provider: CXProvider, perform action: CXAnswerCallAction) {
        prepareSound()
        CallManager.shared.systemAnswered(action.callUUID)
        action.fulfill()
    }

    func provider(_ provider: CXProvider, perform action: CXEndCallAction) {
        CallManager.shared.systemEnded(action.callUUID)
        action.fulfill()
    }

    func provider(_ provider: CXProvider, perform action: CXSetMutedCallAction) {
        CallManager.shared.systemMuted(action.isMuted)
        action.fulfill()
    }

    func provider(_ provider: CXProvider, didActivate audioSession: AVAudioSession) { CallManager.shared.soundAllowed(true) }
    func provider(_ provider: CXProvider, didDeactivate audioSession: AVAudioSession) { CallManager.shared.soundAllowed(false) }

    private func prepareSound() {
        do { try CallAudio.prepareSession() } catch { SecureLogger.error("[CALL] audio session: \(error)") }
    }
}
