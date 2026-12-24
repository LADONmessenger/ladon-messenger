import Foundation
import LocalAuthentication
import SwiftUI
import CryptoKit
import LadonArgon2

extension Notification.Name {
    static let biometricAuthSuccess = Notification.Name("BiometricAuthSuccess")
}

/// Biometric authentication service for FaceID/TouchID
@MainActor
class BiometricAuthService: ObservableObject {
    @Published var isAuthenticated = false
    @Published var isLocked = true
    @Published var authError: String?
    @Published var isAuthenticating = false
    /// End of the current unlock backoff. While it lies in the future the
    /// unlock button does nothing, so the lock screen shows the wait.
    @Published var unlockAvailableAt: Date?
    /// P7-IOS-BUG-16: previously the backoff `Task { sleep + reset }` was
    /// spawned anonymously and never cancellable. If the user then
    /// successfully authenticated through a different path before the
    /// sleep elapsed, the stale task would fire later and clobber the
    /// fresh `isAuthenticating` state. Keeping a handle lets us cancel
    /// it on success.
    private var backoffTask: Task<Void, Never>?
    @Published var faceIDFailureCount: Int = 0  // Bio-Failsafe tracking (H5: now persisted)

    // MARK: LADON PIN gate (scan finding F15, 13.10.2026)
    //
    // Face ID alone accepted any face enrolled later — whoever knew the
    // device passcode could add their own face and open the app. After every
    // successful Face ID check the enrolled-biometry state is compared with
    // the one stored at the last unlock; on a change the LADON PIN is
    // required before the app opens. The PIN is mandatory: Apple notes the
    // state value can also change across major iOS updates
    // (LADomainState.h), so a missing PIN must never mean "wipe".
    enum PinStage: Equatable { case none, setup, verify }
    /// Why the PIN step is shown: after Face ID, because the enrolled
    /// biometry changed; or instead of Face ID, because iOS reports Face ID /
    /// Touch ID as not set up or not available (decision 20.12.2026).
    enum PinReason: Equatable { case biometryChanged, biometryUnavailable }
    @Published var pinStage: PinStage = .none
    @Published private(set) var pinReason: PinReason = .biometryChanged
    @Published var pinError: String?
    @Published var isCheckingPin = false
    /// Face ID succeeded but the PIN step is still open. The authenticated
    /// context is held back from KeyManager until the PIN step completes.
    /// Both stay nil on the path without biometrics.
    private var pendingContext: LAContext?
    private var pendingStateHash: Data?
    /// Bumped whenever a PIN step starts or ends, so a PIN check that was
    /// still running (Argon2id, backoff) cannot act on a newer step.
    private var pinGeneration = 0
    /// Set by onboarding right after it created this account's keys in the
    /// running process. Only then may a PIN be created without biometrics:
    /// an existing account never gets one that way, since someone who knows
    /// the device passcode could remove Face ID and set their own PIN. In
    /// memory only; cleared once a PIN is set.
    private static var accountCreatedThisLaunch = false
    static let pinPanicThreshold = 10
    
    // FIX M-61: Removed stale class-level LAContext — each operation creates a fresh one
    // to ensure biometry type and availability reflect the current device state.
    private var lastBackgroundTime: Date?
    private var lastAuthPromptTime: Date?
    private let authTimeoutSeconds: TimeInterval = 10  // Short grace to avoid repeated prompts
    private let minPromptInterval: TimeInterval = 8
    private let bioFailsafeWarningThreshold = 5   // K5 FIX: Raised from 3 — trigger warning at 5
    private let bioFailsafePanicThreshold = 10    // K5 FIX: Raised from 5 — trigger panic at 10
    private static let failureCountKeychainKey = "app.ladon.messenger.faceIDFailureCount"
    
    init() {
        // H5 FIX: Load persisted failure count from Keychain (survives app kill)
        self.faceIDFailureCount = BiometricAuthService.loadFailureCount()
        
        // FIX M-61: Create a fresh LAContext for init-time check (not retained)
        let initContext = LAContext()
        var error: NSError?
        if initContext.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            #if DEBUG
            print("[BiometricAuth] Biometrics available: \(biometricType)")
            #endif
        } else {
            #if DEBUG
            print("[BiometricAuth] Biometrics not available: \(error?.localizedDescription ?? "Unknown")")
            #endif
        }
    }
    
    // MARK: - H5 FIX: Persistent Failure Count (Keychain-backed)
    
    private static func loadFailureCount() -> Int {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: failureCountKeychainKey,
            // FIX AUDIT-MAR-2026-25: Include kSecAttrService for emergency wipe scope
            kSecAttrService as String: "app.ladon.messenger",
            kSecReturnData as String: true,
            kSecAttrSynchronizable as String: false
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data, data.count == 4 else {
            return 0
        }
        // FIX A13-8: loadUnaligned statt load — Data-Buffer hat keine Alignment-Garantie
        return data.withUnsafeBytes { Int($0.loadUnaligned(fromByteOffset: 0, as: Int32.self)) }
    }
    
    private static func saveFailureCount(_ count: Int) {
        var value = Int32(count)
        let data = Data(bytes: &value, count: 4)
        // FIX A12-HIGH-1: kSecAttrAccessible removed from search query — prevents
        // accessibility mismatch that silently blocked SecItemUpdate, causing failure
        // counter to never persist. Attacker could reset brute-force counter via app kill.
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: failureCountKeychainKey,
            // FIX AUDIT-MAR-2026-25: Include kSecAttrService for emergency wipe scope
            kSecAttrService as String: "app.ladon.messenger",
            kSecAttrSynchronizable as String: false
        ]
        let update: [String: Any] = [kSecValueData as String: data]
        let updateStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            if addStatus != errSecSuccess {
                #if DEBUG
                print("[BiometricAuth] Keychain write failed for failureCount: \(addStatus)")
                #endif
            }
        // FIX A12-MED-4: Log unexpected SecItemUpdate failures instead of swallowing
        } else if updateStatus != errSecSuccess {
            #if DEBUG
            print("[BiometricAuth] Keychain update failed for failureCount: \(updateStatus)")
            #endif
        }
    }
    
    /// What the unlock button offers. "App PIN" when Face ID / Touch ID is
    /// not set up or not allowed (the PIN stands in) or no biometry exists;
    /// the device passcode is never offered.
    var biometricType: String {
        // FIX M-61: Fresh LAContext ensures biometryType reflects current device state
        let freshContext = LAContext()
        var error: NSError?
        if !freshContext.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error),
           [.biometryNotEnrolled, .biometryNotAvailable].contains(Self.laErrorCode(error)) {
            return Self.appPinUnlock
        }
        switch freshContext.biometryType {
        case .faceID:
            return "Face ID"
        case .touchID:
            return "Touch ID"
        case .opticID:
            return "Optic ID"
        case .none:
            return Self.appPinUnlock
        @unknown default:
            return "Biometric"
        }
    }

    static let appPinUnlock = "App PIN"

    private static func laErrorCode(_ error: NSError?) -> LAError.Code? {
        guard let error, error.domain == LAErrorDomain else { return nil }
        return LAError.Code(rawValue: error.code)
    }
    
    var isBiometricsAvailable: Bool {
        // FIX M-61: Fresh LAContext ensures availability check is current
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }
    
    /// Authenticate user with biometrics or device passcode
    /// `userInitiated`: a button was tapped. Only automatic prompts are spaced out.
    func authenticate(userInitiated: Bool = false) async {
        // Prevent multiple simultaneous authentication attempts
        guard !isAuthenticating else {
            #if DEBUG
            print("[BiometricAuth] Authentication already in progress, skipping")
            #endif
            return
        }

        if !userInitiated, let lastPrompt = lastAuthPromptTime,
           Date().timeIntervalSince(lastPrompt) < minPromptInterval {
            #if DEBUG
            print("[BiometricAuth] Throttling auth prompt")
            #endif
            return
        }
        lastAuthPromptTime = Date()
        
        // FIX HIGH-03: Read persisted backoff timestamp from Keychain on entry.
        // Without this check, an attacker can bypass time-delay backoff by force-quitting
        // and relaunching the app between attempts.
        // FIX AUDIT-R7-01: kSecAttrService added — without it, item survives emergency wipe
        let backoffQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: "app.ladon.messenger.authBackoffUntil",
            kSecAttrService as String: "app.ladon.messenger",
            kSecReturnData as String: true,
            kSecAttrSynchronizable as String: false
        ]
        var backoffResult: AnyObject?
        if SecItemCopyMatching(backoffQuery as CFDictionary, &backoffResult) == errSecSuccess,
           let backoffData = backoffResult as? Data,
           backoffData.count == 8 {
            // FIX A13-8: loadUnaligned statt load — Data-Buffer hat keine Alignment-Garantie
            let storedBits = backoffData.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 0, as: UInt64.self) }.bigEndian
            let nextAllowed = Double(bitPattern: storedBits)
            let now = Date().timeIntervalSince1970
            if now < nextAllowed {
                // FIX SVC-4: Cap consistent with write cap (3600s) — 300s allowed bypass
                let waitSeconds = min(nextAllowed - now, 3600)
                #if DEBUG
                print("[BiometricAuth] ⏳ Backoff active: waiting \(String(format: "%.1f", waitSeconds))s")
                #endif
                isAuthenticating = true
                unlockAvailableAt = Date().addingTimeInterval(waitSeconds)
                try? await Task.sleep(for: .seconds(waitSeconds))
                await MainActor.run { self.isAuthenticating = false }
                return
            }
        }
        
        isAuthenticating = true
        // FIX K-3: Removed 'defer { isAuthenticating = false }' — the defer fires when
        // authenticate() returns, which is BEFORE handleAuthenticationFailure()'s backoff
        // Task finishes sleeping. This immediately resets isAuthenticating=false, defeating
        // the exponential backoff. Instead, we manually set isAuthenticating=false at each
        // exit point: immediately for success/cancel/lockout, or via the backoff Task for failures.
        
        let context = LAContext()
        // P8-AUDIT8-IOS-04: no touchIDAuthenticationAllowableReuseDuration.
        // With a reuse window, evaluatePolicy succeeds WITHOUT a face match
        // if the phone was unlocked with Face ID on the lock screen within
        // that window — anyone handed the unlocked phone passed the app lock.
        // The default (0) demands a fresh match on every app unlock. No
        // Keychain item needs the context any more (biometric item
        // protection was stripped in KeyManager migration v7).
        // Don't show cancel button to force authentication
        context.localizedCancelTitle = ""
        // Don't show fallback button - force Face ID only
        context.localizedFallbackTitle = ""
        
        var error: NSError?
        
        // First check if biometrics are available at all
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            let code = Self.laErrorCode(error)
            #if DEBUG
            SecureLogger.debug("[BiometricAuth] Biometrics not available: LAError \(code.map { String($0.rawValue) } ?? "unknown")")
            #endif

            // M1 FIX: NO device passcode fallback, ever — whoever knows the
            // passcode could otherwise skip Face ID. Only when iOS reports
            // Face ID / Touch ID as not set up or not allowed does the App
            // PIN stand in (same PIN, same counter, wipe at 10). A lockout
            // (producible by a thief with a foreign face), a missing device
            // passcode and every unknown state stay locked.
            self.isAuthenticated = false
            self.isLocked = true
            self.isAuthenticating = false  // FIX K-3: No backoff here, reset immediately
            switch code {
            case .biometryNotEnrolled, .biometryNotAvailable:
                routeWithoutBiometrics()
            case .biometryLockout:
                authError = LanguageManager.localized("Face ID is locked by iOS. Unlock your iPhone with its passcode, then try again.")
            case .passcodeNotSet:
                authError = LanguageManager.localized("Set a passcode for this iPhone to use the app.")
            default:
                authError = LanguageManager.localized("Authentication failed")
            }
            return
        }
        
        #if DEBUG
        print("[BiometricAuth] ✅ Face ID available, prompting for biometric authentication")
        #endif
        
        // FIX M-12 (ADVERSARIAL): Generic reason string — does not reveal app name.
        // Previous "Unlock Ladon to access your secure conversations" identified the app
        // on the lock screen to shoulder-surfers.
        let reason = LanguageManager.localized("Authenticate to continue")
        
        do {
            let success = try await context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: reason
            )
            
            await MainActor.run {
                if success {
                    self.isAuthenticating = false  // FIX K-3: Success — reset immediately
                    self.authError = nil
                    // FIX A8-BIO-01: Reset failure count AND persist to Keychain.
                    // Previously only set in-memory → after restart, old count loaded → premature panic.
                    // A matching face is a successful Face ID attempt even when
                    // the PIN step still follows.
                    self.faceIDFailureCount = 0
                    BiometricAuthService.saveFailureCount(0)
                    // FIX AUDIT-21APR-LOW2: Clear persisted backoff timestamp on success.
                    BiometricAuthService.clearBackoffTimestamp()
                    // P7-IOS-BUG-16: cancel any pending backoff sleep so
                    // a previously-scheduled isAuthenticating=false
                    // doesn't fire later and override fresh state.
                    self.backoffTask?.cancel()
                    self.backoffTask = nil
                    self.routeAfterBiometricSuccess(context)
                } else {
                    self.isAuthenticated = false
                    self.isLocked = true
                    self.authError = LanguageManager.localized("Authentication failed")
                    self.handleAuthenticationFailure()
                    // isAuthenticating stays true — backoff Task in handleAuthenticationFailure resets it
                }
            }
        } catch let error as LAError {
            await MainActor.run {
                // FIX MED-37: Only increment panic counter for actual auth failures.
                // biometryLockout is an iOS system lockout — not a new failure attempt.
                // Cancel/system-cancel are user-initiated, not failed attempts.
                switch error.code {
                case .userCancel, .systemCancel, .appCancel:
                    self.authError = LanguageManager.localized("Authentication cancelled")
                    self.isAuthenticating = false  // FIX K-3: Cancel — no backoff needed
                    // Do NOT increment failure counter for user-initiated cancels
                case .biometryLockout:
                    self.authError = LanguageManager.localized("Face ID is locked by iOS. Unlock your iPhone with its passcode, then try again.")
                    self.isAuthenticating = false  // FIX K-3: iOS lockout — no backoff needed
                    // Do NOT increment — iOS already enforces lockout
                case .biometryNotAvailable, .biometryNotEnrolled:
                    // E.g. Face ID permission declined at the first prompt:
                    // the same App PIN rule as in the availability check.
                    self.isAuthenticating = false  // FIX K-3: Not available — no backoff needed
                    self.routeWithoutBiometrics()
                case .passcodeNotSet:
                    self.authError = LanguageManager.localized("Set a passcode for this iPhone to use the app.")
                    self.isAuthenticating = false  // FIX K-3: No passcode — no backoff needed
                case .userFallback:
                    self.authError = LanguageManager.localized("User chose fallback")
                    self.handleAuthenticationFailure()
                    // isAuthenticating stays true — backoff Task resets it
                default:
                    self.authError = LanguageManager.localized("Authentication failed")
                    self.handleAuthenticationFailure()
                    // isAuthenticating stays true — backoff Task resets it
                }
                
                self.isAuthenticated = false
                self.isLocked = true
                
                #if DEBUG
                print("[BiometricAuth] Authentication failed: \(self.authError ?? "Unknown")")
                #endif
            }
        } catch {
            await MainActor.run {
                self.handleAuthenticationFailure()
                self.authError = LanguageManager.localized("Authentication failed")
                self.isAuthenticated = false
                self.isLocked = true
                #if DEBUG
                print("[BiometricAuth] Authentication error: \(error.localizedDescription)")
                #endif
            }
        }
    }
    
    /// Lock the app (called when going to background)
    func lockApp() {
        isAuthenticated = false  // Always lock on background
        isLocked = true
        // An open PIN step never survives the background: the next return
        // starts again with Face ID.
        resetPinStep()
        lastBackgroundTime = Date()
        KeyManager.shared.setAppLocked(true)
        KeyManager.shared.invalidateBiometricContext()
        #if DEBUG
        print("[BiometricAuth] 🔒 App locked on background - Face ID required on next open")
        #endif
    }
    
    /// Quick check without UI prompt (for background/foreground transitions)
    /// Handle authentication failure and track for bio-failsafe
    /// H4 FIX: Exponential backoff between attempts to slow brute-force
    /// FIX M-18: Backoff is client-side but reinforced by:
    /// - Keychain-persisted failure count (survives app kill)
    /// - iOS LAContext enforces device-level lockouts after N failures
    /// - Panic wipe at bioFailsafePanicThreshold (10) failures makes brute-force self-defeating
    /// P8-AUDIT8-IOS-05 (audit F45): only real mismatches count. Cancel and the
    /// iOS biometry lockout do not — .systemCancel fires on every move to the
    /// background and must never feed the panic wipe. Cancelling before a
    /// mismatch therefore avoids the count; the LADON PIN step after a changed
    /// biometry set (routeAfterBiometricSuccess) is the guard against an
    /// enrolled foreign face, not this counter.
    /// - Backoff timestamp persisted to prevent clock manipulation
    private func handleAuthenticationFailure() {
        faceIDFailureCount += 1
        // H5 FIX: Persist to Keychain so app-kill doesn't reset brute-force counter
        BiometricAuthService.saveFailureCount(faceIDFailureCount)
        
        // FIX M-18: Persist next-allowed timestamp in Keychain to prevent bypass via app restart
        // FIX HIGH-20: Increased backoff cap from 60s to 3600s (1 hour)
        // 60s max allows ~60 attempts/hour; 3600s makes brute-force infeasible
        let backoffSeconds = min(3600.0, pow(2.0, Double(faceIDFailureCount - 1)))
        let nextAllowed = Date().timeIntervalSince1970 + backoffSeconds
        var nextAllowedBytes = nextAllowed.bitPattern.bigEndian
        let nextAllowedData = Data(bytes: &nextAllowedBytes, count: 8)
        // Note: backoff uses max 3600s; [weak self] not needed as self is singleton service
        // FIX A12-HIGH-2: kSecAttrAccessible removed from delete query — same bug
        // as SOCKS5 (A11 fix). Accessibility mismatch caused SecItemDelete to fail,
        // then SecItemAdd hit errSecDuplicateItem → backoff timestamp never persisted.
        // FIX AUDIT-MAR-2026-11: Atomic Update→Add pattern (crash-safe)
        // FIX AUDIT-R7-01: kSecAttrService added — without it, item survives emergency wipe
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: "app.ladon.messenger.authBackoffUntil",
            kSecAttrService as String: "app.ladon.messenger",
            kSecAttrSynchronizable as String: false
        ]
        let updateAttrs: [String: Any] = [
            kSecValueData as String: nextAllowedData,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = nextAllowedData
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            if addStatus != errSecSuccess {
                #if DEBUG
                print("[BiometricAuth] Keychain write failed for backoff: \(addStatus)")
                #endif
            }
        } else if updateStatus != errSecSuccess {
            #if DEBUG
            print("[BiometricAuth] Keychain update failed for backoff: \(updateStatus)")
            #endif
        }
        
        isAuthenticating = true  // Block UI during backoff
        unlockAvailableAt = Date(timeIntervalSince1970: nextAllowed)
        // P7-IOS-BUG-16: cancel any prior in-flight backoff task before
        // spawning a new one so we don't end up with multiple sleeps
        // racing to reset isAuthenticating to false at different times.
        backoffTask?.cancel()
        backoffTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(backoffSeconds))
            // If the sleep was cancelled (because the user succeeded via
            // another path or a newer failure superseded us), skip the
            // reset so we don't clobber the now-current state.
            if Task.isCancelled { return }
            await MainActor.run {
                self?.isAuthenticating = false
            }
        }
        
        #if DEBUG
        print("[BiometricAuth] ❌ Authentication failed - Failure count: \(faceIDFailureCount)")
        #endif
        
        // Trigger inactivity warning at bioFailsafeWarningThreshold failures
        if faceIDFailureCount == bioFailsafeWarningThreshold {
            #if DEBUG
            print("[BiometricAuth] ⚠️ BIO-FAILSAFE: \(bioFailsafeWarningThreshold) failures reached - Activating inactivity warning")
            #endif
            InactivityManager.shared.activateInactivityWarning()
        }
        
        // Trigger immediate panic at bioFailsafePanicThreshold failures
        if faceIDFailureCount >= bioFailsafePanicThreshold {
            #if DEBUG
            print("[BiometricAuth] 🔴 BIO-FAILSAFE: \(bioFailsafePanicThreshold) failures reached - TRIGGERING PANIC MODE")
            #endif
            InactivityManager.shared.triggerPanic()
        }
    }
    
    /// Reset Face ID failure count (called on successful authentication)
    func resetFaceIDFailures() {
        faceIDFailureCount = 0
        BiometricAuthService.saveFailureCount(0)
        // FIX AUDIT-21APR-LOW2: Clear stale backoff timestamp. Otherwise a user
        // who authenticated successfully would still be blocked on the next
        // authenticate() call by the old nextAllowed timestamp.
        BiometricAuthService.clearBackoffTimestamp()
        #if DEBUG
        print("[BiometricAuth] ✅ Face ID failure count reset")
        #endif
    }

    /// FIX AUDIT-21APR-LOW2: Remove persisted backoff timestamp from Keychain.
    /// Brute-force protection is unaffected — the failure counter is the source
    /// of truth (triggers warning at 5, panic at 10, backoff re-written on each
    /// new failure via atomic Update→Add).
    private static func clearBackoffTimestamp() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: "app.ladon.messenger.authBackoffUntil",
            kSecAttrService as String: "app.ladon.messenger",
            kSecAttrSynchronizable as String: false
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            #if DEBUG
            print("[BiometricAuth] Keychain delete failed for backoff: \(status)")
            #endif
        }
    }
    
    // MARK: - LADON PIN gate

    /// Face ID succeeded with `context`: open the app, or ask for the PIN
    /// (first time: set it; biometry changed: enter it).
    private func routeAfterBiometricSuccess(_ context: LAContext) {
        guard let current = Self.biometryStateHash(context) else {
            // Cannot happen after a successful biometric check; stay locked.
            authError = LanguageManager.localized("Authentication failed")
            isAuthenticated = false
            isLocked = true
            return
        }
        let hasPin: Bool
        let stored: Data?
        do {
            // Marks the account as one that used biometrics: it can never
            // create a PIN without them (routeWithoutBiometrics).
            try AppPinStore.markBiometricsUsed()
            hasPin = try AppPinStore.hasPin()
            stored = try AppPinStore.storedBiometryState()
        } catch {
            // Keychain unreadable: fail closed, nothing is unlocked.
            authError = LanguageManager.localized("Authentication failed")
            isAuthenticated = false
            isLocked = true
            return
        }
        let changed = stored.map { !$0.constantTimeEqual(AppPinStore.digest(current)) } ?? true
        if hasPin && !changed {
            completeUnlock(context)
            return
        }
        beginPinStep(hasPin ? .verify : .setup, reason: .biometryChanged,
                     context: context, stateHash: current)
    }

    /// Onboarding created this account's keys just now (no identity existed
    /// before): the first unlock may set the App PIN without biometrics.
    static func noteAccountCreated() {
        accountCreatedThisLaunch = true
    }

    /// No Face ID / Touch ID on this iPhone (not set up or not allowed): the
    /// App PIN stands in. A PIN can only be created here for an account that
    /// onboarding created in this launch and that never used biometrics —
    /// otherwise someone who switched Face ID off could set their own PIN
    /// (silent downgrade), so it stays locked.
    private func routeWithoutBiometrics() {
        let hasPin: Bool
        let stored: Data?
        let biometricsUsed: Bool
        do {
            hasPin = try AppPinStore.hasPin()
            stored = try AppPinStore.storedBiometryState()
            biometricsUsed = try AppPinStore.biometricsWereUsed()
        } catch {
            // Keychain unreadable: fail closed, nothing is unlocked.
            authError = LanguageManager.localized("Authentication failed")
            return
        }
        if hasPin {
            beginPinStep(.verify, reason: .biometryUnavailable, context: nil, stateHash: nil)
        } else if Self.accountCreatedThisLaunch && stored == nil && !biometricsUsed {
            beginPinStep(.setup, reason: .biometryUnavailable, context: nil, stateHash: nil)
        } else {
            authError = LanguageManager.localized("Face ID was turned off. Turn it back on in Settings to unlock.")
        }
    }

    private func beginPinStep(_ stage: PinStage, reason: PinReason, context: LAContext?, stateHash: Data?) {
        pinGeneration += 1
        pendingContext = context
        pendingStateHash = stateHash
        pinReason = reason
        pinError = nil
        authError = nil
        isCheckingPin = false
        pinStage = stage
        isAuthenticated = false
        isLocked = true
    }

    /// The unlock that used to follow every successful Face ID check.
    /// `context` is nil on the path without biometrics; KeyManager only
    /// holds it, no Keychain read depends on it.
    private func completeUnlock(_ context: LAContext?) {
        resetPinStep()
        isAuthenticated = true
        isLocked = false
        // FIX FACEID-RACE: Pass the ALREADY-AUTHENTICATED LAContext to KeyManager.
        // This prevents KeyManager from creating its own LAContext (which triggers
        // a SECOND Face ID prompt). The authenticated context also pre-populates
        // the key cache so all background tasks (provision, UAK, push) can sign
        // without any additional Face ID prompts.
        KeyManager.shared.setBiometricContext(context)
        authError = nil
        lastBackgroundTime = nil  // Reset timer after successful auth
        // The only place the dead man's switch is reset: proof of the owner,
        // not the mere opening of the app.
        InactivityManager.shared.resetInactivityTimer()
        #if DEBUG
        print("[BiometricAuth] Authentication successful")
        #endif
        // FIX PUSH-INIT: Notify app that biometric auth succeeded.
        // This triggers provisioning + push token registration + message fetch
        // on ALL paths (first launch, background return, lock screen unlock).
        // Previously, only the .background → .active path ran this flow,
        // so on first launch (.inactive → .active) the push token was never registered.
        NotificationCenter.default.post(name: .biometricAuthSuccess, object: nil)
    }

    private func resetPinStep() {
        pinGeneration += 1
        pinStage = .none
        pinError = nil
        isCheckingPin = false
        pendingContext = nil
        pendingStateHash = nil
    }

    /// After Face ID the step must hold its context and biometry state;
    /// without biometrics it holds neither.
    private var pinStepReady: Bool {
        pinReason == .biometryUnavailable || (pendingContext != nil && pendingStateHash != nil)
    }

    /// First PIN: at least six digits, entered twice.
    func submitNewPin(_ pin: String, confirm: String) async {
        guard pinStage == .setup, pinStepReady, !isCheckingPin else { return }
        if let problem = AppPinStore.validationError(pin: pin, confirm: confirm) {
            pinError = problem
            return
        }
        let generation = pinGeneration
        let context = pendingContext
        let state = pendingStateHash
        isCheckingPin = true
        do {
            try await AppPinStore.setPin(pin)
            guard pinGeneration == generation else { return }
            if let state { try AppPinStore.storeBiometryState(state) }
            AppPinStore.resetFailures()
            Self.accountCreatedThisLaunch = false
            completeUnlock(context)
        } catch {
            guard pinGeneration == generation else { return }
            isCheckingPin = false
            pinError = LanguageManager.localized("The PIN could not be saved. Please try again.")
        }
    }

    /// The PIN decides (Face ID changed, or no Face ID / Touch ID on this
    /// iPhone). Ten wrong PINs trigger the panic wipe.
    func submitPin(_ pin: String) async {
        guard pinStage == .verify, pinStepReady, !isCheckingPin, !pin.isEmpty else { return }
        let generation = pinGeneration
        let context = pendingContext
        let state = pendingStateHash
        isCheckingPin = true
        // Wait out a backoff that is still running (persisted, so quitting
        // the app does not skip it).
        let wait = AppPinStore.backoffRemaining()
        if wait > 0 { try? await Task.sleep(for: .seconds(wait)) }
        guard pinGeneration == generation else { return }
        let ok: Bool
        do {
            ok = try await AppPinStore.verify(pin)
        } catch {
            guard pinGeneration == generation else { return }
            isCheckingPin = false
            pinError = LanguageManager.localized("Authentication failed")
            return
        }
        guard pinGeneration == generation else { return }
        if ok {
            if let state {
                do { try AppPinStore.storeBiometryState(state) } catch {
                    isCheckingPin = false
                    pinError = LanguageManager.localized("Authentication failed")
                    return
                }
            }
            AppPinStore.resetFailures()
            completeUnlock(context)
            return
        }
        let failures = AppPinStore.recordFailure()
        isCheckingPin = false
        if failures >= Self.pinPanicThreshold {
            resetPinStep()
            InactivityManager.shared.triggerPanic()
            return
        }
        pinError = Self.wrongPinMessage(remaining: Self.pinPanicThreshold - failures)
    }

    /// "Wrong PIN" with the singular or plural form for the attempts left
    /// (English and German both have exactly these two forms).
    private static func wrongPinMessage(remaining: Int) -> String {
        remaining == 1
            ? LanguageManager.localized("Wrong PIN. 1 attempt left. After that, all keys and conversations on this device are deleted.")
            : String(format: LanguageManager.localized("Wrong PIN. %d attempts left. After that, all keys and conversations on this device are deleted."), remaining)
    }

    /// Settings: replace the PIN, authorised by the current one. Wrong
    /// current PINs count towards the same limit.
    static func changePin(current: String, new: String, confirm: String) async -> String? {
        if let problem = AppPinStore.validationError(pin: new, confirm: confirm) { return problem }
        let wait = AppPinStore.backoffRemaining()
        if wait > 0 { try? await Task.sleep(for: .seconds(wait)) }
        do {
            guard try await AppPinStore.verify(current) else {
                let failures = AppPinStore.recordFailure()
                if failures >= Self.pinPanicThreshold {
                    InactivityManager.shared.triggerPanic()
                    return LanguageManager.localized("Authentication failed")
                }
                return wrongPinMessage(remaining: Self.pinPanicThreshold - failures)
            }
            try await AppPinStore.setPin(new)
            AppPinStore.resetFailures()
            return nil
        } catch {
            return LanguageManager.localized("The PIN could not be saved. Please try again.")
        }
    }

    /// The enrolled-biometry state after a successful biometric evaluation.
    private static func biometryStateHash(_ context: LAContext) -> Data? {
        if #available(iOS 18.0, *) {
            return context.domainState.biometry.stateHash
        } else {
            return context.evaluatedPolicyDomainState
        }
    }

    func requiresAuthentication() -> Bool {
        // If never authenticated, require it
        if !isAuthenticated {
            isLocked = true
            return true
        }
        
        // If no background time recorded, don't require re-auth (inactive states)
        guard let backgroundTime = lastBackgroundTime else {
            return false
        }
        
        // Check if enough time has passed to require re-auth
        let timeInBackground = Date().timeIntervalSince(backgroundTime)
        if timeInBackground > authTimeoutSeconds {
            isLocked = true
            return true
        }
        
        // Within timeout window - no re-auth needed
        return false
    }
}

// MARK: - LADON PIN storage

/// The LADON PIN (Argon2id, m=64 MiB, t=3, p=4 — crypto-guard), the digest
/// of the enrolled-biometry state at the last unlock, and the PIN failure
/// counter with its backoff. All in the Keychain service
/// "app.ladon.messenger", this device only, available while unlocked — so
/// the panic wipe and the fresh-install wipe remove them with the rest.
enum AppPinStore {
    private static let service = "app.ladon.messenger"
    /// v2: RFC 9106 Argon2id (reference implementation, LadonArgon2).
    private static let pinAccount = "app.ladon.messenger.appPin.v2"
    /// Written on 13.10.2026 by the former non-conforming pure-Swift
    /// "Argon2id" — test devices only, never released. Removed on sight so
    /// such a device is simply asked to set its PIN again.
    private static let legacyPinAccount = "app.ladon.messenger.appPin"
    private static let biometryAccount = "app.ladon.messenger.biometryState"
    private static let biometricsUsedAccount = "app.ladon.messenger.biometricsUsed"
    private static let failuresAccount = "app.ladon.messenger.pinFailureCount"
    private static let backoffAccount = "app.ladon.messenger.pinBackoffUntil"
    private static let saltLen = 16
    private static let hashLen = 32

    enum StoreError: Error { case keychain(OSStatus), malformed, random }

    static func digest(_ state: Data) -> Data { Data(SHA256.hash(data: state)) }

    static func hasPin() throws -> Bool {
        delete(legacyPinAccount)
        return try read(pinAccount) != nil
    }

    static func storedBiometryState() throws -> Data? { try read(biometryAccount) }

    /// Written on every successful biometric unlock, PIN or not. An account
    /// with this marker never creates a PIN without biometrics.
    static func biometricsWereUsed() throws -> Bool { try read(biometricsUsedAccount) != nil }

    static func markBiometricsUsed() throws { try write(biometricsUsedAccount, Data([1])) }

    static func storeBiometryState(_ state: Data) throws {
        try write(biometryAccount, digest(state))
    }

    /// nil if acceptable, otherwise the (localized) reason.
    static func validationError(pin: String, confirm: String) -> String? {
        guard pin.count >= 6 else { return LanguageManager.localized("PIN must be at least 6 digits") }
        guard pin.allSatisfy({ ("0"..."9").contains($0) }) else {
            return LanguageManager.localized("PIN must contain only digits")
        }
        guard pin == confirm else { return LanguageManager.localized("PINs do not match") }
        return nil
    }

    static func setPin(_ pin: String) async throws {
        var salt = Data(count: saltLen)
        let status = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, saltLen, $0.baseAddress!) }
        guard status == errSecSuccess else { throw StoreError.random }
        var derived = try await derive(pin, salt: salt)
        defer { derived.securelyWipe() }
        try write(pinAccount, salt + derived)
    }

    static func verify(_ pin: String) async throws -> Bool {
        guard let stored = try read(pinAccount), stored.count == saltLen + hashLen else {
            throw StoreError.malformed
        }
        var derived = try await derive(pin, salt: Data(stored.prefix(saltLen)))
        defer { derived.securelyWipe() }
        return derived.constantTimeEqual(Data(stored.suffix(hashLen)))
    }

    /// Argon2id off the main actor (64 MiB, ~1 s on a phone).
    /// The PIN arrives as a String from a SecureField; like RegLock before
    /// (FIX MED-A8) its bytes cannot be reliably wiped — copy-on-write would
    /// zero only a copy — so no wipe is pretended here.
    private static func derive(_ pin: String, salt: Data) async throws -> Data {
        let input = Data(pin.utf8)
        return try await Task.detached(priority: .userInitiated) {
            try Argon2id.hash(password: input, salt: salt, timeCost: 3,
                              memoryCost: 65536, parallelism: 4, outputLength: UInt32(hashLen))
        }.value
    }

    /// Count a wrong PIN; returns the new count. Persists an exponential
    /// backoff (capped at one hour), so quitting the app does not skip it.
    static func recordFailure() -> Int {
        let current = (try? read(failuresAccount)).flatMap { $0 }.flatMap { d -> Int? in
            d.count == 4 ? Int(d.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }) : nil
        } ?? 0
        let next = current + 1
        var value = Int32(next)
        try? write(failuresAccount, Data(bytes: &value, count: 4))
        let until = Date().timeIntervalSince1970 + min(3600, pow(2, Double(next - 1)))
        var bits = until.bitPattern.bigEndian
        try? write(backoffAccount, Data(bytes: &bits, count: 8))
        return next
    }

    static func backoffRemaining() -> TimeInterval {
        guard let d = (try? read(backoffAccount)).flatMap({ $0 }), d.count == 8 else { return 0 }
        let until = Double(bitPattern: d.withUnsafeBytes { $0.loadUnaligned(as: UInt64.self) }.bigEndian)
        return min(3600, max(0, until - Date().timeIntervalSince1970))
    }

    static func resetFailures() {
        delete(failuresAccount)
        delete(backoffAccount)
    }

    // MARK: Keychain

    private static func baseQuery(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecAttrSynchronizable as String: false]
    }

    private static func read(_ account: String) throws -> Data? {
        var q = baseQuery(account)
        q[kSecReturnData as String] = true
        var result: AnyObject?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw StoreError.keychain(status) }
        return data
    }

    private static func write(_ account: String, _ data: Data) throws {
        let q = baseQuery(account)
        let update = SecItemUpdate(q as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if update == errSecSuccess { return }
        guard update == errSecItemNotFound else { throw StoreError.keychain(update) }
        var add = q
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw StoreError.keychain(status) }
    }

    private static func delete(_ account: String) {
        _ = SecItemDelete(baseQuery(account) as CFDictionary)
    }
}

/// Lock screen view
struct BiometricLockView: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @Environment(\.locale) private var locale
    @ObservedObject var authService: BiometricAuthService

    /// Without Face ID / Touch ID the button names the App PIN, never the
    /// device passcode (which is never asked for).
    private var usesAppPin: Bool { authService.biometricType == BiometricAuthService.appPinUnlock }
    private var unlockTitle: LocalizedStringKey {
        usesAppPin ? "Unlock with App PIN" : "Unlock with \(authService.biometricType)"
    }
    private var unlockSymbol: String {
        if usesAppPin { return "lock" }
        return authService.biometricType == "Face ID" ? "faceid" : "touchid"
    }

    /// During a backoff the unlock button does nothing: say how long to wait.
    @ViewBuilder private var backoffNote: some View {
        if let until = authService.unlockAvailableAt {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let remaining = until.timeIntervalSince(context.date)
                if remaining > 0 {
                    Text("Try again in \(Duration.seconds(remaining.rounded(.up)).formatted(.units(allowed: [.hours, .minutes, .seconds], width: .wide, maximumUnitCount: 2).locale(locale)))")
                        .font(.manrope(14, relativeTo: .footnote))
                        .monospacedDigit()
                        .foregroundColor(LadonTheme.textSecondary)
                        .multilineTextAlignment(.center)
                }
            }
        }
    }
    
    var body: some View {
        ZStack {
            MeshBackground()

            if authService.pinStage != .none {
                PinStepView(authService: authService)
            } else {
                content
            }
        }
        // VoiceOver: unlock and PIN errors are spoken, not only shown.
        .onChange(of: authService.authError) { _, error in
            if let error { AccessibilityNotification.Announcement(error).post() }
        }
        .onChange(of: authService.pinError) { _, error in
            if let error { AccessibilityNotification.Announcement(error).post() }
        }
    }

    /// ladon.app: lock badge, "Locked", lead, green pill at the bottom.
    /// Generic text on purpose — nothing names the app (FIX A12-LOW-6).
    private var content: some View {
        VStack(spacing: 0) {
            Spacer()
            LadonStatusBadge(systemImage: "lock")
            LadonStatusText(title: "Locked", lead: "Authenticate to continue")
                .padding(.top, 22)
            if let error = authService.authError {
                Text(error)
                    .font(.manrope(14, relativeTo: .footnote))
                    .foregroundColor(LadonTheme.coralInk)
                    .multilineTextAlignment(.center)
                    .padding(.top, 14)
            }
            backoffNote
                .padding(.top, 10)
            Spacer()
            PairingPrimaryButton(title: unlockTitle, systemImage: unlockSymbol) {
                Task { await authService.authenticate(userInitiated: true) }
            }
        }
        .padding(.horizontal, 24)
        .padding(.bottom, 12)
    }
}

// MARK: - LADON PIN step

/// The PIN step on the lock screen: set the PIN (first unlock) or enter it
/// (Face ID changed). Built from the lock screen's own parts — status
/// badge and text, the pairing name field's look, the primary pill.
private struct PinStepView: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @ObservedObject var authService: BiometricAuthService
    @StateObject private var secrets = PinSecretState()
    @FocusState private var focusedField: Int?

    private var isSetup: Bool { authService.pinStage == .setup }
    /// The PIN stands in for Face ID / Touch ID: a normal unlock, no warning.
    private var withoutBiometrics: Bool { authService.pinReason == .biometryUnavailable }

    private var title: LocalizedStringKey {
        if isSetup { return "Set your App PIN" }
        return withoutBiometrics ? "Enter your App PIN" : "Face ID has changed"
    }

    private var lead: LocalizedStringKey {
        switch (isSetup, withoutBiometrics) {
        case (true, true): "Face ID and Touch ID are not set up on this iPhone, so this PIN unlocks the app."
        case (true, false): "You'll need it if Face ID changes on this iPhone."
        case (false, true): "Face ID and Touch ID are not available on this iPhone. Enter your App PIN to continue."
        case (false, false): "Enter your App PIN to continue."
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            Spacer()
            LadonStatusBadge(systemImage: isSetup || withoutBiometrics ? "lock" : "faceid",
                             tint: isSetup || withoutBiometrics ? .green : .coral)
            LadonStatusText(title: title, lead: lead)
                .padding(.top, 22)
            VStack(spacing: 12) {
                PinField(placeholder: isSetup ? "Enter PIN (min 6 digits)" : "App PIN", text: $secrets.pin)
                    .focused($focusedField, equals: 0)
                if isSetup {
                    PinField(placeholder: "Confirm PIN", text: $secrets.confirm)
                        .focused($focusedField, equals: 1)
                }
            }
            .padding(.top, 28)
            if isSetup {
                Text("After \(BiometricAuthService.pinPanicThreshold) wrong entries, all keys and conversations on this device are deleted.")
                    .font(.manrope(13, relativeTo: .footnote))
                    .foregroundColor(LadonTheme.textSecondary)
                    .multilineTextAlignment(.center)
                    .padding(.top, 12)
            }
            if let error = authService.pinError {
                Text(error)
                    .font(.manrope(14, relativeTo: .footnote))
                    .foregroundColor(LadonTheme.coralInk)
                    .multilineTextAlignment(.center)
                    .padding(.top, 14)
            }
            Spacer()
            PairingPrimaryButton(title: "Continue", systemImage: "lock.open",
                                 isBusy: authService.isCheckingPin) {
                submit()
            }
            .disabled(secrets.pin.count < 6 || (isSetup && secrets.confirm.count < 6) || authService.isCheckingPin)
        }
        .padding(.horizontal, 24)
        .padding(.bottom, 12)
        .onAppear { focusedField = 0 }
        .onChange(of: authService.pinStage) { _, _ in secrets.wipe() }
        .onDisappear { secrets.wipe() }
    }

    private func submit() {
        let pin = secrets.pin
        let confirm = secrets.confirm
        secrets.wipe()
        focusedField = 0
        Task {
            if isSetup {
                await authService.submitNewPin(pin, confirm: confirm)
            } else {
                await authService.submitPin(pin)
            }
        }
    }
}

/// A PIN field in the look of the pairing name field: card fill, 16 pt
/// corners, 14 % hairline.
private struct PinField: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    let placeholder: LocalizedStringKey
    @Binding var text: String

    var body: some View {
        SecureField(placeholder, text: $text)
            .keyboardType(.numberPad)
            .privacySensitive()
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
}

/// PIN entry held only while typing (same caveat as RegLock, FIX MED-A8:
/// Swift Strings cannot be reliably wiped; the references are dropped).
final class PinSecretState: ObservableObject {
    @Published var pin: String = ""
    @Published var confirm: String = ""
    @Published var current: String = ""
    deinit { pin = ""; confirm = ""; current = "" }
    func wipe() { pin = ""; confirm = ""; current = "" }
}
