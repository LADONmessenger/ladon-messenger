//  SubscriptionManager.swift
//  LADON messenger — the subscription (StoreKit 2).
//
//  Model (decided 20.12.2026): one auto-renewable subscription group with a
//  monthly and a yearly product. The free trial is the App Store Connect
//  introductory offer of each product (one per Apple Account and group), so
//  no trial clock lives here. Without an active entitlement the app shows
//  only the paywall.
//
//  StoreKit talks to Apple directly, not through Tor; the paywall says so.
//  No server of ours is involved: the entitlement comes from the signed
//  transactions StoreKit keeps on the device.
//
//  Fail-closed: an unverified transaction never grants access.
//
//  Without access the app also runs no network of its own
//  (PaywallNetworkGate, below).

import os
import Security
import StoreKit
import SwiftUI

@MainActor
final class SubscriptionManager: ObservableObject {
    static let shared = SubscriptionManager()

    /// Must match the product IDs in App Store Connect exactly.
    static let monthlyProductID = "app.ladon.messenger.pro.monthly.2026"
    static let yearlyProductID = "app.ladon.messenger.pro.yearly"
    static let productIDs: Set<String> = [monthlyProductID, yearlyProductID]

    enum Message {
        case purchaseFailed, purchasePending, unverified, restoreFailed, nothingToRestore

        var text: LocalizedStringKey {
            switch self {
            case .purchaseFailed: "The purchase could not be completed."
            case .purchasePending: "The purchase is waiting for approval."
            case .unverified: "The purchase could not be verified."
            case .restoreFailed: "Purchases could not be restored."
            case .nothingToRestore: "No active subscription was found for this Apple Account."
            }
        }
    }

    @Published private(set) var hasAccess = false
    /// False until the first entitlement check is done, so a subscriber never
    /// sees the paywall flash on a cold start.
    @Published private(set) var entitlementChecked = false
    @Published private(set) var monthly: Product?
    @Published private(set) var yearly: Product?
    /// Whether this Apple Account can still get the free trial. Trial texts
    /// are shown only when true; otherwise the plain price.
    @Published private(set) var trialEligible = false
    @Published private(set) var isLoadingProducts = false
    @Published private(set) var productsUnavailable = false
    @Published private(set) var busy = false
    @Published var message: Message?

    private var updatesTask: Task<Void, Never>?
    private var expiryTask: Task<Void, Never>?
    private var activeObserver: NSObjectProtocol?
    /// Only the newest of overlapping entitlement checks may write its result.
    private var refreshGeneration = 0
    /// The last check saw a transaction of ours that failed verification.
    private var sawUnverified = false

    private init() {
        PaywallNetworkGate.restoreCachedState()
        // Renewals, refunds, Ask to Buy approvals and purchases on another
        // device arrive here, outside an explicit purchase.
        updatesTask = Task { [weak self] in
            for await update in StoreKit.Transaction.updates {
                await self?.handle(update)
            }
        }
        activeObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in await self?.refreshEntitlement() }
        }
        Task { await refreshEntitlement() }
    }

    // MARK: - Products

    func loadProducts() async {
        guard !isLoadingProducts else { return }
        isLoadingProducts = true
        defer { isLoadingProducts = false }
        do {
            let products = try await Product.products(for: Self.productIDs)
            monthly = products.first { $0.id == Self.monthlyProductID }
            yearly = products.first { $0.id == Self.yearlyProductID }
            productsUnavailable = monthly == nil && yearly == nil
            if let info = (monthly ?? yearly)?.subscription {
                trialEligible = await info.isEligibleForIntroOffer
            } else {
                trialEligible = false
            }
        } catch {
            productsUnavailable = true
            trialEligible = false
            SecureLogger.error("[Subscription] loading products failed")
        }
    }

    /// Days of the free trial, if the product has one and this account can
    /// still get it. App Store Connect sets it to one week.
    func trialDays(of product: Product) -> Int? {
        guard trialEligible,
              let offer = product.subscription?.introductoryOffer,
              offer.paymentMode == .freeTrial else { return nil }
        switch offer.period.unit {
        case .day: return offer.period.value
        case .week: return offer.period.value * 7
        default: return nil
        }
    }

    // MARK: - Purchase / restore

    func purchase(_ product: Product) async {
        busy = true
        defer { busy = false }
        message = nil
        do {
            switch try await product.purchase() {
            case .success(let verification):
                if case .unverified = verification { message = .unverified }
                await handle(verification)
            case .pending:
                // Ask to Buy or bank confirmation: the transaction arrives
                // later through Transaction.updates.
                message = .purchasePending
            case .userCancelled:
                break
            @unknown default:
                break
            }
        } catch {
            message = .purchaseFailed
        }
    }

    /// The user-invoked restore Apple requires. AppStore.sync() asks the
    /// user to sign in, so it runs only from this button.
    func restore() async {
        busy = true
        defer { busy = false }
        message = nil
        do {
            try await AppStore.sync()
            await refreshEntitlement()
            if !hasAccess { message = sawUnverified ? .unverified : .nothingToRestore }
        } catch StoreKitError.userCancelled {
            // The user closed the sign-in sheet: nothing to report.
        } catch {
            message = .restoreFailed
        }
    }

    // MARK: - Entitlement

    /// currentEntitlements holds the latest transaction of each subscription
    /// that is active or in the billing grace period; expired subscriptions
    /// and billing retry without grace are not in it. Refunds and revoked
    /// Family Sharing carry a revocationDate.
    func refreshEntitlement() async {
        refreshGeneration += 1
        let generation = refreshGeneration
        var active = false
        var unverified = false
        var latestExpiry: Date?
        for await result in StoreKit.Transaction.currentEntitlements {
            guard case .verified(let transaction) = result else {
                if Self.productIDs.contains(result.unsafePayloadValue.productID) { unverified = true }
                continue
            }
            guard Self.productIDs.contains(transaction.productID),
                  transaction.revocationDate == nil else { continue }
            active = true
            if let expiry = transaction.expirationDate {
                latestExpiry = max(latestExpiry ?? expiry, expiry)
            }
        }
        guard generation == refreshGeneration else { return }
        sawUnverified = unverified
        hasAccess = active
        entitlementChecked = true
        PaywallNetworkGate.record(hasAccess: active, until: latestExpiry)
        scheduleRecheck(at: latestExpiry)
    }

    /// Re-check two minutes after the current period ends while the app
    /// stays open, so a renewal (which arrives through Transaction.updates,
    /// often a little after the period ends) is not mistaken for a lapse.
    /// No timer for a period already past (billing grace period): the
    /// foreground check and Transaction.updates cover that.
    private func scheduleRecheck(at date: Date?) {
        expiryTask?.cancel()
        guard let date, date > .now else { return }
        expiryTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(date.timeIntervalSinceNow + 120))
            guard !Task.isCancelled else { return }
            await self?.refreshEntitlement()
        }
    }

    private func handle(_ verification: VerificationResult<StoreKit.Transaction>) async {
        guard case .verified(let transaction) = verification else { return }
        await transaction.finish()
        await refreshEntitlement()
        if hasAccess { message = nil }
    }
}

// MARK: - Network gate

/// The paywall's network gate (decision 20.12.2026): without an active
/// subscription the app runs no Tor, no lanes (fetch, cover traffic) and no
/// push registration — no load on the relays, no battery drain. At launch it
/// takes the last StoreKit result (cached); without one it stays closed until
/// StoreKit has answered, so a locked app never starts Tor only to park it
/// again. StoreKit talks to Apple directly and does not depend on it; the
/// panic wipe is local.
///
/// Every place that starts or resumes networking checks `isOpen`:
/// TorController.startTor/ensureUsable, the foreground return (LadonApp),
/// V2SessionManager and the push wake. Readable from any isolation.
enum PaywallNetworkGate {
    /// nil until the first entitlement check, then whether access was granted.
    private static let access = OSAllocatedUnfairLock<Bool?>(initialState: nil)

    static var isOpen: Bool { access.withLock { $0 == true } }

    /// For a push that launched the app: wait until StoreKit has answered
    /// (a local check, no network), then whether networking is allowed.
    static func waitForDecision(timeout: TimeInterval) async -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while access.withLock({ $0 }) == nil, Date() < deadline {
            try? await Task.sleep(for: .milliseconds(100))
        }
        return isOpen
    }

    /// Every StoreKit result: kept for the next launch, then applied.
    @MainActor fileprivate static func record(hasAccess: Bool, until expiry: Date?) {
        saveCache(CachedAccess(access: hasAccess, until: expiry))
        update(hasAccess: hasAccess)
    }

    /// Before StoreKit has answered, the last result: a push that wakes a
    /// locked phone may get no StoreKit answer in time, and a subscriber's
    /// fetch must not depend on it. Access only until the cached period end;
    /// a device the paywall locked stays closed until StoreKit grants access.
    @MainActor fileprivate static func restoreCachedState() {
        guard access.withLock({ $0 }) == nil, let cached = loadCache() else { return }
        let open = cached.access && (cached.until.map { $0 > Date() } ?? false)
        SecureLogger.torDiag("[PAYWALL] initial state from cache: \(open ? "open" : "closed")")
        update(hasAccess: open)
    }

    /// Called with every entitlement result; acts only on a change. Lock:
    /// the lanes stop and Tor parks as for the background. Access: Tor starts,
    /// or wakes as on a foreground return; its reconnect rebuilds the lanes.
    @MainActor fileprivate static func update(hasAccess: Bool) {
        let previous = access.withLock { state -> Bool? in
            defer { state = hasAccess }
            return state
        }
        guard previous != hasAccess else { return }
        if hasAccess {
            SecureLogger.torDiag("[PAYWALL] access — \(previous == nil ? "starting" : "resuming") network")
            Task { @MainActor in
                guard isOpen else { return }
                if !TorController.shared.isRunning {
                    await TorManager.shared.startTor()
                } else if UIApplication.shared.applicationState != .background {
                    // Never unpark in the background: iOS freezes it halfway.
                    // There a push wake or the next foreground return does it.
                    await TorManager.shared.verifyCircuitAfterBackgroundReturn()
                }
            }
        } else if previous == nil {
            SecureLogger.torDiag("[PAYWALL] locked — network not started")
        } else {
            SecureLogger.torDiag("[PAYWALL] locked — parking network")
            Task { await V2SessionManager.shared.pauseForPaywall() }
            Task { @MainActor in await TorController.shared.parkForPaywall() }
        }
    }

    // MARK: Cache

    /// Whether access was granted and until when — no account or
    /// transaction data. Keychain, readable after the first unlock (like the
    /// push wake); removed by the panic wipe (service app.ladon.messenger).
    private struct CachedAccess: Codable {
        let access: Bool
        let until: Date?
    }

    private static let cacheQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "app.ladon.messenger",
        kSecAttrAccount as String: "paywall_access_cache",
    ]

    private static func saveCache(_ value: CachedAccess) {
        guard let data = try? JSONEncoder().encode(value) else { return }
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        var status = SecItemUpdate(cacheQuery as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(cacheQuery.merging(attributes) { $1 } as CFDictionary, nil)
        }
        if status != errSecSuccess {
            SecureLogger.error("[Subscription] access cache not stored: \(status)")
        }
    }

    private static func loadCache() -> CachedAccess? {
        var query = cacheQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(CachedAccess.self, from: data)
    }
}
