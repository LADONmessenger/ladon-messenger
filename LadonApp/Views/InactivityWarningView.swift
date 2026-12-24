import SwiftUI

struct InactivityWarningView: View {
    // Creates the dependency that makes this view repaint when the
    // appearance changes. LadonTheme's colours are static reads, so
    // without it SwiftUI sees no reason to call body again and the view
    // keeps the previous mode's colours. Unused on purpose.
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @EnvironmentObject var inactivityManager: InactivityManager
    @EnvironmentObject var biometricAuth: BiometricAuthService
    @State private var showConfirmation = false
    @State private var showBiometricForDestroy = false
    /// The unlock started on this screen. With the App PIN (Face ID changed
    /// or not available) the unlock completes after `authenticate()` returns,
    /// so the action runs once `isAuthenticated` turns true.
    private enum PendingUnlock { case reset, destroy }
    @State private var pendingUnlock: PendingUnlock?
    
    // FIX F-04: Bucketed inactivity display — prevents precise last-active time leakage
    private static func bucketedInactivityDisplay(_ days: Int) -> LocalizedStringKey {
        switch days {
        case 0...1: return "Recently"
        case 2...3: return "A few days"
        case 4...7: return "Several days"
        case 8...14: return "Over a week"
        case 15...30: return "Over two weeks"
        default: return "Over a month"
        }
    }
    
    var body: some View {
        ZStack {
            // Brand mesh background — same look as Settings/Tor
            MeshBackground()

            content
        }
        .alert("Start panic wipe now?", isPresented: $showConfirmation) {
            Button("Erase", role: .destructive) {
                // FIX MED-8: Re-verify biometric auth at use-time (eliminates TOCTOU gap)
                // Between showing the dialog and pressing DESTROY, auth may have expired
                guard biometricAuth.isAuthenticated && !biometricAuth.isLocked else { return }
                // IW-03 FIX: Call executePanicMode() directly instead of posting notification
                // Direct call cannot be intercepted, suppressed, or spoofed
                executePanicMode()
            }
            Button("Cancel", role: .cancel) { }
        } message: {
            Text("This will permanently destroy all encryption keys and conversations. To use LADON messenger again, you then have to delete the app and install it again. Your subscription keeps running until you cancel it. This action cannot be undone.")
        }
        .onChange(of: biometricAuth.isAuthenticated) { _, authenticated in
            if authenticated { finishPendingUnlock() }
        }
    }
    
    /// ladon.app: coral eyebrow, title, countdown card, coral banner,
    /// green / coral-ghost pills.
    private var content: some View {
        VStack(spacing: 0) {
            Spacer(minLength: 12)
            LadonEyebrow(text: "Dead Man's Switch", color: LadonTheme.coralInk)
            Text("LADON messenger was not unlocked")
                .font(.manrope(30, .extrabold, relativeTo: .largeTitle))
                .tracking(LadonTheme.titleTracking(30))
                .foregroundColor(LadonTheme.textPrimary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 12)
            HStack(spacing: 4) {
                Text("Inactive for:")
                    .foregroundColor(LadonTheme.textSecondary)
                // FIX F-04: bucketed display — no precise last-active time.
                Text(Self.bucketedInactivityDisplay(inactivityManager.daysSinceLastActive))
                    .fontWeight(.bold)
                    .foregroundColor(LadonTheme.textPrimary)
            }
            .font(.manrope(15, relativeTo: .subheadline))
            .padding(.top, 10)

            VStack(spacing: 8) {
                Text("If LADON messenger is not unlocked in time, all encryption keys and conversations on this device are permanently deleted. Time left:")
                    .font(.manrope(13, relativeTo: .footnote))
                    .foregroundColor(LadonTheme.textSecondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                Text(inactivityManager.formattedCountdown())
                    .font(.jbMono(40, .medium))
                    .monospacedDigit()
                    .foregroundColor(LadonTheme.coralInk)
                Text("Hours : Minutes : Seconds")
                    .font(.jbMono(10.5, relativeTo: .caption2))
                    .tracking(1.05)
                    .textCase(.uppercase)
                    .foregroundColor(LadonTheme.textSecondary)
            }
            .padding(.vertical, 18)
            .padding(.horizontal, 20)
            .frame(maxWidth: .infinity)
            .background(LadonCardBackground())
            .padding(.top, 18)

            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "exclamationmark.triangle")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(LadonTheme.coralInk)
                    .padding(.top, 2)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Irreversible action")
                        .font(.manrope(14.5, .bold, relativeTo: .subheadline))
                        .foregroundColor(LadonTheme.textPrimary)
                    Text("This action cannot be undone. LADON messenger's keys are destroyed. To use it again, you then have to delete the app and install it again.")
                        .font(.manrope(14, relativeTo: .footnote))
                        .foregroundColor(LadonTheme.textPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .padding(.vertical, 12)
            .padding(.horizontal, 14)
            .background(RoundedRectangle(cornerRadius: 18, style: .continuous)
                .fill(LadonTheme.coral.opacity(0.14)))
            .padding(.top, 12)

            Spacer(minLength: 12)

            PairingPrimaryButton(title: "Unlock to stop the countdown", systemImage: "lock.open", action: unlockToReset)
            // FIX HIGH-162: Emergency Destroy requires biometric auth first.
            Button(action: requestEmergencyDestroy) {
                Label("Panic wipe now", systemImage: "exclamationmark.triangle")
                    .font(.manrope(15.2, .bold, relativeTo: .subheadline))
                    .foregroundColor(LadonTheme.coralInk)
                    .frame(maxWidth: .infinity)
                    .padding(13)
                    .background(GhostPillBackground())
            }
            .buttonStyle(.plain)
            .padding(.top, 10)
        }
        .padding(.horizontal, 24)
        .padding(.bottom, 8)
    }

    // FIX HIGH-162: Emergency Destroy requires biometric auth first
    // Prevents DoS attack where attacker with brief physical access destroys all data
    private func requestEmergencyDestroy() {
        showBiometricForDestroy = true
        pendingUnlock = .destroy
        Task {
            await biometricAuth.authenticate(userInitiated: true)
            finishPendingUnlock()
            showBiometricForDestroy = false
        }
    }

    private func unlockToReset() {
        pendingUnlock = .reset
        Task {
            await biometricAuth.authenticate(userInitiated: true)
            finishPendingUnlock()
        }
    }

    /// Runs the action asked for on this screen once the owner is unlocked.
    private func finishPendingUnlock() {
        guard let action = pendingUnlock,
              biometricAuth.isAuthenticated && !biometricAuth.isLocked else { return }
        pendingUnlock = nil
        switch action {
        case .reset: inactivityManager.dismissWarning(biometricAuth: biometricAuth)
        case .destroy: showConfirmation = true
        }
    }
    
    // FIX L1: Dead dismissWarning() removed — eliminates biometric bypass risk in future refactoring
}

#Preview {
    InactivityWarningView()
        .environmentObject(InactivityManager.shared)
        .environmentObject(BiometricAuthService())
}
