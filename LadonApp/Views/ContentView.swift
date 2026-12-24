import SwiftUI

struct ContentView: View {
    // Creates the dependency that makes this view repaint when the
    // appearance changes. LadonTheme's colours are static reads, so
    // without it SwiftUI sees no reason to call body again and the view
    // keeps the previous mode's colours. Unused on purpose.
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @EnvironmentObject var appState: AppState
    @State private var isScreenCaptured = false
    @StateObject private var inactivityManager = InactivityManager.shared
    @ObservedObject private var subscription = SubscriptionManager.shared
    @State private var showScreenshotBlockedAlert = false
    /// Measured height of the tab pill (incl. its bottom padding).
    @State private var tabPillHeight: CGFloat = 0

    /// Room for the tab pill at the bottom of every tab screen — the pill's
    /// measured height while it is shown, none while a chat is open (the pill
    /// is hidden there).
    private var pillClearance: CGFloat {
        guard !(appState.selectedTab == 0 && appState.isChatOpen) else { return 0 }
        return tabPillHeight
    }

    var body: some View {
        ZStack {
            LadonTheme.background.ignoresSafeArea()
            Group {
                if appState.isAuthenticated && !subscription.hasAccess {
                    // Paid subscription (decision 20.12.2026): without an active
                    // one only the paywall shows. Until StoreKit has answered,
                    // the plain background, so a subscriber never sees it flash.
                    if subscription.entitlementChecked {
                        PaywallView()
                    } else {
                        MeshBackground().ignoresSafeArea()
                    }
                } else if appState.isAuthenticated {
                    TabView(selection: $appState.selectedTab) {
                        ConversationListView()
                            .tabEntrance(tag: 0, selection: appState.selectedTab)
                            .tabItem {
                                Label("Messages", systemImage: "message.fill")
                            }
                            .tag(0)
                            .toolbar(.hidden, for: .tabBar)
                            .background(TabPillClearance(bottom: pillClearance))

                        CallsView()
                            .tabEntrance(tag: 1, selection: appState.selectedTab)
                            .tabItem {
                                Label("Calls", systemImage: "phone.fill")
                            }
                            .tag(1)
                            .toolbar(.hidden, for: .tabBar)
                            .background(TabPillClearance(bottom: pillClearance))

                        SecurityView()
                            .tabEntrance(tag: 2, selection: appState.selectedTab)
                            .tabItem {
                                Label("Security", systemImage: "lock.shield.fill")
                            }
                            .tag(2)
                            .toolbar(.hidden, for: .tabBar)
                            .background(TabPillClearance(bottom: pillClearance))

                        SettingsView()
                            .tabEntrance(tag: 3, selection: appState.selectedTab)
                            .tabItem {
                                Label("Settings", systemImage: "gear")
                            }
                            .tag(3)
                            .toolbar(.hidden, for: .tabBar)
                            .background(TabPillClearance(bottom: pillClearance))
                    }
                    .tint(LadonTheme.greenDeep)
                    // ladon.app: our own glass pill replaces the system tab bar.
                    // As a safe-area inset, content keeps clear of it and
                    // scrolls beneath it.
                    .safeAreaInset(edge: .bottom, spacing: 0) {
                        if !(appState.selectedTab == 0 && appState.isChatOpen) {
                            LadonTabPill(selection: $appState.selectedTab)
                                .padding(.horizontal, 16)
                                .padding(.bottom, 4)
                                .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { tabPillHeight = $0 }
                        }
                    }
                } else {
                    OnboardingView()
                }
            }
            // Show inactivity warning if triggered
            if inactivityManager.showInactivityWarning {
                InactivityWarningView()
                    .environmentObject(inactivityManager)
            }
            
            // Blur overlay when screen is being captured/recorded
            if isScreenCaptured {
                LadonContentHiddenView(title: "Screen Recording Detected",
                                       lead: "For security, content is hidden during screen recording or mirroring")
                    .transition(.opacity)
            }
        }
        .onAppear {
            // SM-M9 FIX: Use onReceive instead of addObserver to avoid observer leak
            // The inactivity timer is reset only after a successful unlock
            // (BiometricAuthService.completeUnlock), never on appear.
            // Check initial state
            isScreenCaptured = UIScreen.main.isCaptured
        }
        .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
            // The cover must stand at once when capture starts; only hiding it may fade.
            if UIScreen.main.isCaptured {
                isScreenCaptured = true
            } else {
                withAnimation(.easeOut(duration: 0.2)) {
                    isScreenCaptured = false
                }
            }
            #if DEBUG
            print("[Security] Screen capture status: \(UIScreen.main.isCaptured)")
            #endif
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.userDidTakeScreenshotNotification)) { _ in
            withAnimation(.easeInOut(duration: 0.25)) {
                showScreenshotBlockedAlert = true
            }
        }
        .overlay {
            if showScreenshotBlockedAlert {
                screenshotBlocked
            }
        }
    }

    /// ladon.app: dim, 28 pt card, coral badge, green "OK" pill.
    private var screenshotBlocked: some View {
        ZStack {
            LadonTheme.scrim(0.38)
                .ignoresSafeArea()
            VStack(spacing: 0) {
                LadonStatusBadge(systemImage: "exclamationmark.triangle", tint: .coral, size: 64)
                Text("Screenshot blocked")
                    .font(.manrope(21, .extrabold, relativeTo: .title2))
                    .tracking(LadonTheme.titleTracking(21) * 0.6)
                    .foregroundColor(LadonTheme.textPrimary)
                    .padding(.top, 14)
                Text("For security reasons, screenshots of chat conversations and sensitive information are not possible.")
                    .font(.manrope(15, relativeTo: .subheadline))
                    .foregroundColor(LadonTheme.textSecondary)
                    .lineSpacing(3)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 8)
                Button {
                    withAnimation(.easeInOut(duration: 0.3)) {
                        showScreenshotBlockedAlert = false
                    }
                } label: {
                    Text("OK")
                        .font(.manrope(15.2, .bold, relativeTo: .headline))
                        .foregroundColor(LadonTheme.onGreen)
                        .frame(maxWidth: .infinity)
                        .padding(14)
                        .background(PrimaryPillBackground())
                }
                .buttonStyle(.plain)
                .padding(.top, 18)
            }
            .padding(24)
            .background(LadonCardBackground(cornerRadius: 28, elevated: true))
            .padding(.horizontal, 32)
            .transition(.scale.combined(with: .opacity))
        }
        .transition(.opacity)
    }
    
}

struct OnboardingView: View {
    // Creates the dependency that makes this view repaint when the
    // appearance changes. LadonTheme's colours are static reads, so
    // without it SwiftUI sees no reason to call body again and the view
    // keeps the previous mode's colours. Unused on purpose.
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @EnvironmentObject var appState: AppState
    @State private var isGeneratingKeys = false
    @State private var keygenError: String?
    @State private var currentPage = 0
    /// The window's safe-area insets, measured by SwiftUI (see `body`).
    @State private var safeInsets = EdgeInsets()
    #if DEBUG
    /// DEBUG-only onboarding preview (Settings): "Get started" calls this and
    /// returns — no identity keys are generated. Never compiled into Release.
    var debugPreviewDismiss: (() -> Void)? = nil
    #endif
    
    private let totalPages = 7
    
    var body: some View {
        ZStack {
            MeshBackground()

            TabView(selection: $currentPage) {
                // ── Screen 1: Welcome ── (the design's welcome screen,
                // no intro animation — maintainer, 01.10.2026)
                welcomePage
                    .tag(0)

                // Screens 2-7: the approved preview
                // (artifact "LADON messenger Onboarding", 01.10.2026).
                onboardingPages
            }
            .tabViewStyle(.page(indexDisplayMode: .never))
            .animation(.easeInOut(duration: 0.3), value: currentPage)
            // Full-screen pages; each adds the window insets by hand.
            .ignoresSafeArea()
            
            // Skip button (screens 2-6) — jumps to the last page. The notice
            // (screen 2) comes right after the welcome, so every new user
            // has seen it before Skip appears.
            if currentPage > 1 && currentPage < totalPages - 1 {
                VStack {
                    HStack {
                        Spacer()
                        Button {
                            withAnimation { currentPage = totalPages - 1 }
                        } label: {
                            Text("Skip")
                                .contentShape(Rectangle().inset(by: -14))  // ≥ 44 pt tap area, same look
                        }
                        .font(.jbMono(11.5, relativeTo: .caption2))
                        .tracking(1.15)
                        .textCase(.uppercase)
                        .foregroundColor(LadonTheme.inkMuted)
                        .padding(.trailing, 24)
                        .padding(.top, 8)
                    }
                    Spacer()
                }
            }
            
            // Bottom area: dots + button
            VStack {
                Spacer()

                bottomControls
            }
        }
        // The pages ignore the safe area, so they add the insets by hand.
        // Measured here instead of reading the key window's UIKit insets in
        // `body`: on iPad (iPhone app in compatibility mode) that UIKit read
        // during the body pass stopped SwiftUI from ever updating this view
        // again — swiping changed the page, but dots and "Get started" stayed
        // on page 1 (App Review 28.10.2026, 2.1(a)).
        .background {
            Color.clear
                .ignoresSafeArea()
                .onGeometryChange(for: EdgeInsets.self) { $0.safeAreaInsets } action: { safeInsets = $0 }
        }
        .alert("Error", isPresented: Binding(get: { keygenError != nil }, set: { if !$0 { keygenError = nil } })) {
            Button("Try Again") { setupAccount() }
            Button("OK", role: .cancel) { }
        } message: {
            Text(keygenError ?? "")
        }
    }
    

    // MARK: - Onboarding (screens 2-7, approved preview 01.10.2026)

    /// Room the bottom controls take: the row with dots + Next, and the
    /// taller "Get started" block on the last page.
    private static let rowRoom: CGFloat = 76
    private static let readyRoom: CGFloat = 150

    @ViewBuilder private var onboardingPages: some View {
        // ── Screen 2: Price and open source ──
        page(1) {
            ViewThatFits(in: .vertical) {
                PriceOpenSourceNotice(large: true)
                ScrollView(showsIndicators: false) { PriceOpenSourceNotice(large: true) }
            }
        }

        // ── Screen 3: E2E Encryption ──
        page(2) {
            pageHeader(eyebrow: "End-to-end", title: "E2E Encryption",
                        lead: "Your messages are encrypted on your device and can only be read by the recipient.")
            pageCard {
                // Top-aligned: the lines and the pill sit on the centre of
                // the 46 pt node icons, not of icon + caption.
                HStack(alignment: .top, spacing: 6) {
                    flowNode(label: "You")
                    DashedLine()
                    HStack(spacing: 8) {
                        Image(systemName: "lock")
                            .font(.system(size: 13, weight: .medium))
                        Text("Sealed")
                            .font(.jbMono(10, relativeTo: .caption2))
                            .tracking(0.8)
                            .textCase(.uppercase)
                            .lineLimit(1)
                    }
                    .fixedSize()
                    .foregroundColor(LadonTheme.brandGreen)
                    .padding(.vertical, 9)
                    .padding(.horizontal, 12)
                    .background(RoundedRectangle(cornerRadius: 14, style: .continuous).fill(LadonTheme.packet))
                    .frame(height: 46)
                    DashedLine()
                    flowNode(label: "Recipient")
                }
                pageNote("Our servers only pass on sealed messages. They can't read them.")
            }
        }

        // ── Screen 4: Tor Integration ──
        page(3) {
            pageHeader(eyebrow: "Network", title: "Tor Integration",
                        lead: "All messages travel via Tor. Our servers and the people you write to never see your IP address.")
            pageCard {
                HStack(alignment: .top, spacing: 0) {
                    torNode(icon: "iphone", label: "You")
                    torSegment
                    torNode(icon: nil, label: "Guard")
                    torSegment
                    torNode(icon: nil, label: "Middle")
                    torSegment
                    torNode(icon: nil, label: "Exit")
                    torSegment
                    torNode(icon: "server.rack", label: "Relay")
                }
                pageNote("The first connection can take a moment while Tor builds its route.")
            }
        }

        // ── Screen 5: Safety Numbers ──
        page(4) {
            pageHeader(eyebrow: "Safety Number", title: "Verify Your Contacts",
                        lead: "Compare Safety Numbers to ensure no one is intercepting your messages.")
            pageCard {
                // Example only — the real format: 60 digits in 12 groups of 5
                // (SafetyNumbersView.swift:62).
                LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 14), count: 3), spacing: 10) {
                    ForEach(["38274", "91053", "47182", "63920", "15847", "29361",
                             "50483", "72916", "06158", "84430", "31907", "55642"], id: \.self) { group in
                        Text(verbatim: group)
                            .font(.jbMono(17, relativeTo: .body))
                            .foregroundColor(LadonTheme.textPrimary)
                    }
                }
                .accessibilityHidden(true)
                pageNote("Open the safety number with the \(Text("logo")) at the top right of any chat.")
            }
        }

        // ── Screen 6: Security Features ──
        page(5) {
            pageHeader(eyebrow: "Features", title: "You're in Control",
                        lead: "A few things work differently here. Good to know before you start.")
            pageCard {
                FlowLayout(spacing: 8) {
                    featureChip("lock", "App lock")
                    featureChip("nosign", "No Tracking")
                    featureChip("timer", "Disappearing")
                    featureChip("exclamationmark.octagon", "Panic wipe")
                    featureChip("waveform.path", "Cover Traffic")
                    featureChip("shield", "Post-Quantum")
                }
                // Message TTL: InMemoryMessageStore.messageTTLSeconds (1800 s);
                // dead-man switch on by default, 14 days + 24 h countdown:
                // InactivityManager; PIN limit: BiometricAuthService.pinPanicThreshold.
                pageNote("Messages delete themselves after 30 minutes at the latest. If you don't unlock the app for 14 days, you must unlock it within 24 hours of the next start, or all keys and conversations on this device are deleted. Ten wrong App PINs delete them too.")
            }
        }

        // ── Screen 7: Setup ──
        page(6, bottomRoom: Self.readyRoom) {
            Image("LadonLogo")
                .renderingMode(.template)
                .resizable()
                .scaledToFit()
                .frame(width: 56, height: 56)
                .foregroundColor(LadonTheme.greenInk)
                .accessibilityHidden(true)
            Text("Ready to Start")
                .font(.manrope(44, .extrabold, relativeTo: .largeTitle))
                .tracking(LadonTheme.titleTracking(44))
                .foregroundColor(LadonTheme.textPrimary)
                .padding(.top, 22)
            VStack(alignment: .leading, spacing: 0) {
                Text("No phone number. No email. No tracking.")
                    .foregroundColor(LadonTheme.textSecondary)
                Text("Just secure communication.")
                    .fontWeight(.bold)
                    .foregroundColor(LadonTheme.textPrimary)
            }
            .font(.manrope(18, relativeTo: .body))
            .padding(.top, 14)
            // No phone number means no contact search: the first contact
            // comes through the + button in Messages (ConversationListView).
            pageNote("Next: tap \(Text(Image(systemName: "plus.circle.fill")).foregroundColor(LadonTheme.brandGreen)) to scan or show a code, or send an invite link.")
                .padding(.top, 14)
        }
    }

    /// Page frame: content in the vertical middle, left-aligned; the
    /// page is full-screen (the TabView ignores the safe area), so the window
    /// insets are added by hand, plus room for Skip on top and the controls
    /// at the bottom.
    private func page<Content: View>(_ index: Int, bottomRoom: CGFloat = OnboardingView.rowRoom,
                                          @ViewBuilder content: () -> Content) -> some View {
        let insets = safeInsets
        return VStack(alignment: .leading, spacing: 0) {
            Spacer(minLength: 0)
            content()
            Spacer(minLength: 0)
        }
        .padding(.top, insets.top + 40)
        .padding(.bottom, insets.bottom + bottomRoom)
        .padding(.horizontal, 24)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .tag(index)
    }

    private func pageHeader(eyebrow: LocalizedStringKey, title: LocalizedStringKey,
                             lead: LocalizedStringKey) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            LadonEyebrow(text: eyebrow)
            Text(title)
                .font(.manrope(38, .extrabold, relativeTo: .largeTitle))
                .tracking(LadonTheme.titleTracking(38))
                .foregroundColor(LadonTheme.textPrimary)
                .fixedSize(horizontal: false, vertical: true)
            Text(lead)
                .font(.manrope(17, relativeTo: .body))
                .foregroundColor(LadonTheme.textSecondary)
                .lineSpacing(3)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func pageCard<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 0) { content() }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(LadonCardBackground())
            .padding(.top, 26)
    }

    private func pageNote(_ text: LocalizedStringKey) -> some View {
        Text(text)
            .font(.manrope(14, relativeTo: .footnote))
            .foregroundColor(LadonTheme.textSecondary)
            .lineSpacing(2)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 14)
    }

    private func flowNode(label: LocalizedStringKey) -> some View {
        VStack(spacing: 6) {
            Image(systemName: "iphone")
                .font(.system(size: 20, weight: .regular))
                .foregroundColor(LadonTheme.textSecondary)
                .frame(width: 46, height: 46)
                .background(RoundedRectangle(cornerRadius: 16, style: .continuous).fill(LadonTheme.paper2))
            monoCaption(label)
        }
    }

    private func torNode(icon: String?, label: LocalizedStringKey) -> some View {
        VStack(spacing: 6) {
            ZStack {
                if let icon {
                    Circle().fill(LadonTheme.cardBackground)
                        .overlay(Circle().strokeBorder(LadonTheme.onSurface(0.14), lineWidth: 1))
                    Image(systemName: icon)
                        .font(.system(size: 15, weight: .regular))
                        .foregroundColor(LadonTheme.textSecondary)
                } else {
                    Circle().fill(LadonTheme.brandGreenSoft)
                    Circle().fill(LadonTheme.greenInk).frame(width: 10, height: 10)
                }
            }
            .frame(width: 40, height: 40)
            monoCaption(label)
        }
        .frame(width: 52)
    }

    private var torSegment: some View {
        Rectangle()
            .fill(LadonTheme.onSurface(0.14))
            .frame(height: 1.5)
            .padding(.top, 19.25)
    }

    private func monoCaption(_ text: LocalizedStringKey) -> some View {
        Text(text)
            .font(.jbMono(10.5, relativeTo: .caption2))
            .tracking(1.26)
            .textCase(.uppercase)
            .foregroundColor(LadonTheme.inkMuted)
            .lineLimit(1)
            .fixedSize()
    }

    private func featureChip(_ icon: String, _ label: LocalizedStringKey) -> some View {
        HStack(spacing: 8) {
            Image(systemName: icon)
                .font(.system(size: 12, weight: .semibold))
            Text(label)
                .font(.jbMono(11.5, .medium, relativeTo: .caption))
                .tracking(1.15)
                .textCase(.uppercase)
        }
        .foregroundColor(LadonTheme.greenDeep)
        .padding(.vertical, 8)
        .padding(.leading, 10)
        .padding(.trailing, 14)
        .background(Capsule().fill(LadonTheme.brandGreenSoft))
    }

    /// Bottom controls: welcome row (dots + swipe hint), then dots +
    /// compact Next, then the full-width "Get started" block.
    @ViewBuilder private var bottomControls: some View {
        if currentPage == 0 {
            HStack {
                pageDots
                Spacer()
                Button {
                    withAnimation { currentPage = 1 }
                } label: {
                    Text("Swipe to learn more →")
                        .font(.jbMono(11.5, relativeTo: .caption2))
                        .tracking(1.15)
                        .textCase(.uppercase)
                        .foregroundColor(LadonTheme.inkMuted)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 14)
        } else if currentPage < totalPages - 1 {
            HStack {
                pageDots
                Spacer()
                Button {
                    withAnimation { currentPage += 1 }
                } label: {
                    HStack(spacing: 8) {
                        Text("Next")
                        Image(systemName: "arrow.right")
                    }
                    .font(.manrope(15.2, .bold, relativeTo: .headline))
                    .foregroundColor(LadonTheme.onGreen)
                    .padding(.vertical, 12)
                    .padding(.horizontal, 22)
                    .background(Capsule().fill(LadonTheme.brandGreen))
                    .shadow(color: LadonTheme.brandGreen.opacity(0.45), radius: 15, y: 10)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 14)
        } else {
            VStack(spacing: 12) {
                if isGeneratingKeys {
                    ProgressView("Generating encryption keys...")
                        .frame(height: 50)
                } else {
                    Button(action: setupAccount) {
                        HStack(spacing: 9.6) {
                            Text("Get started")
                            Image(systemName: "arrow.right")
                        }
                        .font(.manrope(15.2, .bold, relativeTo: .headline))
                        .foregroundColor(LadonTheme.onGreen)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 15)
                        .background(Capsule().fill(LadonTheme.brandGreen))
                        .shadow(color: LadonTheme.brandGreen.opacity(0.45), radius: 15, y: 10)
                    }
                    .buttonStyle(.plain)
                }
                pageDots
                Text("Your identity keys will be generated\nlocally on this device.")
                    .font(.manrope(12.5, relativeTo: .caption))
                    .foregroundColor(LadonTheme.inkMuted)
                    .multilineTextAlignment(.center)
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 14)
        }
    }

    // MARK: - Helpers

    private var pageDots: some View {
        HStack(spacing: 6) {
            ForEach(0..<totalPages, id: \.self) { index in
                Capsule()
                    .fill(index == currentPage ? LadonTheme.brandGreen : LadonTheme.onSurface(0.14))
                    .frame(width: index == currentPage ? 22 : 7, height: 7)
                    .animation(.easeInOut(duration: 0.25), value: currentPage)
            }
        }
    }

    /// ladon.app design, "Welcome": faint watermark mark, green
    /// mark, 58 pt title, lead with the second half in ink. The page is
    /// full-screen (the TabView ignores the safe area), so the window insets
    /// are added by hand; the bottom leaves room for the dots row.
    private var welcomePage: some View {
        let insets = safeInsets
        return VStack(alignment: .leading, spacing: 0) {
            Spacer(minLength: 0)
            VStack(alignment: .leading, spacing: 22) {
                Image("LadonLogo")
                    .renderingMode(.template)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 56, height: 56)
                    .foregroundColor(LadonTheme.greenInk)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 0) {
                    Text(verbatim: "LADON")
                        .font(.custom("Manrope-ExtraBold", fixedSize: 58))
                        .tracking(-0.045 * 58)
                        .frame(height: 56, alignment: .leading)
                    Text(verbatim: "messenger")
                        .font(.custom("Manrope-Medium", fixedSize: 58))
                        .tracking(-0.03 * 58)
                        .modifier(ObliqueEffect())
                        .frame(height: 56, alignment: .leading)
                }
                .foregroundColor(LadonTheme.textPrimary)
                .accessibilityElement(children: .combine)
                Text("Architectural Security for \(Text("Confidential Communication.").font(.manrope(19, .bold, relativeTo: .title3)).foregroundColor(LadonTheme.textPrimary))")
                    .font(.manrope(19, relativeTo: .title3))
                    .foregroundColor(LadonTheme.textSecondary)
                    .lineSpacing(4)
                    .frame(maxWidth: 310, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.top, insets.top + 10)
        .padding(.bottom, insets.bottom + 14 + 7 + 44)
        .padding(.horizontal, 24)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .background(alignment: .topTrailing) {
            Image("LadonLogo")
                .renderingMode(.template)
                .resizable()
                .scaledToFit()
                .frame(width: 360, height: 360)
                .foregroundColor(LadonTheme.onSurface(0.03))
                .offset(x: 90, y: 70)
                .accessibilityHidden(true)
        }
    }

    private func setupAccount() {
        #if DEBUG
        if let debugPreviewDismiss {
            debugPreviewDismiss()
            return
        }
        #endif
        isGeneratingKeys = true
        // Only a brand-new account may set its App PIN without biometrics.
        let isNewAccount = !KeyManager.shared.hasIdentityKey()

        Task {
            do {
                try await KeyManager.shared.generateIdentityKeys()
                await MainActor.run {
                    if isNewAccount { BiometricAuthService.noteAccountCreated() }
                    appState.isAuthenticated = true
                    isGeneratingKeys = false
                    // FIX FRESH-PROVISION:
                    // 1) Mark KeyManager unlocked. After fresh onboarding the
                    //    user never went through Face ID, so _isAppLocked
                    //    defaults to true and blocks every loadSigningPrivateKey()
                    //    read. That made provisionAuthSecret fail silently
                    //    (signMessage \u2192 nil \u2192 completion(false)) and the
                    //    relay auth secret was never stored \u2192 \u201cA:\u274c\u201d in the
                    //    pre-send diagnostic. The keys were just generated
                    //    by an explicit user action on this device, so it is
                    //    safe to release the app-level lock now. The lock
                    //    re-engages automatically when the app backgrounds,
                    //    so the next foreground transition still requires
                    //    Face ID as designed.
                    KeyManager.shared.setAppLocked(false)
                    // 2) Drive the existing post-auth pipeline (provision \u2192
                    //    UAK registration \u2192 push) without waiting for the
                    //    first background\u2192foreground cycle.
                    NotificationCenter.default.post(name: .biometricAuthSuccess, object: nil)
                }
            } catch {
                #if DEBUG
                print("Error generating keys: \(error)")
                #endif
                await MainActor.run {
                    // FIX LOW-18: Show error to user instead of silently failing
                    keygenError = LanguageManager.localized("Key generation failed. Please try again.")
                    isGeneratingKeys = false
                }
            }
        }
    }
}

// MARK: - Flow Layout for Feature Pills

struct FlowLayout: Layout {
    var spacing: CGFloat = 6
    
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let result = arrangeSubviews(proposal: proposal, subviews: subviews)
        return result.size
    }
    
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let result = arrangeSubviews(proposal: proposal, subviews: subviews)
        for (index, position) in result.positions.enumerated() {
            subviews[index].place(at: CGPoint(x: bounds.minX + position.x, y: bounds.minY + position.y), proposal: .unspecified)
        }
    }
    
    private func arrangeSubviews(proposal: ProposedViewSize, subviews: Subviews) -> (positions: [CGPoint], size: CGSize) {
        let maxWidth = proposal.width ?? .infinity
        var positions: [CGPoint] = []
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        
        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x + size.width > maxWidth && x > 0 {
                x = 0
                y += rowHeight + spacing
                rowHeight = 0
            }
            positions.append(CGPoint(x: x, y: y))
            rowHeight = max(rowHeight, size.height)
            x += size.width + spacing
        }
        
        return (positions, CGSize(width: maxWidth, height: y + rowHeight))
    }
}

#Preview {
    ContentView()
        .environmentObject(AppState())
}

/// Gives every tab screen room for the tab pill. SwiftUI safe-area
/// modifiers on a tab do not reach into its NavigationStack — measured on the
/// 17 Pro: the Settings content kept a 34 pt bottom inset with a 72 pt pill
/// over it. The inset is therefore set in UIKit, which hands it down to the
/// tab's NavigationStack and every pushed screen: `additionalSafeAreaInsets`
/// of the tab's root controller (the direct child of the tab bar controller,
/// `TabHostingController`). NOT on the tab bar controller itself — measured on
/// the 12 Pro (iOS 26.5): that left the whole app white; iOS 27 tolerated it.
/// The pill sits outside the tabs and is unaffected.
struct TabPillClearance: UIViewControllerRepresentable {
    let bottom: CGFloat

    func makeUIViewController(context: Context) -> Controller { Controller() }

    func updateUIViewController(_ controller: Controller, context: Context) {
        controller.bottom = bottom
        controller.apply()
    }

    final class Controller: UIViewController {
        var bottom: CGFloat = 0

        override func didMove(toParent parent: UIViewController?) {
            super.didMove(toParent: parent)
            apply()
        }

        override func viewWillAppear(_ animated: Bool) {
            super.viewWillAppear(animated)
            apply()
        }

        func apply() {
            guard let tab = tabRoot, tab.additionalSafeAreaInsets.bottom != bottom else { return }
            tab.additionalSafeAreaInsets.bottom = bottom
        }

        /// This tab's root controller: the ancestor that is a direct child of
        /// the tab bar controller.
        private var tabRoot: UIViewController? {
            var current: UIViewController = self
            while let parent = current.parent {
                if parent is UITabBarController { return current }
                current = parent
            }
            return nil
        }
    }
}

/// A horizontal dashed rule (onboarding E2E flow).
struct DashedLine: View {
    var body: some View {
        GeometryReader { geo in
            Path { p in
                p.move(to: CGPoint(x: 0, y: geo.size.height / 2))
                p.addLine(to: CGPoint(x: geo.size.width, y: geo.size.height / 2))
            }
            .stroke(LadonTheme.onSurface(0.14), style: StrokeStyle(lineWidth: 1.5, dash: [4, 3]))
        }
        .frame(height: 2)
        .frame(maxWidth: .infinity)
        .padding(.top, 22)  // centre of the 46 pt node icon
    }
}

/// Synthetic oblique for Manrope, which ships no italic face — the same
/// slant (tan ≈ 0.25) browsers apply to ladon.app's italic "messenger".
struct ObliqueEffect: GeometryEffect {
    var slant: CGFloat = 0.25
    func effectValue(size: CGSize) -> ProjectionTransform {
        ProjectionTransform(CGAffineTransform(a: 1, b: 0, c: -slant, d: 1, tx: slant * size.height / 2, ty: 0))
    }
}

/// Price and open source (decision 20.12.2026: CHF 5 a month or CHF 50 a
/// year, 7 days free to try). Shown once in onboarding and in Settings → Info.
/// The paywall shows the App Store's own price for the user's storefront.
struct PriceOpenSourceNotice: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    /// Onboarding page: large title, no card around it.
    var large: Bool = false
    var body: some View {
        VStack(alignment: .leading, spacing: large ? 14 : 12) {
            Text("Open source. Paid for by you, not by your data.")
                .font(.manrope(large ? 32 : 19, .extrabold, relativeTo: .headline))
                .tracking(large ? LadonTheme.titleTracking(32) : -0.38)
                .foregroundColor(LadonTheme.textPrimary)
            Group {
                Text("LADON messenger is a subscription, monthly or yearly. You see the price in your currency before you subscribe. That pays for the servers your messages travel through. The code is public, so anyone can check what the app does.")
                Text("No ads, no trackers, no selling of data. **You are never the product.**")
            }
            .font(.manrope(large ? 15.5 : 15, relativeTo: .subheadline))
            .foregroundColor(LadonTheme.textSecondary)
            .lineSpacing(2)
        }
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// The tab bar (ladon.app nav pill): frosted capsule,
/// icon over label, the active tab on a soft green chip.
struct LadonTabPill: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Binding var selection: Int

    private struct Item {
        let tag: Int
        let title: LocalizedStringKey
        let icon: String
    }
    private let items = [
        Item(tag: 0, title: "Messages", icon: "bubble.left"),
        Item(tag: 1, title: "Calls", icon: "phone"),
        Item(tag: 2, title: "Security", icon: "lock.shield"),
        Item(tag: 3, title: "Settings", icon: "gearshape"),
    ]
    private static let spacing: CGFloat = 4

    /// Edges of the green indicator in the row's coordinate space. One
    /// indicator travels between the tabs (instead of one background per tab)
    /// so it can stretch like a rubber band — the maintainer's choice "Gummi",
    /// 02.10.2026, values from the approved motion preview.
    @State private var lead: CGFloat = 0
    @State private var trail: CGFloat = 0
    @State private var rowWidth: CGFloat = 0
    /// Bumped on every switch; a superseded sequence stops at its next step.
    @State private var motion = 0

    private func edges(_ tag: Int, width: CGFloat) -> (lead: CGFloat, trail: CGFloat) {
        let w = max(0, (width - CGFloat(items.count - 1) * Self.spacing) / CGFloat(items.count))
        let l = CGFloat(tag) * (w + Self.spacing)
        return (l, l + w)
    }

    var body: some View {
        HStack(spacing: Self.spacing) {
            ForEach(items, id: \.tag) { item in
                let active = selection == item.tag
                Button { selection = item.tag } label: {
                    VStack(spacing: 3) {
                        Image(systemName: item.icon)
                            .font(.system(size: 20, weight: .regular))
                            .frame(height: 22)
                        Text(item.title)
                            .font(.manrope(11, active ? .bold : .semibold))
                    }
                    .foregroundColor(active ? LadonTheme.greenDeep : LadonTheme.inkMuted)
                    .animation(reduceMotion ? nil : .easeOut(duration: 0.3), value: active)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(active ? .isSelected : [])
            }
        }
        .background(alignment: .leading) {
            Capsule()
                .fill(LadonTheme.brandGreenSoft)
                .frame(width: max(0, trail - lead))
                .offset(x: lead)
        }
        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width in
            rowWidth = width
            (lead, trail) = edges(selection, width: width)
        }
        .onChange(of: selection) { old, new in stretch(from: old, to: new) }
        .padding(6)
        .background(
            Capsule()
                .fill(.ultraThinMaterial)
                .overlay(Capsule().fill(LadonTheme.glassWash(0.75)))
                .overlay(Capsule().strokeBorder(LadonTheme.glassEdge, lineWidth: 1))
                .shadow(color: LadonTheme.shade(0.05), radius: 1, y: 1)
                .shadow(color: LadonTheme.shade(0.14), radius: 20, y: 12)
        )
    }

    /// The rubber band: the front edge runs ahead to the target, then the
    /// trailing edge snaps after it, overshoots by 12 pt and swings back
    /// (−6, +2) before it rests. 0.9 s in all. Reduce Motion: no animation.
    private func stretch(from old: Int, to new: Int) {
        let target = edges(new, width: rowWidth)
        motion &+= 1
        let gen = motion
        guard !reduceMotion, old != new else { (lead, trail) = target; return }
        let right = new > old
        // Trailing edge position at `d` pt past the target (inward = positive).
        func trailing(_ d: CGFloat) { if right { lead = target.lead + d } else { trail = target.trail - d } }
        let steps: [(Animation, CGFloat)] = [
            (.timingCurve(0.3, 0, 0.4, 1, duration: 0.198), 12),
            (.easeInOut(duration: 0.162), -6),
            (.easeInOut(duration: 0.135), 2),
            (.easeInOut(duration: 0.135), 0),
        ]
        func run(_ i: Int) {
            guard i < steps.count, gen == motion else { return }
            withAnimation(steps[i].0) { trailing(steps[i].1) } completion: { run(i + 1) }
        }
        withAnimation(.timingCurve(0.65, 0, 0.35, 1, duration: 0.27)) {
            if right { trail = target.trail } else { lead = target.lead }
        } completion: { run(0) }
    }
}

