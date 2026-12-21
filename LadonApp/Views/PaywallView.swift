//  PaywallView.swift
//  LADON messenger — the subscription screen (StoreKit 2).
//
//  Shown instead of the app while there is no active subscription
//  (ContentView). It holds only what must stay reachable: the plans,
//  restoring purchases, the Terms and Privacy links, and the panic wipe.
//
//  Guideline 3.1.2: the billed amount is the largest price element; the trial
//  length and the price after it, auto-renewal and how to cancel are stated;
//  trial texts appear only while the account is eligible for the trial.
//  Built from the pairing screens' blocks (header, cards, green and ghost
//  pills) in both modes.

import SwiftUI
import StoreKit

struct PaywallView: View {
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @ObservedObject private var subscription = SubscriptionManager.shared
    @State private var selectedID = SubscriptionManager.monthlyProductID
    @State private var showPanicConfirmation = false

    /// The chosen plan; falls back to the other one when only one product
    /// loaded, so the purchase button never disappears.
    private var selected: Product? {
        let chosen = selectedID == SubscriptionManager.yearlyProductID ? subscription.yearly : subscription.monthly
        return chosen ?? subscription.monthly ?? subscription.yearly
    }

    var body: some View {
        ZStack {
            MeshBackground().ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    PairingHeader(
                        badge: AnyView(logo),
                        eyebrow: "Subscription",
                        title: Text(verbatim: "LADON messenger"),
                        titleSize: 34,
                        lead: Text("Encrypted chats over Tor. No phone number, no email. You are never the product.")
                    )
                    plans
                        .padding(.top, 14)
                    if let product = selected {
                        purchaseButton(product)
                            .padding(.horizontal)
                            .padding(.top, 20)
                        finePrint(product)
                            .padding(.horizontal, 24)
                            .padding(.top, 14)
                    }
                    if let message = subscription.message {
                        Text(message.text)
                            .font(.manrope(14, .semibold, relativeTo: .footnote))
                            .foregroundColor(LadonTheme.textPrimary)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(.horizontal, 24)
                            .padding(.top, 14)
                    }
                    footnote("Payment is handled by Apple. To show prices and subscribe, the app contacts the App Store directly, not through Tor.")
                        .padding(.horizontal, 24)
                        .padding(.top, 10)
                    restoreAndLegal
                        .padding(.top, 22)
                    panicSection
                        .padding(.horizontal, 14)
                        .padding(.top, 30)
                        .padding(.bottom, 24)
                }
            }
        }
        .task { await subscription.loadProducts() }
        .panicWipeConfirmation(isPresented: $showPanicConfirmation)
    }

    private var logo: some View {
        Image("LadonLogo")
            .renderingMode(.template)
            .resizable()
            .scaledToFit()
            .frame(width: 48, height: 48)
            .foregroundColor(LadonTheme.greenInk)
            .accessibilityHidden(true)
    }

    // MARK: - Plans

    @ViewBuilder private var plans: some View {
        if subscription.monthly != nil || subscription.yearly != nil {
            VStack(spacing: 12) {
                if let monthly = subscription.monthly {
                    planCard(monthly, title: "Monthly", period: "per month")
                }
                if let yearly = subscription.yearly {
                    planCard(yearly, title: "Yearly", period: "per year")
                }
            }
            .padding(.horizontal)
        } else if subscription.productsUnavailable && !subscription.isLoadingProducts {
            PairingCard {
                Text("The App Store could not be reached.")
                    .font(.manrope(15, relativeTo: .subheadline))
                    .foregroundColor(LadonTheme.textSecondary)
                Button { Task { await subscription.loadProducts() } } label: {
                    PairingGhostLabel(title: "Try again", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal)
        } else {
            ProgressView()
                .frame(maxWidth: .infinity)
                .padding(.vertical, 40)
        }
    }

    private func planCard(_ product: Product, title: LocalizedStringKey,
                          period: LocalizedStringKey) -> some View {
        let isSelected = product.id == selected?.id
        return Button { selectedID = product.id } label: {
            HStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(title)
                        .font(.manrope(13, .semibold, relativeTo: .caption))
                        .foregroundColor(LadonTheme.textSecondary)
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text(verbatim: product.displayPrice)
                            .font(.manrope(26, .extrabold, relativeTo: .title))
                            .tracking(LadonTheme.titleTracking(26))
                            .foregroundColor(LadonTheme.textPrimary)
                        Text(period)
                            .font(.manrope(14, relativeTo: .subheadline))
                            .foregroundColor(LadonTheme.textSecondary)
                    }
                    if let days = subscription.trialDays(of: product) {
                        Text("\(days) days free first")
                            .font(.manrope(13, .semibold, relativeTo: .caption))
                            .foregroundColor(LadonTheme.greenInk)
                    }
                }
                Spacer()
                if isSelected {
                    LadonCheckCircle(size: 24)
                } else {
                    Circle()
                        .strokeBorder(LadonTheme.onSurface(0.2), lineWidth: 1.5)
                        .frame(width: 24, height: 24)
                }
            }
            .padding(18)
            .background {
                LadonCardBackground()
                if isSelected {
                    RoundedRectangle(cornerRadius: 24, style: .continuous)
                        .strokeBorder(LadonTheme.greenInk, lineWidth: 1.5)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    // MARK: - Purchase

    private func purchaseButton(_ product: Product) -> some View {
        Group {
            if let days = subscription.trialDays(of: product) {
                PairingPrimaryButton(title: "Try \(days) days free", systemImage: "lock.shield",
                                     isBusy: subscription.busy) { buy(product) }
            } else {
                PairingPrimaryButton(title: "Subscribe", systemImage: "lock.shield",
                                     isBusy: subscription.busy) { buy(product) }
            }
        }
        .disabled(subscription.busy)
    }

    private func buy(_ product: Product) {
        Task { await subscription.purchase(product) }
    }

    /// Apple's subscription disclosure. German needs "jeden Monat" / "jedes
    /// Jahr", so each period has its own sentence instead of a placeholder.
    private func finePrint(_ product: Product) -> some View {
        let price = product.displayPrice
        let yearly = product.id == SubscriptionManager.yearlyProductID
        let text: Text
        if let days = subscription.trialDays(of: product) {
            text = yearly
                ? Text("\(days) days free, then \(price) per year. Nothing is charged during the trial. Your Apple Account is charged when the trial ends unless you cancel at least 24 hours before. The subscription then renews automatically every year until you cancel. Manage or cancel it anytime in your Apple Account settings. One free trial per Apple Account.")
                : Text("\(days) days free, then \(price) per month. Nothing is charged during the trial. Your Apple Account is charged when the trial ends unless you cancel at least 24 hours before. The subscription then renews automatically every month until you cancel. Manage or cancel it anytime in your Apple Account settings. One free trial per Apple Account.")
        } else {
            text = yearly
                ? Text("\(price) per year. Your Apple Account is charged when you confirm. The subscription renews automatically every year unless you cancel at least 24 hours before the current period ends. Manage or cancel it anytime in your Apple Account settings.")
                : Text("\(price) per month. Your Apple Account is charged when you confirm. The subscription renews automatically every month unless you cancel at least 24 hours before the current period ends. Manage or cancel it anytime in your Apple Account settings.")
        }
        return footnote(text)
    }

    private func footnote(_ key: LocalizedStringKey) -> some View {
        footnote(Text(key))
    }

    private func footnote(_ text: Text) -> some View {
        text
            .font(.manrope(13.4, relativeTo: .caption))
            .foregroundColor(LadonTheme.inkMuted)
            .lineSpacing(2)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: - Restore, legal, panic

    private var restoreAndLegal: some View {
        VStack(spacing: 16) {
            Button { Task { await subscription.restore() } } label: {
                PairingGhostLabel(title: "Restore purchases", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.plain)
            .disabled(subscription.busy)
            .padding(.horizontal)
            LegalLinksRow()
        }
    }

    private var panicSection: some View {
        GlassSection {
            Button(role: .destructive) { showPanicConfirmation = true } label: {
                HStack {
                    Image(systemName: "exclamationmark.octagon.fill")
                    Text("Start panic wipe")
                        .fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity, alignment: .center)
                .foregroundColor(LadonTheme.coralInk)
            }
            .buttonStyle(.plain)
            .padding(16)
        }
    }
}

/// Terms of Use and Privacy Policy links in the in-app language. Shown on the
/// paywall and in Settings → Info, so the policy stays reachable in the app
/// after subscribing (Guideline 5.1.1(i)).
struct LegalLinksRow: View {
    @Environment(\.locale) private var locale

    var body: some View {
        let german = locale.language.languageCode?.identifier == "de"
        HStack(spacing: 10) {
            Link("Terms of Use", destination: Self.site(german ? "nutzungsbedingungen.html" : "terms.html"))
            Text(verbatim: "·").accessibilityHidden(true)
            Link("Privacy Policy", destination: Self.site(german ? "datenschutz.html" : "privacy.html"))
        }
        .font(.manrope(14, .semibold, relativeTo: .footnote))
        .foregroundColor(LadonTheme.greenInk)
        .frame(maxWidth: .infinity)
    }

    private static func site(_ page: String) -> URL {
        URL(string: "https://ladon.app/\(page)")!
    }
}
