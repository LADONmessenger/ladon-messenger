import SwiftUI

// Sicherheitsuebersicht — getrennt von SettingsView (Umbau 2026-08-20).
//
// Aufteilung nach einem einfachen Kriterium: Was man BEDIENT, steht in den
// Einstellungen; was die App von sich aus TUT, steht hier. Vorher lagen beide
// Arten in SettingsView, wo allein der About-Abschnitt 603 der 1233 Zeilen
// ausmachte und 133 weitere Zeilen reine Statusanzeigen ohne ein einziges
// Bedienelement waren.
//
// Die Bloecke sind wortwoertlich aus SettingsView uebernommen, damit Wortlaut
// und Darstellung identisch bleiben; nur ihr Ort hat sich geaendert.
struct SecurityView: View {
    // Creates the dependency that makes this view repaint when the
    // appearance changes. LadonTheme's colours are static reads, so
    // without it SwiftUI sees no reason to call body again and the view
    // keeps the previous mode's colours. Unused on purpose.
    @Environment(\.colorScheme) private var ladonAppearanceTick
    @State private var showEncryptionDetails = false

    // Gleiche Huelle wie in SettingsView, damit beide Seiten identisch wirken.
    @ViewBuilder
    private func glassSection<Content: View>(
        header: LocalizedStringKey? = nil,
        footer: LocalizedStringKey? = nil,
        @ViewBuilder _ content: @escaping () -> Content
    ) -> some View {
        GlassSection(header: header, footer: footer, content: content)
            .staggerIn()
    }

    /// Lockdown recommendation with the ladon.app pieces (tag pill, mono path chip).
    private var lockdownContent: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "lock.shield.fill")
                    .font(.title3)
                    .foregroundColor(LadonTheme.greenInk)
                Text("Lockdown Mode")
                    .font(.manrope(17, .extrabold))
                    .tracking(-0.3)
                    .foregroundColor(LadonTheme.textPrimary)
                Spacer()
                LadonTagPill(text: "Recommended")
            }
            Text("Apple's strongest defense against targeted spyware like Pegasus. LADON messenger can't enable it — turn it on in iOS:")
                .font(.manrope(13.5, relativeTo: .caption))
                .foregroundColor(LadonTheme.textSecondary)
            // No "Open Settings" button: openSettingsURLString can only
            // land on Ladon's own app page, from which Lockdown Mode
            // (Settings root → Privacy & Security) isn't reachable — a
            // button there would be misleading. The step line guides
            // accurately instead.
            Text("Settings → Privacy & Security → Lockdown Mode")
                .font(.jbMono(11, relativeTo: .caption))
                .foregroundColor(LadonTheme.textPrimary)
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(LadonTheme.cardBackground)
                        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(LadonTheme.glassStroke, lineWidth: 1))
                )
        }
    }

    /// One "Advanced Security" row: ladon.app check circle and Manrope title.
    private func protectionRow(_ icon: String, _ title: LocalizedStringKey, _ subtitle: LocalizedStringKey) -> some View {
        HStack {
            Image(systemName: icon)
            VStack(alignment: .leading) {
                Text(title)
                    .font(.manrope(15.5, .bold))
                Text(subtitle)
                    .font(.caption)
                    .foregroundColor(LadonTheme.textSecondary)
            }
            Spacer()
            LadonCheckCircle()
        }
    }

    var body: some View {
        NavigationStack {
            ZStack {
            MeshBackground()
            VStack(spacing: 0) {
                HStack(alignment: .center, spacing: 8) {
                    PulsingLogo(size: 28)
                    Text("Security")
                        .font(.manrope(34, .extrabold))
                        .tracking(LadonTheme.titleTracking(34))
                        .foregroundColor(LadonTheme.textPrimary)
                    Spacer()
                }
                .padding(.horizontal, 20)
                .padding(.top, 20)
                .padding(.bottom, 16)

                ScrollView {
                VStack(spacing: 22) {
                // ladon.app band: soft paper panel with a faint logo watermark.
                lockdownContent
                    .padding(18)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        RoundedRectangle(cornerRadius: 24, style: .continuous)
                            .fill(LadonTheme.paper2)
                            .overlay(alignment: .topTrailing) {
                                Image("LadonLogo")
                                    .resizable()
                                    .renderingMode(.template)
                                    .scaledToFit()
                                    .frame(width: 170, height: 170)
                                    .foregroundColor(LadonTheme.onSurface(0.03))
                                    .offset(x: 40, y: -50)
                                    .accessibilityHidden(true)
                            }
                            .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
                    )

                glassSection(header: "Security Status") {
                    Group {
                    // Frueher stand hier ein Countdown auf die naechste
                    // Signed-PreKey-Rotation (alle 48 h) samt Fortschrittsbalken.
                    // Dieser Schluessel stammt aus dem alten X3DH-Verfahren und
                    // wird von V2 nirgends mehr gelesen — die Anzeige zaehlte
                    // also auf ein folgenloses Ereignis, und der Warntext
                    // ("rotiert beim naechsten Senden") stimmte ebenfalls nicht.
                    // Was wirklich laeuft, ist ungleich staerker und steht jetzt
                    // hier: der Double Ratchet, belegt in RelayClientV2
                    // (dhRatchetSend/dhRatchetReceive, frisches ML-KEM je DH-Schritt).
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 10) {
                            Image(systemName: "arrow.triangle.2.circlepath")
                                .foregroundColor(LadonTheme.greenInk)
                            Text("Key Rotation")
                                .font(.manrope(15.5, .bold))
                            Spacer()
                            Text("Continuous")
                                .font(.manrope(15, .extrabold))
                                .foregroundColor(LadonTheme.greenInk)
                                .fontWeight(.semibold)
                        }

                        Text("Every message gets a fresh key. Each time the conversation turns around, the whole key chain is renewed, with a fresh post-quantum key exchange every time. Nothing here needs your attention.")
                            .font(.caption)
                            .foregroundColor(LadonTheme.textSecondary)
                    }
                    }
                    .padding(16)
                }

                glassSection(header: "Advanced Security") {
                    // 16 pt per row, 1 pt hairlines between the rows.
                    VStack(alignment: .leading, spacing: 0) {
                    // FIX CRIT-7: Accurately describe feature — uses Ed25519 signatures,
                    // not zero-knowledge proofs. Honesty prevents false security claims.
                    protectionRow("checkmark.seal.fill", "Message Authenticity", "Ed25519 + ML-DSA-65 signatures")
                        .padding(16)
                    CardDivider()
                    protectionRow("eye.slash.fill", "Sealed Sender", "Server cannot see who sends messages")
                        .padding(16)
                    CardDivider()
                    protectionRow("waveform.path", "Cover Traffic", "Hides real communication patterns")
                        .padding(16)
                    CardDivider()
                    protectionRow("atom", "Post-Quantum Cryptography", "ML-KEM-768 + ML-DSA-65 (NIST)")
                        .padding(16)
                    CardDivider()
                    protectionRow("network", "Tor Routing", "All messages travel via Tor")
                        .padding(16)

                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "info.circle")
                            .foregroundColor(LadonTheme.greenInk)
                        Text("These protections add extra layers beyond end-to-end encryption. Hybrid signatures (Ed25519 + ML-DSA-65) verify authenticity, sealed sender hides the sender from the server, cover traffic masks communication patterns, post-quantum cryptography protects against future quantum computers, and Tor hides from your network which servers you reach and hides your IP address from our servers.")
                            .font(.footnote)
                            .foregroundColor(LadonTheme.textSecondary)
                    }
                    .padding(12)
                    .background(LadonTheme.paper2)
                    .cornerRadius(14)
                    .padding(16)
                    }
                }

                glassSection(header: "About") {
                    Group {
                    HStack {
                        Text("App Version")
                        Spacer()
                            // L3 FIX: Dynamic version from Bundle instead of hardcoded
                            // Test builds made outside Xcode set LADON_TEST_BUILD
                            // ("<commit count>-<short hash>") so the installed stand is
                            // visible; empty for normal builds. The real build number
                            // (CFBundleVersion, App Store lineage) is never touched.
                            Text("\(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "2.0") (\(Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"))" + ((Bundle.main.infoDictionary?["LadonTestBuild"] as? String).flatMap { $0.isEmpty ? nil : " · Test \($0)" } ?? ""))
                            .foregroundColor(LadonTheme.textSecondary)
                    }
                    
                    VStack(alignment: .leading, spacing: 0) {
                        Button(action: { withAnimation { showEncryptionDetails.toggle() } }) {
                            HStack {
                                Text("Encryption Details")
                                Spacer()
                                Image(systemName: showEncryptionDetails ? "chevron.down" : "chevron.right")
                                    .foregroundColor(LadonTheme.textSecondary)
                            }
                            .foregroundColor(LadonTheme.textPrimary)
                        }
                        
                        if showEncryptionDetails {
                            FadingSeparator()
                                .padding(.vertical, 8)
                            
                            VStack(alignment: .leading, spacing: 10) {
                                HStack(alignment: .top, spacing: 12) {
                                    Image(systemName: "lock.fill")
                                        .frame(width: 24, alignment: .leading)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Message Encryption").fontWeight(.semibold)
                                        Text("A hybrid double ratchet. Every message uses its own encryption key, and the key chain moves forward with every turn of the conversation.").font(.caption).foregroundColor(LadonTheme.textSecondary)
                                    }
                                    Spacer()
                                }
                                
                                HStack(alignment: .top, spacing: 12) {
                                    Image(systemName: "key.fill")
                                        .frame(width: 24, alignment: .leading)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Key Exchange").fontWeight(.semibold)
                                        Text("Each code you exchange carries a one-time key, so the first message already uses a fresh key exchange. Every exchange is hybrid: X25519 combined with ML-KEM-768, so an attacker would have to break both.").font(.caption).foregroundColor(LadonTheme.textSecondary)
                                    }
                                    Spacer()
                                }
                                
                                HStack(alignment: .top, spacing: 12) {
                                    Image(systemName: "shield.fill")
                                        .frame(width: 24, alignment: .leading)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Digital Signatures").fontWeight(.semibold)
                                        Text("Hybrid signatures: Ed25519 combined with ML-DSA-65. Each message is signed to prevent tampering and impersonation, and both signatures must be valid.").font(.caption).foregroundColor(LadonTheme.textSecondary)
                                    }
                                    Spacer()
                                }
                                
                                HStack(alignment: .top, spacing: 12) {
                                    Image(systemName: "link.circle.fill")
                                        .frame(width: 24, alignment: .leading)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Symmetric Encryption").fontWeight(.semibold)
                                        Text("ChaCha20-Poly1305 with 256-bit keys: authenticated encryption that detects any tampering with a message.").font(.caption).foregroundColor(LadonTheme.textSecondary)
                                    }
                                    Spacer()
                                }
                                
                                HStack(alignment: .top, spacing: 12) {
                                    Image(systemName: "arrow.2.circlepath")
                                        .frame(width: 24, alignment: .leading)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Key Derivation").fontWeight(.semibold)
                                        Text("HKDF (HMAC-based Key Derivation Function) generates cryptographically strong keys from shared secrets. Each conversation derives unique encryption keys.").font(.caption).foregroundColor(LadonTheme.textSecondary)
                                    }
                                    Spacer()
                                }
                                
                                HStack(alignment: .top, spacing: 12) {
                                    Image(systemName: "bolt.fill")
                                        .frame(width: 24, alignment: .leading)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Forward Secrecy").fontWeight(.semibold)
                                        Text("Double Ratchet continuously generates new keys. If your device is compromised later, messages that have already disappeared from it stay encrypted — the keys that could open them no longer exist.").font(.caption).foregroundColor(LadonTheme.textSecondary)
                                    }
                                    Spacer()
                                }
                                
                                HStack(alignment: .top, spacing: 12) {
                                    Image(systemName: "globe")
                                        .frame(width: 24, alignment: .leading)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Quantum Protection").fontWeight(.semibold)
                                        Text("ML-KEM-768 and ML-DSA-65 are NIST-standardized post-quantum algorithms (FIPS 203 and 204). Each is combined with a classic algorithm, so both would have to be broken.").font(.caption).foregroundColor(LadonTheme.textSecondary)
                                    }
                                    Spacer()
                                }
                            }
                            .padding(.vertical, 8)
                        }
                    }
                    
                    HStack {
                        Text("Security Level")
                        Spacer()
                        Text("Beta")
                            .foregroundColor(LadonTheme.greenInk)
                            .fontWeight(.semibold)
                    }
                    }
                    .padding(16)
                }
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 32)
                }
                .navigationTitle("")
                .navigationBarTitleDisplayMode(.inline)
                .toolbarBackground(.hidden, for: .navigationBar)
                .tint(LadonTheme.greenDeep)
            }
            }
        }
    }

}
