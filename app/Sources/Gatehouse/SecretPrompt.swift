import AppKit
import SwiftUI

/// An agent asking you for a value (API key, pairing code, sudo password). The broker sends these
/// over the app's channel; your answer goes back the same way and never through the agent's chat.
struct SecretPrompt: Identifiable, Equatable {
    let id: String
    let agent: String
    let label: String
    let reason: String
    let placeholder: String
    let expiresAt: Date

    var agentTitle: String { Harness.byAgentName[agent]?.title ?? (agent.isEmpty ? "An agent" : agent) }

    init?(_ obj: [String: Any]) {
        guard let id = obj["request_id"] as? String, let label = obj["label"] as? String else { return nil }
        self.id = id
        self.label = label
        agent = obj["agent"] as? String ?? ""
        reason = obj["reason"] as? String ?? ""
        placeholder = obj["placeholder"] as? String ?? ""
        expiresAt = Date(timeIntervalSince1970: (obj["expires_at"] as? Double) ?? Date().addingTimeInterval(300).timeIntervalSince1970)
    }
}

/// Reads `op://vault/item/field` references with the 1Password CLI, as you. The 1Password app
/// asks you to approve (Touch ID) the first time.
enum OnePassword {
    static func isReference(_ s: String) -> Bool {
        s.hasPrefix("op://") && s.count < 512 && !s.contains(where: { $0.isNewline })
    }

    static func cli() async -> String? {
        for p in ["/opt/homebrew/bin/op", "/usr/local/bin/op"] where FileManager.default.isExecutableFile(atPath: p) { return p }
        let found = (try? await Shell.login("command -v op"))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return found.hasPrefix("/") ? found : nil
    }

    static func read(_ ref: String) async throws -> String {
        guard isReference(ref) else { throw CommandError(message: "A 1Password reference starts with op://") }
        guard let op = await cli() else {
            throw CommandError(message: "The 1Password CLI (op) isn't installed. Install it and turn on \u{201C}Integrate with 1Password CLI\u{201D} in 1Password's Developer settings.")
        }
        let value = try await Shell.run(op, ["read", "--no-newline", ref])
        guard !value.isEmpty else { throw CommandError(message: "1Password returned an empty value.") }
        return value
    }
}

/// One floating panel per waiting request. Closing a panel only hides it: the request stays open
/// (menu bar, Needs You) until you answer, it expires, or the agent stops waiting.
@MainActor
final class SecretPanels {
    private var panels: [String: NSPanel] = [:]

    func show(_ p: SecretPrompt, model: AppModel) {
        if let w = panels[p.id] {
            w.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 480, height: 340),
                            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        panel.title = "\(p.agentTitle) is asking for a secret"
        panel.level = .floating
        panel.isReleasedWhenClosed = false
        panel.hidesOnDeactivate = false
        panel.contentView = NSHostingView(rootView: SecretPromptView(prompt: p).environmentObject(model))
        panel.center()
        panels[p.id] = panel
        panel.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func close(_ id: String) {
        panels.removeValue(forKey: id)?.close()
    }

    func closeAll() {
        for id in Array(panels.keys) { close(id) }
    }
}

struct SecretPromptView: View {
    enum Mode: String, CaseIterable, Identifiable {
        case typed, onePassword
        var id: String { rawValue }
        var label: String { self == .typed ? "Type it" : "1Password reference" }
    }

    @EnvironmentObject var model: AppModel
    let prompt: SecretPrompt

    @Local private var mode: Mode = .typed
    @Local private var value = ""
    @Local private var reference = ""
    @Local private var error: String?
    @Local private var working = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                Text(prompt.label).font(.title3.weight(.semibold)).textSelection(.enabled)
                if !prompt.reason.isEmpty {
                    Text("\u{201C}\(prompt.reason)\u{201D}").font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                }
                Text("Written by \(prompt.agentTitle), not by Gatehouse. Only answer if you asked it to do this.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Picker("", selection: $mode) {
                ForEach(Mode.allCases) { Text($0.label).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            if mode == .typed {
                SecureField(prompt.placeholder.isEmpty ? "Value" : prompt.placeholder, text: $value)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit(send)
            } else {
                TextField("op://vault/item/field", text: $reference)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .onSubmit(send)
            }
            if let error {
                Text(error).font(.caption).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            Text("The agent gets what you enter here as a private file it can pass to a command, not as chat text; the file is deleted after 24 hours. Never enter a website password Gatehouse keeps: give the agent the website\u{2019}s gatehouse:// reference instead, and Gatehouse signs in for it.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Text("Open until \(prompt.expiresAt.formatted(date: .omitted, time: .shortened))")
                    .font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("Decline") { value = ""; model.answerSecret(prompt.id, value: nil) }
                    .keyboardShortcut(.cancelAction)
                Button(working ? "Reading 1Password\u{2026}" : "Send to Agent", action: send)
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(working || (mode == .typed ? value.isEmpty : !OnePassword.isReference(reference)))
            }
        }
        .padding(20)
        .frame(width: 480)
    }

    private func send() {
        error = nil
        switch mode {
        case .typed:
            guard !value.isEmpty else { return }
            let v = value
            value = ""
            model.answerSecret(prompt.id, value: v)
        case .onePassword:
            let ref = reference.trimmingCharacters(in: .whitespaces)
            guard OnePassword.isReference(ref), !working else { return }
            working = true
            Task { @MainActor in
                defer { working = false }
                do {
                    model.answerSecret(prompt.id, value: try await OnePassword.read(ref))
                } catch {
                    self.error = error.localizedDescription
                }
            }
        }
    }
}
