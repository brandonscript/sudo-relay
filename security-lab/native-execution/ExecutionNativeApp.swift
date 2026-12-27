import AppKit
import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Signed execution reviewer; never loads receipt signing keys.
@main
@MainActor
struct ExecutionNativeApp {
    static func main() {
        let arguments = Array(CommandLine.arguments.dropFirst())
        var sessionPort: UInt16?
        if arguments.count == 4 {
            guard arguments[0].hasPrefix("/"), arguments[2] == "--loopback-port",
                  let port = UInt16(arguments[3]), String(port) == arguments[3], port >= 1024 else { exit(2) }
            sessionPort = port
        }
        guard getuid() != 0, arguments == ["--enroll"] || arguments == ["--enroll-owner"] || arguments.count == 2 || sessionPort != nil else { exit(2) }
        guard CGSessionCopyCurrentDictionary() != nil else {
            FileHandle.standardError.write(Data("sudo-relay cannot access the graphical login session. A tool sandbox or headless session may block it. Launch the app with open -n -W /path/to/sudo-relay.app --args --enroll for key setup.\n".utf8))
            exit(1)
        }
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)
        Task { @MainActor in
            do {
                if arguments.count == 2 && arguments[0] == "--sign-policy" {
                    try signPolicy(arguments[1])
                    exit(0)
                }
                if arguments.count == 1 {
                    let owner = arguments == ["--enroll-owner"]
                    let store = try ReceiptSigningKeyStore(purpose: owner ? .executionOwner : .executionTrial)
                    try enroll(store: store, owner: owner)
                    exit(0)
                }
                if arguments[0] == "--remove-key" || arguments[0] == "--remove-owner-key" {
                    let store = try ReceiptSigningKeyStore(purpose: arguments[0] == "--remove-owner-key" ? .executionOwner : .executionTrial)
                    try removeKey(store: store, account: arguments[1], owner: arguments[0] == "--remove-owner-key")
                    exit(0)
                }
                let decision = try ExecutionDecision(
                    enrollment: URL(fileURLWithPath: CommandLine.arguments[1]),
                    requestID: CommandLine.arguments[2], sessionPort: sessionPort)
                let panel = try NativeReviewPanel(review: decision.review)
                if decision.ownerKey { panel.form.approve.title = "Approve with Mac authentication" }
                app.activate(ignoringOtherApps: true)
                guard panel.runReview() else {
                    if Int64(Date().timeIntervalSince1970) < decision.review.expiresAt {
                        try decision.deny(rejected: panel.wasDenied)
                    }
                    exit(0)
                }
                let store = try ReceiptSigningKeyStore(purpose: decision.ownerKey ? .executionOwner : .executionTrial)
                let wrapped = try store.load(account: decision.signingKeyAccount)
                let context = BiometricSigning.context()
                context.interactionNotAllowed = true
                defer { context.invalidate() }
                let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: wrapped,
                    authenticationContext: context)
                try decision.approve(publicKey: key.publicKey, shareOutput: panel.form.share.state == .on) { bytes in
                    try BiometricSigning.signInteractive(bytes, keyData: wrapped,
                        reason: decision.review.title, owner: decision.ownerKey).derRepresentation
                }
                FileHandle.standardOutput.write(Data("Execution approval accepted. Check MCP status for completion.\n".utf8))
                exit(0)
            } catch {
                // Deliberate authentication cancellation and expiry remain quiet.
                if requiresErrorNotice(error) {
                    let notice = executionFailureNotice(error)
                    let alert = NSAlert()
                    alert.messageText = notice.title
                    alert.informativeText = notice.message
                    alert.addButton(withTitle: "Close")
                    alert.runModal()
                }
                FileHandle.standardError.write(Data("Protected review stopped: \(errorSummary(error))\n".utf8))
                exit(1)
            }
        }
        app.run()
    }

    // Policy signatures have a distinct domain and can never authorize an execution.
    private static func signPolicy(_ id: String) throws {
        guard UUID(uuidString: id)?.uuidString.lowercased() == id else { throw ReviewError.invalidAuthority }
        let base = "/Library/Application Support/sudo-relay"
        let path = FileManager.default.fileExists(atPath: "\(base)/\(id)") ?
            "\(base)/\(id)/enrollment.json" : "\(base)/mac-console/enrollment.json"
        var current = URL(fileURLWithPath: path)
        while current.path != "/" {
            let attrs = try FileManager.default.attributesOfItem(atPath: current.path)
            guard attrs[.ownerAccountID] as? Int == 0, let perms = attrs[.posixPermissions] as? Int,
                  perms & 0o022 == 0, attrs[.type] as? FileAttributeType != .typeSymbolicLink
            else { throw ReviewError.invalidAuthority }
            current = current.deletingLastPathComponent()
        }
        let enrollment = try Data(contentsOf: URL(fileURLWithPath: path))
        guard let e = try JSONSerialization.jsonObject(with: enrollment) as? [String: Any],
              e["machine_id"] as? String == id, e["signing_key_id"] as? String == "human",
              e["approver_uid"] as? Int == Int(getuid()),
              let target = e["machine_name"] as? String,
              let stored = e["signing_key"] as? String, stored.hasPrefix("p256-sha256:"),
              stored.utf8.count == 142 else { throw ReviewError.invalidAuthority }
        let hex = Array(stored.dropFirst(12))
        guard hex.count == 130 else { throw ReviewError.invalidAuthority }
        let raw = try Data(stride(from: 0, to: 130, by: 2).map { i -> UInt8 in
            guard let b = UInt8(String(hex[i...i+1]), radix: 16) else { throw ReviewError.invalidAuthority }
            return b
        })
        let expected = try P256.Signing.PublicKey(x963Representation: raw)
        let data = FileHandle.standardInput.readData(ofLength: 65537)
        let options: JSONSerialization.WritingOptions = [.sortedKeys, .withoutEscapingSlashes]
        guard data.count <= 65536,
              let plan = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              try JSONSerialization.data(withJSONObject: plan, options: options) == data,
              plan["machine_id"] as? String == id,
              let issued = plan["issued"] as? Int, let revision = plan["revision"] as? Int,
              let rules = plan["rules"] as? [String: Any], rules["default"] as? String == "deny",
              let allow = rules["allow"] as? [[String: Any]], let deny = rules["deny"] as? [[String: Any]],
              allow.count + deny.count <= 128 else { throw ReviewError.invalidAuthority }
        let now = Int(Date().timeIntervalSince1970)
        guard issued <= now, now - issued < 600 else { throw ReviewError.invalidAuthority }
        let device = ProcessInfo.processInfo.hostName
        let body = try JSONSerialization.data(withJSONObject: ["device": device, "plan": plan], options: options)
        let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let alert = NSAlert()
        alert.messageText = "Change sudo rules on \(target)?"
        alert.informativeText = "Revision \(revision) replaces the command rules. Deny takes priority. Each run still needs approval.\n\nPairing ID \(id)\nPlan SHA-256\n\(digest)" +
            (allow.contains { $0["args"] as? String == "any" } ? "\n\nWarning! Unrestricted arguments can grant full root access." : "")
        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 530, height: 300))
        scroll.hasVerticalScroller = true
        let view = NSTextView(frame: scroll.contentView.bounds)
        view.isEditable = false
        view.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
        view.isVerticallyResizable = true
        view.autoresizingMask = [.width]
        view.string = String(decoding: try JSONSerialization.data(withJSONObject: rules, options: [options, .prettyPrinted]), as: UTF8.self)
        scroll.documentView = view
        alert.accessoryView = scroll
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Sign with Touch ID")
        NSApplication.shared.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertSecondButtonReturn else { exit(2) }
        let store = try ReceiptSigningKeyStore(purpose: .executionTrial)
        let wrapped = try store.load(account: ReceiptSigningKeyStore.account(for: expected))
        guard try publicKey(wrapped).x963Representation == raw else { throw ReviewError.invalidAuthority }
        let message = Data("sudo-relay/command-policy/v1\n".utf8) + body
        let signature = try BiometricSigning.signInteractive(message, keyData: wrapped,
            reason: "Change sudo rules on \(target)", owner: false).derRepresentation
        let reply = ["device": device, "signature": signature.map { String(format: "%02x", $0) }.joined()]
        FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: reply))
    }

    private static func publicKey(_ wrapped: Data) throws -> P256.Signing.PublicKey {
        let context = BiometricSigning.context()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: wrapped,
            authenticationContext: context).publicKey
    }

    private static func confirm(title: String, message: String, action: String) -> Bool {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: action)
        alert.addButton(withTitle: "Cancel")
        NSApplication.shared.activate(ignoringOtherApps: true)
        return alert.runModal() == .alertFirstButtonReturn
    }

    private static func enroll(store: ReceiptSigningKeyStore, owner: Bool) throws {
        guard confirm(title: "Set up an approval key",
            message: owner ? "This separate key permits Mac password or biometric confirmation. Pair it explicitly with each destination." : "Create a device-local Touch ID approval key. Only its public key is exported. Administrator pairing is required before commands can run.",
            action: owner ? "Set up with Mac authentication" : "Set up with Touch ID") else { return }
        let wrapped = try owner ? BiometricSigning.makeOwnerKey() : BiometricSigning.makeBiometricKey()
        let key = try publicKey(wrapped)
        let challenge = Data("sudo-relay/disposable-linux-key-setup/v1:\(UUID().uuidString)".utf8)
        let signature = try BiometricSigning.signInteractive(challenge, keyData: wrapped,
            reason: "Set up a sudo-relay approval key", owner: owner)
        guard key.isValidSignature(signature, for: challenge) else { throw ReviewError.invalidProof }
        let account = try store.store(wrapped, publicKey: key)
        print("Stored approval key fingerprint: \(account)")
        do {
            let loaded = try store.load(account: account)
            guard try publicKey(loaded).x963Representation == key.x963Representation else {
                throw ReviewError.invalidAuthority
            }
            struct PublicCandidate: Encodable {
                let version = 1
                let receipt_only = false
                let purpose: String
                let signing_key: String
                let keychain_account: String
                let keychain_group: String
                let approver_uid: UInt32
            }
            let candidate = PublicCandidate(purpose: owner ? "execution-owner-key-candidate-not-paired" : "execution-lab-public-key-candidate-not-paired", signing_key: "p256-sha256:" + key.x963Representation.map {
                String(format: "%02x", $0)
            }.joined(), keychain_account: account, keychain_group: store.group, approver_uid: getuid())
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let output = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(
                "Downloads/sudo-relay-execution-key-\(account).json")
            try encoder.encode(candidate).write(to: output, options: .withoutOverwriting)
            print("Approval key stored and read back. Public candidate: \(output.path)")
            print("No verifier paired. Nothing executed.")
        } catch {
            // Avoid leaving an unreported key when readback or public export fails.
            try store.remove(account: account)
            throw error
        }
    }

    private static func removeKey(store: ReceiptSigningKeyStore, account: String, owner: Bool) throws {
        try ReceiptSigningKeyStore.validateAccount(account)
        guard confirm(title: "Remove this approval key?", message: "Key fingerprint: \(account)\nThis removes only the local key. Broker revocation is a separate step.",
                      action: owner ? "Remove with Mac authentication" : "Remove with Touch ID") else { return }
        let wrapped = try store.load(account: account)
        let key = try publicKey(wrapped)
        guard ReceiptSigningKeyStore.account(for: key) == account else { throw ReviewError.invalidAuthority }
        let challenge = Data("sudo-relay/disposable-linux-key-removal/v1:\(UUID().uuidString)".utf8)
        let signature = try BiometricSigning.signInteractive(challenge, keyData: wrapped,
            reason: "Remove one sudo-relay approval key", owner: owner)
        guard key.isValidSignature(signature, for: challenge) else { throw ReviewError.invalidProof }
        try store.remove(account: account)
        print("Approval key removed. Nothing executed.")
    }
}
