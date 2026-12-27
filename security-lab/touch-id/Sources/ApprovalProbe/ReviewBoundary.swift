import CryptoKit
import Foundation

public enum ReviewPreferences {
    public static let outputSharingKey = "shareCommandOutputByDefault"
    public static func shareOutputByDefault(in defaults: UserDefaults = .standard) -> Bool {
        defaults.object(forKey: outputSharingKey) as? Bool ?? true
    }
}

public enum ReviewError: Error { case invalidRequest, invalidAuthority, expired, invalidProof, alreadyDecided, submissionUnconfirmed, missingSessionPort }

private func encoded<T: Encodable>(_ value: T) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return try encoder.encode(value)
}

/// Lab-only request format. No broker, OS account or execution path accepts it.
public struct ReviewRequest: Codable, Equatable, Sendable {
    public let domain: String
    public let id: UUID
    public let nonce: UUID
    public let operatingSystem: String
    public let account: String
    public let machine: String
    public let enrollment: UUID
    public let createdAt: Int64
    public let expiresAt: Int64
    public let argv: [String]
    public let workingDirectory: String
    public let timeoutSeconds: Int
    public let authentication: String

    public init(enrollment: UUID, now: Int64) {
        domain = "sudo-relay/native-review-lab/request/v1"
        id = UUID(); nonce = UUID(); machine = "local-receipt-lab"; self.enrollment = enrollment
        let version = ProcessInfo.processInfo.operatingSystemVersion
        operatingSystem = "macOS \(version.majorVersion).\(version.minorVersion)" + (version.patchVersion == 0 ? "" : ".\(version.patchVersion)")
        account = "test-user"
        createdAt = now; expiresAt = now + 300
        argv = ["/usr/bin/printf", "Review boundary test only"]
        workingDirectory = "/"; timeoutSeconds = 30; authentication = "touch-id"
    }

    public func bytes() throws -> Data { try encoded(self) }

    fileprivate func validate(now: Int64) throws {
        guard domain == "sudo-relay/native-review-lab/request/v1", machine == "local-receipt-lab",
              operatingSystem.utf8.count <= 40,
              operatingSystem.range(of: #"^macOS [0-9]+\.[0-9]+(?:\.[0-9]+)?$"#, options: .regularExpression) != nil,
              account == "test-user", authentication == "touch-id", workingDirectory == "/", timeoutSeconds == 30,
              argv.count >= 1, argv.count <= 16, argv[0].hasPrefix("/"),
              argv.allSatisfy({ $0.utf8.count <= 1024 && $0.unicodeScalars.allSatisfy { (32...126).contains($0.value) } }),
              createdAt >= 0, expiresAt > createdAt, expiresAt - createdAt <= 300
        else { throw ReviewError.invalidRequest }
        guard now >= createdAt, now < expiresAt else { throw ReviewError.expired }
    }
}

public protocol NativeReviewContent: Sendable {
    var title: String { get }
    var purposeText: String { get }
    var outputLabel: String { get }
    var subtitle: String { get }
    var commandLabel: String { get }
    var createdAt: Int64 { get }
    var expiresAt: Int64 { get }
    func commandText() -> String
    func reviewText() throws -> String
}

public extension NativeReviewContent {
    var title: String { "Approval test" }
    var purposeText: String { "Record one signed test receipt for the command below. Nothing runs." }
    var outputLabel: String { "Share command output with the agent (test preference)" }
}

public struct AuthenticatedReview: NativeReviewContent {
    public let request: ReviewRequest
    private let requestBytes: Data
    public var subtitle: String { "\(request.machine) · \(request.operatingSystem) · \(request.account)" }
    public var createdAt: Int64 { request.createdAt }
    public var expiresAt: Int64 { request.expiresAt }
    public var commandLabel: String { "Example command · Not executed" }

    public init(bytes: Data, signature: Data, authority: Curve25519.Signing.PublicKey, now: Int64) throws {
        guard bytes.count <= 8192, signature.count == 64 else { throw ReviewError.invalidRequest }
        guard authority.isValidSignature(signature, for: bytes) else { throw ReviewError.invalidAuthority }
        let request = try JSONDecoder().decode(ReviewRequest.self, from: bytes)
        guard try request.bytes() == bytes else { throw ReviewError.invalidRequest }
        try request.validate(now: now)
        self.request = request; self.requestBytes = bytes
    }

    public func decision(shareOutput: Bool, now: Int64) throws -> Data {
        try request.validate(now: now)
        return try encoded(ReviewDecision(domain: "sudo-relay/native-review-lab/decision/v1",
                                          request: requestBytes, shareOutput: shareOutput, authentication: "touch-id"))
    }

    public func commandText() -> String {
        request.argv.map(quoteReviewArgument).joined(separator: " ")
    }

    // All review text comes from the verified model, never from chat-supplied HTML or a digest.
    public func reviewText() throws -> String {
        let arguments = try request.argv.enumerated().map { index, argument in
            "argv[\(index)] = \(String(decoding: try encoded(argument), as: UTF8.self))"
        }.joined(separator: "\n")
        return """
        RECEIPT ONLY — NO COMMAND RUNS
        Machine: \(request.machine)
        OS: \(request.operatingSystem)
        Account: \(request.account)
        Enrollment: \(request.enrollment)
        Request: \(request.id)
        Nonce: \(request.nonce)
        Valid from/to (Unix seconds): \(request.createdAt) / \(request.expiresAt)
        Authentication: \(request.authentication)
        Directory: \(request.workingDirectory)
        Timeout: \(request.timeoutSeconds) seconds
        Environment: empty (lab does not execute)
        \(arguments)
        Output sharing: your checkbox choice below is included in the signed decision.
        Domain: \(request.domain)
        """
    }
}

func quoteReviewArgument(_ argument: String) -> String {
    !argument.isEmpty && argument.unicodeScalars.allSatisfy {
        CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@%+=:,./-").contains($0)
    } ? argument : "'" + argument.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

private struct ReviewDecision: Codable {
    let domain: String
    let request: Data
    let shareOutput: Bool
    let authentication: String
}

public enum ReviewStatus: String, Sendable { case pending, approved, denied, expired, unknown }

public struct ReviewReceipt: Sendable {
    public let id: UUID
    public let decisionDigest: String
    public let shareOutput: Bool
}

/// In-memory receipt verifier, deliberately separate from UI and signing callbacks.
/// shortcut: process-local state only; durable recovery and protected enrollment remain deployment work.
// All mutable state and key operations are protected by lock; AppKit callers need synchronous completion.
public final class ReviewReceiptVerifier: @unchecked Sendable {
    private let lock = NSLock()
    private let request: ReviewRequest
    private let signer: P256.Signing.PublicKey
    private let authority: Curve25519.Signing.PrivateKey
    private var state = ReviewStatus.pending

    public init(signer: P256.Signing.PublicKey, now: Int64) {
        request = ReviewRequest(enrollment: UUID(), now: now)
        self.signer = signer; authority = Curve25519.Signing.PrivateKey()
    }

    public func issue() throws -> (bytes: Data, signature: Data, authority: Curve25519.Signing.PublicKey) {
        lock.lock(); defer { lock.unlock() }
        guard state == .pending else { throw ReviewError.alreadyDecided }
        let bytes = try request.bytes()
        return (bytes, try authority.signature(for: bytes), authority.publicKey)
    }

    public func deny() {
        lock.lock(); defer { lock.unlock() }
        if state == .pending { state = .denied }
    }

    public func status(id: UUID, now: Int64) -> ReviewStatus {
        lock.lock(); defer { lock.unlock() }
        guard id == request.id else { return .unknown }
        if state == .pending && now >= request.expiresAt { state = .expired }
        return state
    }

    public func consume(decision bytes: Data, signature: Data, now: Int64) throws -> ReviewReceipt {
        lock.lock(); defer { lock.unlock() }
        guard state == .pending else { throw ReviewError.alreadyDecided }
        if now >= request.expiresAt { state = .expired; throw ReviewError.expired }
        try request.validate(now: now)
        guard bytes.count <= 16384, signature.count <= 80 else { throw ReviewError.invalidProof }
        let decision = try JSONDecoder().decode(ReviewDecision.self, from: bytes)
        guard decision.domain == "sudo-relay/native-review-lab/decision/v1", decision.authentication == "touch-id",
              try decision.request == request.bytes(), try encoded(decision) == bytes,
              signer.isValidSignature(try P256.Signing.ECDSASignature(derRepresentation: signature), for: bytes)
        else { throw ReviewError.invalidProof }
        state = .approved
        return ReviewReceipt(id: request.id, decisionDigest: SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined(),
                             shareOutput: decision.shareOutput)
    }
}
