import CryptoKit
import Foundation
import LocalAuthentication

public func isAuthenticationCancellation(_ error: Error) -> Bool {
    let error = error as NSError
    return error.domain == LAError.errorDomain && error.code == LAError.Code.userCancel.rawValue
}

public func requiresErrorNotice(_ error: Error) -> Bool {
    if case ReviewError.expired = error { return false }
    return !isAuthenticationCancellation(error)
}

public func reviewFailureNotice(_ error: Error) -> (title: String, message: String) {
    if case ReviewError.submissionUnconfirmed = error {
        return ("Receipt confirmation lost",
            "The receipt may have been recorded, but confirmation was lost. Nothing executes in this lab. No retry was attempted.")
    }
    return ("Test approval failed", "Nothing executes in this lab.\n\(errorSummary(error))")
}

public func executionFailureNotice(_ error: Error) -> (title: String, message: String) {
    if case ReviewError.submissionUnconfirmed = error {
        return ("Approval confirmation lost",
            "The command may have run, but confirmation was lost. No retry was attempted. Check its status in chat.")
    }
    if case ReviewError.missingSessionPort = error {
        return ("Restart your chat client",
            "The relay adapter didn’t send the connection details for this review. Finish any updates, then quit and reopen your chat client. Check the original request’s status before requesting another command.")
    }
    if case ReviewError.invalidAuthority = error {
        return ("Approval failed",
            "Sudo Relay couldn’t verify the connection or signing key. Check the destination and the request’s status in chat. No automatic retry was attempted.")
    }
    return ("Approval failed",
        "The review stopped. Check the request’s status in chat. No automatic retry was attempted.")
}

// Authentication errors can include biometric configuration metadata in userInfo.
public func errorSummary(_ error: Error) -> String {
    let error = error as NSError
    return "\(error.domain) \(error.code)"
}

public struct Challenge: Encodable, Sendable {
    public let domain = "sudo-relay-touch-id-experiment-v1"
    public let id: UUID
    public let sequence: Int
    public let expiresAt: Int64
    public let machine = "local-experiment-only"
    public let argv = ["/usr/bin/printf", "Touch ID experiment only"]
    public let shareOutput = false

    public init(sequence: Int, now: Date = Date()) {
        id = UUID()
        self.sequence = sequence
        expiresAt = Int64(now.timeIntervalSince1970) + 300
    }

    // This lab format cannot authorize the broker's CBOR/Ed25519 protocol.
    public func bytes() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }

    public func verify(
        _ signature: P256.Signing.ECDSASignature,
        key: P256.Signing.PublicKey,
        now: Date = Date()
    ) throws -> Bool {
        guard now.timeIntervalSince1970 < Double(expiresAt) else { return false }
        return try key.isValidSignature(signature, for: bytes())
    }
}
