// SPDX-License-Identifier: GPL-3.0-or-later
import AuthenticationServices
import Foundation

/// macOS 14+ Credential Provider extension for Safeky passkeys. All
/// cryptographic operations and the passkey private key stay in the desktop
/// vault; this extension only converts AuthenticationServices requests to the
/// authenticated local broker protocol and back.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let broker = BrokerClient()

    // MARK: - Passkey registration

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            cancel(.failed)
            return
        }
        let rpId = identity.relyingPartyIdentifier
        let excludedIds: [Data]
        if #available(macOS 15.0, *) {
            excludedIds = request.excludedCredentials?.map {
                (descriptor: ASAuthorizationPlatformPublicKeyCredentialDescriptor) -> Data in
                descriptor.credentialID
            } ?? []
        } else {
            excludedIds = []
        }
        let excluded: [String] = excludedIds.map { (id: Data) -> String in
            CredentialProviderViewController.hex(id)
        }
        let params: [String: Any] = [
            "rp_id": rpId,
            "rp_name": rpId,
            "user_handle": Self.hex(identity.userHandle),
            "username": identity.userName,
            "user_display_name": identity.userName,
            "client_data_hash": Self.hex(request.clientDataHash),
            "exclude_credentials": excluded,
            // macOS authorization UI and the system passkey flow precede this
            // interactive registration callback.
            "user_verified": true,
        ]
        do {
            let created = try broker.call(method: "passkey_create", params: params)
            guard let credentialIdHex = created["credential_id"] as? String,
                  let attestationHex = created["attestation_object"] as? String,
                  let credentialId = Self.data(fromHex: credentialIdHex),
                  let attestation = Self.data(fromHex: attestationHex) else {
                cancel(.failed)
                return
            }
            let credential = ASPasskeyRegistrationCredential(
                relyingParty: rpId,
                clientDataHash: request.clientDataHash,
                credentialID: credentialId,
                attestationObject: attestation
            )
            extensionContext.completeRegistrationRequest(using: credential) { _ in
                let savedIdentity = ASPasskeyCredentialIdentity(
                    relyingPartyIdentifier: rpId,
                    userName: identity.userName,
                    credentialID: credentialId,
                    userHandle: identity.userHandle,
                    recordIdentifier: credentialIdHex
                )
                ASCredentialIdentityStore.shared.saveCredentialIdentities([savedIdentity]) { _, _ in }
            }
        } catch {
            cancel(.failed)
        }
    }

    // MARK: - Passkey assertion

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        guard let request = credentialRequest as? ASPasskeyCredentialRequest else {
            cancel(.failed)
            return
        }
        // Never claim a user-verified assertion without system interaction.
        requestAssertion(request, userVerified: false, interactive: false)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        guard let request = credentialRequest as? ASPasskeyCredentialRequest else {
            cancel(.failed)
            return
        }
        requestAssertion(request, userVerified: true, interactive: true)
    }

    private func requestAssertion(
        _ request: ASPasskeyCredentialRequest,
        userVerified: Bool,
        interactive: Bool
    ) {
        guard let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            cancel(.failed)
            return
        }
        let rpId = identity.relyingPartyIdentifier
        let params: [String: Any] = [
            "rp_id": rpId,
            "client_data_hash": Self.hex(request.clientDataHash),
            "allow_credentials": [Self.hex(identity.credentialID)],
            "user_verified": userVerified,
        ]
        do {
            let assertion = try broker.call(method: "passkey_get", params: params)
            guard let credentialIdHex = assertion["credential_id"] as? String,
                  let authDataHex = assertion["auth_data"] as? String,
                  let signatureHex = assertion["signature"] as? String,
                  let credentialId = Self.data(fromHex: credentialIdHex),
                  let authData = Self.data(fromHex: authDataHex),
                  let signature = Self.data(fromHex: signatureHex) else {
                cancel(.failed)
                return
            }
            let userHandleHex = assertion["user_handle"] as? String ?? ""
            let userHandle = Self.data(fromHex: userHandleHex) ?? identity.userHandle
            let credential = ASPasskeyAssertionCredential(
                userHandle: userHandle,
                relyingParty: rpId,
                signature: signature,
                clientDataHash: request.clientDataHash,
                authenticatorData: authData,
                credentialID: credentialId
            )
            extensionContext.completeAssertionRequest(using: credential)
        } catch {
            if !interactive {
                cancel(.userInteractionRequired)
            } else {
                cancel(.failed)
            }
        }
    }

    private func cancel(_ code: ASExtensionError.Code) {
        let error = NSError(domain: ASExtensionErrorDomain, code: code.rawValue)
        extensionContext.cancelRequest(withError: error)
    }

    private static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    private static func data(fromHex text: String) -> Data? {
        let characters = Array(text.utf8)
        guard characters.count % 2 == 0 else { return nil }
        var output = Data(capacity: characters.count / 2)
        var index = 0
        while index < characters.count {
            let pair = String(decoding: characters[index..<(index + 2)], as: UTF8.self)
            guard let byte = UInt8(pair, radix: 16) else { return nil }
            output.append(byte)
            index += 2
        }
        return output
    }
}
