// Latch OIDC issuer key: a Secure Enclave P-256 key with no user-presence
// requirement, so a Hub or daemon signs tokens unattended. Unlike the gate
// approval key (presence/enclave.swift) it never asks for Touch ID.
import CryptoKit
import Foundation
import Security

do {
    guard SecureEnclave.isAvailable,
          let wrappedLine = readLine(), let messageLine = readLine(),
          let wrapped = Data(base64Encoded: wrappedLine),
          let message = Data(base64Encoded: messageLine)
    else { exit(1) }

    let key: SecureEnclave.P256.Signing.PrivateKey
    if wrapped.isEmpty {
        guard let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            [.privateKeyUsage], nil) else { exit(1) }
        key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
    } else {
        key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: wrapped)
    }
    let signature = try key.signature(for: message)
    print(key.publicKey.x963Representation.base64EncodedString())
    print(key.dataRepresentation.base64EncodedString())
    print(signature.rawRepresentation.base64EncodedString())
} catch { exit(1) }
