import CryptoKit
import Foundation
import Security
import LocalAuthentication

do {
    guard SecureEnclave.isAvailable,
          let wrapped = Data(base64Encoded: readLine() ?? ""),
          let message = Data(base64Encoded: readLine() ?? "")
    else { exit(1) }

    let context = LAContext()
    context.localizedReason = "Confirm this Latch gate operation"
    let key: SecureEnclave.P256.Signing.PrivateKey
    if wrapped.isEmpty {
        guard let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence], nil) else { exit(1) }
        key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access, authenticationContext: context)
    } else {
        key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: wrapped, authenticationContext: context)
    }
    let signature = try key.signature(for: message)
    print(key.publicKey.x963Representation.base64EncodedString())
    print(key.dataRepresentation.base64EncodedString())
    print(signature.derRepresentation.base64EncodedString())
} catch { exit(1) }
