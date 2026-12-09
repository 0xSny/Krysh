import Foundation
import LocalAuthentication
import Security

enum KeychainStore {
    private static let service = "dev.krysh.vault"
    private static let masterAccount = "master_password"

    @discardableResult
    static func saveMasterPassword(_ password: String) -> Bool {
        let data = Data(password.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: masterAccount,
        ]
        SecItemDelete(query as CFDictionary)

        var cfErr: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .userPresence,
            &cfErr
        ) else {
            _ = cfErr?.takeRetainedValue()
            return false
        }
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessControl as String] = acl
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    static func hasSavedMasterPassword() -> Bool {
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: masterAccount,
            kSecReturnData as String: false,
            kSecUseAuthenticationContext as String: ctx,
        ]
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    static func loadMasterPasswordWithBiometrics(reason: String = "解锁 Krysh 加密主机库") async -> String? {
        let ctx = LAContext()
        ctx.localizedReason = reason
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: masterAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: ctx,
        ]
        return await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                var result: AnyObject?
                let status = SecItemCopyMatching(query as CFDictionary, &result)
                if status == errSecSuccess, let data = result as? Data,
                   let pw = String(data: data, encoding: .utf8) {
                    cont.resume(returning: pw)
                } else {
                    cont.resume(returning: nil)
                }
            }
        }
    }

    static func clearMasterPassword() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: masterAccount,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
