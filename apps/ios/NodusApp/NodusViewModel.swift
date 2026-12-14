import Foundation
import LocalAuthentication
import Security
import SwiftUI

@MainActor
final class NodusViewModel: ObservableObject {
    private let core: NodusMobileCore
    private let keychainAccount = "dev.nodus.app.master.kek"

    @Published var isInitialized = false
    @Published var isUnlocked = false
    @Published var recoveryKeyNotice: String?
    @Published var errorBanner: String?
    @Published var noticeBanner: String?

    @Published var vaults: [MobileVaultInfo] = []
    @Published var activeVaultId: String = ""
    @Published var hosts: [MobileHost] = []
    @Published var groups: [MobileGroup] = []
    @Published var keys: [MobileKeyInfo] = []
    @Published var identities: [MobileIdentityInfo] = []
    @Published var snippets: [MobileSnippet] = []
    @Published var tunnels: [MobileTunnel] = []
    @Published var themes: [MobileTheme] = []
    @Published var selectedThemeId: String = "termius-dark"

    // Terminal & SFTP
    @Published var activeTerminal: MobileTerminalSession?
    @Published var activeHostTitle: String = "Local Emulator"
    @Published var activeHostId: String?
    @Published var terminalSnapshot: MobileTerminalSnapshot?
    @Published var sftpSession: MobileSftpSession?
    @Published var sftpPath: String = "."
    @Published var sftpEntries: [MobileSftpEntry] = []

    // Cloud, Sync & AI prefs
    @Published var syncServerUrl: String = UserDefaults.standard.string(forKey: "syncServerUrl") ?? ""
    @Published var syncEmail: String = UserDefaults.standard.string(forKey: "syncEmail") ?? ""
    @Published var aiEndpoint: String = UserDefaults.standard.string(forKey: "aiEndpoint") ?? ""
    @Published var aiModel: String = UserDefaults.standard.string(forKey: "aiModel") ?? "gpt-4o-mini"
    @Published var aiApiKey: String = ""
    @Published var aiLastReply: String = ""

    private let tunnelController: MobileTunnelController?
    private var pollTimer: Timer?
    private var lastTerminalSeq: UInt64 = 0

    init() {
        let docs = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dbPath = docs.appendingPathComponent("nodus/vault.db").path
        self.core = try! NodusMobileCore(dbPath: dbPath)
        self.tunnelController = try? MobileTunnelController()
        self.isInitialized = core.isInitialized()
        self.isUnlocked = core.isUnlocked()
        self.themes = core.listThemes()
    }

    var activeTheme: MobileTheme? {
        themes.first { $0.id == selectedThemeId }
    }

    func initVault(password: String, enableBiometrics: Bool) {
        do {
            let rk = try core.initPersonal(password: password)
            recoveryKeyNotice = rk
            let kek = try core.unlock(password: password)
            if enableBiometrics { saveKekToKeychain(kek) }
            isInitialized = true
            isUnlocked = true
            activeVaultId = try core.personalVaultId()
            refreshAll()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func unlockWithPassword(_ password: String, enableBiometrics: Bool) {
        do {
            let kek = try core.unlock(password: password)
            if enableBiometrics { saveKekToKeychain(kek) }
            isUnlocked = true
            activeVaultId = try core.personalVaultId()
            refreshAll()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func unlockWithFaceId() {
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err),
              let kek = loadKekFromKeychain() else {
            errorBanner = "Biometrics not enrolled or KEK not stored in Keychain"
            return
        }
        ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Unlock Nodus Vault") { ok, _ in
            Task { @MainActor in
                if ok {
                    do {
                        try self.core.unlockWithKek(kekBytes: kek)
                        self.isUnlocked = true
                        self.activeVaultId = try self.core.personalVaultId()
                        self.refreshAll()
                    } catch {
                        self.errorBanner = error.localizedDescription
                    }
                } else {
                    self.errorBanner = "Biometric authentication failed"
                }
            }
        }
    }

    func lockVault() {
        pollTimer?.invalidate()
        activeTerminal?.disconnect()
        activeTerminal = nil
        lastTerminalSeq = 0
        core.lock()
        isUnlocked = false
    }

    func refreshAll() {
        guard isUnlocked else { return }
        do {
            vaults = try core.listVaults()
            if activeVaultId.isEmpty, let first = vaults.first {
                activeVaultId = first.id
            }
            guard !activeVaultId.isEmpty else { return }
            hosts = try core.listHosts(vaultId: activeVaultId)
            groups = try core.listGroups(vaultId: activeVaultId)
            keys = try core.listKeys(vaultId: activeVaultId)
            identities = try core.listIdentities(vaultId: activeVaultId)
            snippets = try core.listSnippets(vaultId: activeVaultId)
            tunnels = try core.listTunnels(vaultId: activeVaultId)
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func saveHost(label: String, address: String, port: UInt16, protocolName: String, username: String?) {
        do {
            _ = try core.upsertHost(
                vaultId: activeVaultId,
                hostId: nil,
                label: label,
                address: address,
                port: port,
                protocol: protocolName,
                username: username,
                tags: []
            )
            refreshAll()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func generateKey(label: String, algorithm: String) {
        do {
            _ = try core.generateSshKey(vaultId: activeVaultId, label: label, algorithm: algorithm)
            refreshAll()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func addSnippet(name: String, script: String) {
        do {
            _ = try core.addSnippet(vaultId: activeVaultId, name: name, description: "", script: script)
            refreshAll()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func connectHost(_ host: MobileHost) {
        do {
            pollTimer?.invalidate()
            activeTerminal?.disconnect()
            lastTerminalSeq = 0
            let sess = try MobileTerminalSession.connectHost(
                core: core,
                vaultId: activeVaultId,
                hostId: host.id,
                cols: 80,
                rows: 28
            )
            activeTerminal = sess
            activeHostTitle = host.label
            activeHostId = host.id
            startPollingTerminal()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func quickConnect(target: String) {
        let trimmed = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        var user: String? = nil
        var rest = trimmed
        if let at = trimmed.firstIndex(of: "@") {
            let u = String(trimmed[..<at])
            let r = String(trimmed[trimmed.index(after: at)...])
            if !u.isEmpty && !r.isEmpty {
                user = u
                rest = r
            }
        }
        var addr = rest
        var port: UInt16 = 22
        if let colon = rest.lastIndex(of: ":"), let parsed = UInt16(rest[rest.index(after: colon)...]) {
            addr = String(rest[..<colon])
            port = parsed
        }
        do {
            let hid = try core.upsertHost(
                vaultId: activeVaultId,
                hostId: nil,
                label: trimmed,
                address: addr,
                port: port,
                protocol: "ssh",
                username: user,
                tags: ["quick-connect"]
            )
            refreshAll()
            if let host = hosts.first(where: { $0.id == hid }) {
                connectHost(host)
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func openLocalEmulator() {
        pollTimer?.invalidate()
        lastTerminalSeq = 0
        let emu = MobileTerminalSession.newEmulator(cols: 80, rows: 24)
        emu.feedRawBytes(bytes: Data("Nodus Mobile Terminal Ready (VT100/ANSI)\r\n".utf8))
        activeTerminal = emu
        activeHostTitle = "Local Emulator"
        activeHostId = nil
        let snap = emu.snapshotLines(themeId: selectedThemeId)
        lastTerminalSeq = snap.seq
        terminalSnapshot = snap
    }

    private func startPollingTerminal() {
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.03, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, let sess = self.activeTerminal else { return }
                if let snap = sess.snapshotIfDirty(lastSeq: self.lastTerminalSeq, themeId: self.selectedThemeId) {
                    self.lastTerminalSeq = snap.seq
                    self.terminalSnapshot = snap
                }
            }
        }
    }

    func sendTerminalText(_ text: String) {
        guard let sess = activeTerminal else { return }
        sess.sendInput(bytes: Data(text.utf8))
        if let snap = sess.snapshotIfDirty(lastSeq: lastTerminalSeq, themeId: selectedThemeId) {
            lastTerminalSeq = snap.seq
            terminalSnapshot = snap
        }
    }

    func sendSpecialKey(_ name: String, ctrl: Bool = false, alt: Bool = false) {
        guard let sess = activeTerminal else { return }
        sess.sendSpecialKey(keyName: name, ctrl: ctrl, alt: alt, shift: false)
        if let snap = sess.snapshotIfDirty(lastSeq: lastTerminalSeq, themeId: selectedThemeId) {
            lastTerminalSeq = snap.seq
            terminalSnapshot = snap
        }
    }

    func runSnippet(_ snippet: MobileSnippet) {
        let rendered = (try? core.renderSnippetText(script: snippet.script, varsJson: "{}")) ?? snippet.script
        sendTerminalText(rendered.trimmingCharacters(in: .newlines) + "\r")
    }

    func openSftp(for host: MobileHost) {
        do {
            let sftp = try MobileSftpSession.connectHost(core: core, vaultId: activeVaultId, hostId: host.id)
            sftpSession = sftp
            sftpPath = "."
            sftpEntries = try sftp.listDir(path: ".")
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func navigateSftp(_ path: String) {
        guard let sftp = sftpSession else { return }
        do {
            sftpEntries = try sftp.listDir(path: path)
            sftpPath = path
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func startTunnel(_ tunnel: MobileTunnel) {
        do {
            if let bound = try tunnelController?.startTunnel(core: core, vaultId: activeVaultId, tunnelId: tunnel.id) {
                noticeBanner = "Tunnel \(tunnel.label) listening on \(bound)"
            }
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func suggestOffline(_ prefix: String) -> [String] {
        core.suggestCommands(vaultId: activeVaultId, hostId: activeHostId, prefix: prefix)
    }

    func askAi(prompt: String) {
        UserDefaults.standard.set(aiEndpoint, forKey: "aiEndpoint")
        UserDefaults.standard.set(aiModel, forKey: "aiModel")
        do {
            aiLastReply = try core.aiAskCommand(
                endpoint: aiEndpoint,
                apiKey: aiApiKey,
                model: aiModel,
                osHint: "Linux POSIX shell",
                prompt: prompt
            )
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func syncLoginAndNow(password: String, register: Bool) {
        UserDefaults.standard.set(syncServerUrl, forKey: "syncServerUrl")
        UserDefaults.standard.set(syncEmail, forKey: "syncEmail")
        do {
            _ = try core.syncLogin(serverUrl: syncServerUrl, email: syncEmail, password: password, totp: nil, register: register)
            let rep = try core.syncNow()
            noticeBanner = "Synced \(rep.vaultsSynced) vault(s): ↑\(rep.pushed) ↓\(rep.pulled)"
            refreshAll()
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    private func saveKekToKeychain(_ data: Data) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: keychainAccount,
        ]
        SecItemDelete(query as CFDictionary)
        let attrs: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: keychainAccount,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        SecItemAdd(attrs as CFDictionary, nil)
    }

    private func loadKekFromKeychain() -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: keychainAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: AnyObject?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess {
            return item as? Data
        }
        return nil
    }
}
