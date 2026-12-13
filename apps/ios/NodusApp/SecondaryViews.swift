import SwiftUI

struct KeychainView: View {
    @ObservedObject var vm: NodusViewModel
    @State private var keyLabel = ""
    @State private var alg = "ed25519"

    var body: some View {
        NavigationStack {
            List {
                Section("Generate Hardware/Vault SSH Key") {
                    TextField("Key Label", text: $keyLabel)
                    Picker("Algorithm", selection: $alg) {
                        Text("Ed25519").tag("ed25519")
                        Text("ECDSA P-256").tag("ecdsap256")
                        Text("RSA-4096").tag("rsa")
                    }
                    Button("Generate Keypair") {
                        vm.generateKey(label: keyLabel, algorithm: alg)
                        keyLabel = ""
                    }
                }
                Section("SSH Keys (\(vm.keys.count))") {
                    ForEach(vm.keys, id: \.id) { k in
                        VStack(alignment: .leading) {
                            Text("\(k.label) (\(k.algorithm))").font(.headline)
                            Text(k.fingerprintSha256).font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("Keychain")
        }
    }
}

struct SnippetsTunnelsView: View {
    @ObservedObject var vm: NodusViewModel
    @State private var snipName = ""
    @State private var snipScript = ""

    var body: some View {
        NavigationStack {
            List {
                Section("New Snippet") {
                    TextField("Name", text: $snipName)
                    TextField("Script (supports {{var:default}})", text: $snipScript)
                    Button("Add Snippet") {
                        vm.addSnippet(name: snipName, script: snipScript)
                        snipName = ""
                        snipScript = ""
                    }
                }
                Section("Saved Snippets (\(vm.snippets.count))") {
                    ForEach(vm.snippets, id: \.id) { s in
                        VStack(alignment: .leading) {
                            Text(s.name).font(.headline)
                            Text(s.script).font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                    }
                }
                Section("Port Forwarding Tunnels (\(vm.tunnels.count))") {
                    ForEach(vm.tunnels, id: \.id) { t in
                        HStack {
                            VStack(alignment: .leading) {
                                Text(t.label).font(.headline)
                                Text("\(t.kind) \(t.bindAddress):\(t.bindPort) → \(t.targetHost):\(t.targetPort)")
                                    .font(.caption)
                            }
                            Spacer()
                            Button("Start") { vm.startTunnel(t) }
                                .buttonStyle(.bordered).controlSize(.small)
                        }
                    }
                }
            }
            .navigationTitle("Snippets & Tunnels")
        }
    }
}

struct SftpBrowserView: View {
    @ObservedObject var vm: NodusViewModel

    var body: some View {
        NavigationStack {
            List {
                Section("Current Path: \(vm.sftpPath)") {
                    ForEach(vm.sftpEntries, id: \.fullPath) { entry in
                        Button {
                            if entry.isDir { vm.navigateSftp(entry.fullPath) }
                        } label: {
                            HStack {
                                Image(systemName: entry.isDir ? "folder.fill" : "doc.text")
                                Text(entry.name)
                                Spacer()
                                Text("\(entry.size) B").font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .navigationTitle("SFTP Browser")
        }
    }
}

struct SettingsView: View {
    @ObservedObject var vm: NodusViewModel
    @State private var accountPass = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Zero-Knowledge Cloud Sync") {
                    TextField("Server URL (nodusd)", text: $vm.syncServerUrl)
                    TextField("Email", text: $vm.syncEmail)
                    SecureField("Account Password", text: $accountPass)
                    HStack {
                        Button("Login & Sync") { vm.syncLoginAndNow(password: accountPass, register: false) }
                        Spacer()
                        Button("Register & Sync") { vm.syncLoginAndNow(password: accountPass, register: true) }
                    }
                }
                Section("Hybrid AI Endpoint") {
                    TextField("OpenAI / Anthropic / Ollama URL", text: $vm.aiEndpoint)
                    TextField("Model", text: $vm.aiModel)
                    SecureField("API Key", text: $vm.aiApiKey)
                }
                Section("Terminal Themes (\(vm.themes.count))") {
                    Picker("Theme", selection: $vm.selectedThemeId) {
                        ForEach(vm.themes, id: \.id) { t in
                            Text(t.name).tag(t.id)
                        }
                    }
                }
                Section {
                    Button("Lock Vault", role: .destructive) { vm.lockVault() }
                }
            }
            .navigationTitle("Settings")
        }
    }
}
