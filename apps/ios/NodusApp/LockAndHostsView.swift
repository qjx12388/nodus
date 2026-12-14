import SwiftUI

struct LockView: View {
    @ObservedObject var vm: NodusViewModel
    @State private var password = ""
    @State private var enableBio = true

    var body: some View {
        VStack(spacing: 18) {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 52))
                .foregroundStyle(Color(red: 0.0, green: 0.80, blue: 0.48))
            Text("Nodus Vault")
                .font(.largeTitle.bold())
            Text(vm.isInitialized ? "Zero-Knowledge Argon2id + XChaCha20-Poly1305" : "Create your master vault password")
                .font(.footnote)
                .foregroundStyle(.secondary)

            SecureField("Master Password", text: $password)
                .textFieldStyle(.roundedBorder)
                .padding(.horizontal, 32)

            Toggle("Enable FaceID / TouchID Quick Unlock", isOn: $enableBio)
                .padding(.horizontal, 32)

            if let err = vm.errorBanner {
                Text(err).font(.caption).foregroundStyle(.red).padding(.horizontal)
            }

            if vm.isInitialized {
                Button("Unlock Vault") {
                    vm.unlockWithPassword(password, enableBiometrics: enableBio)
                }
                .buttonStyle(.borderedProminent)

                Button("Unlock with FaceID / TouchID") {
                    vm.unlockWithFaceId()
                }
                .buttonStyle(.bordered)
            } else {
                Button("Initialize Encrypted Vault") {
                    vm.initVault(password: password, enableBiometrics: enableBio)
                }
                .buttonStyle(.borderedProminent)
            }

            if let rk = vm.recoveryKeyNotice {
                Text("Save Recovery Key:\n\(rk)")
                    .font(.caption.monospaced())
                    .padding()
                    .background(.thinMaterial)
                    .cornerRadius(8)
            }
        }
        .padding()
    }
}

struct HostsView: View {
    @ObservedObject var vm: NodusViewModel
    var onOpenTerminal: () -> Void
    var onOpenSftp: () -> Void
    @State private var search = ""
    @State private var showAdd = false
    @State private var showQuickConnect = false
    @State private var quickTarget = ""
    @State private var newLabel = ""
    @State private var newAddr = ""
    @State private var newPort = "22"
    @State private var newUser = ""

    var filtered: [MobileHost] {
        if search.isEmpty { return vm.hosts }
        return vm.hosts.filter {
            $0.label.localizedCaseInsensitiveContains(search) ||
            $0.address.localizedCaseInsensitiveContains(search)
        }
    }

    var body: some View {
        NavigationStack {
            List {
                ForEach(filtered, id: \.id) { host in
                    HStack {
                        VStack(alignment: .leading) {
                            Text(host.label).font(.headline)
                            Text("\(host.protocol) • \(host.username ?? "default")@\(host.address):\(host.port)")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("SSH") {
                            vm.connectHost(host)
                            onOpenTerminal()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        Button("SFTP") {
                            vm.openSftp(for: host)
                            onOpenSftp()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
            .searchable(text: $search, prompt: "Filter hosts")
            .navigationTitle("Hosts")
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button { showQuickConnect = true } label: { Image(systemName: "bolt.fill") }
                    Button { showAdd = true } label: { Image(systemName: "plus") }
                }
            }
            .alert("Quick Connect", isPresented: $showQuickConnect) {
                TextField("user@host:port", text: $quickTarget)
                Button("Connect") {
                    vm.quickConnect(target: quickTarget)
                    onOpenTerminal()
                }
                Button("Cancel", role: .cancel) {}
            }
            .sheet(isPresented: $showAdd) {
                NavigationStack {
                    Form {
                        TextField("Label", text: $newLabel)
                        TextField("Host / IP", text: $newAddr)
                        TextField("Port", text: $newPort)
                        TextField("Username", text: $newUser)
                    }
                    .navigationTitle("New Host")
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Save") {
                                vm.saveHost(
                                    label: newLabel,
                                    address: newAddr,
                                    port: UInt16(newPort) ?? 22,
                                    protocolName: "ssh",
                                    username: newUser.isEmpty ? nil : newUser
                                )
                                showAdd = false
                            }
                        }
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { showAdd = false }
                        }
                    }
                }
            }
        }
    }
}
