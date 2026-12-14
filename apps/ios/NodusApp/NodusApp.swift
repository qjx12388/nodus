import SwiftUI

@main
struct NodusApp: App {
    @StateObject private var vm = NodusViewModel()

    var body: some Scene {
        WindowGroup {
            Group {
                if !vm.isInitialized || !vm.isUnlocked {
                    LockView(vm: vm)
                } else {
                    MainRootView(vm: vm)
                }
            }
            .preferredColorScheme(vm.activeTheme?.isDark == false ? .light : .dark)
            .tint(Color(red: 0.0, green: 0.80, blue: 0.48))
        }
    }
}

struct MainRootView: View {
    @ObservedObject var vm: NodusViewModel
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var selection: String = "hosts"

    var body: some View {
        if sizeClass == .regular {
            NavigationSplitView {
                List {
                    sidebarRow("hosts", title: "Hosts", icon: "server.rack")
                    sidebarRow("terminal", title: "Terminal", icon: "terminal")
                    sidebarRow("sftp", title: "SFTP", icon: "folder")
                    sidebarRow("keychain", title: "Keychain", icon: "key.fill")
                    sidebarRow("tools", title: "Snippets & Tunnels", icon: "curlybraces")
                    sidebarRow("settings", title: "Cloud, Sync & AI", icon: "cloud")
                }
                .navigationTitle("Nodus")
            } detail: {
                detailView(for: selection)
            }
        } else {
            TabView(selection: $selection) {
                HostsView(vm: vm, onOpenTerminal: { selection = "terminal" }, onOpenSftp: { selection = "sftp" })
                    .tabItem { Label("Hosts", systemImage: "server.rack") }
                    .tag("hosts")
                TerminalScreenView(vm: vm)
                    .tabItem { Label("Terminal", systemImage: "terminal") }
                    .tag("terminal")
                SftpBrowserView(vm: vm)
                    .tabItem { Label("SFTP", systemImage: "folder") }
                    .tag("sftp")
                KeychainView(vm: vm)
                    .tabItem { Label("Keys", systemImage: "key.fill") }
                    .tag("keychain")
                SnippetsTunnelsView(vm: vm)
                    .tabItem { Label("Snippets", systemImage: "curlybraces") }
                    .tag("tools")
                SettingsView(vm: vm)
                    .tabItem { Label("Settings", systemImage: "gear") }
                    .tag("settings")
            }
        }
    }

    @ViewBuilder
    private func detailView(for tab: String) -> some View {
        switch tab {
        case "terminal": TerminalScreenView(vm: vm)
        case "sftp": SftpBrowserView(vm: vm)
        case "keychain": KeychainView(vm: vm)
        case "tools": SnippetsTunnelsView(vm: vm)
        case "settings": SettingsView(vm: vm)
        default:
            HostsView(vm: vm, onOpenTerminal: { selection = "terminal" }, onOpenSftp: { selection = "sftp" })
        }
    }

    private func sidebarRow(_ id: String, title: String, icon: String) -> some View {
        Button {
            selection = id
        } label: {
            Label(title, systemImage: icon)
        }
        .listRowBackground(selection == id ? Color.accentColor.opacity(0.18) : Color.clear)
    }
}
