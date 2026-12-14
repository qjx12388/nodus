import SwiftUI

struct TerminalScreenView: View {
    @ObservedObject var vm: NodusViewModel
    @State private var inputLine = ""
    @State private var ctrlActive = false
    @State private var altActive = false
    @State private var showAi = false
    @State private var showSnippets = false
    @State private var aiGoal = ""

    var suggestions: [String] {
        vm.suggestOffline(inputLine)
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if showAi {
                    HStack {
                        TextField("Ask AI for command (secrets redacted)...", text: $aiGoal)
                            .textFieldStyle(.roundedBorder)
                        Button("Ask") { vm.askAi(prompt: aiGoal) }
                            .buttonStyle(.borderedProminent)
                    }
                    .padding(8)
                    if !vm.aiLastReply.isEmpty {
                        HStack {
                            Text(vm.aiLastReply).font(.caption.monospaced())
                            Spacer()
                            Button("Insert") { inputLine = vm.aiLastReply }
                                .buttonStyle(.bordered).controlSize(.small)
                        }
                        .padding(.horizontal, 8)
                    }
                }

                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 1) {
                        if let snap = vm.terminalSnapshot {
                            ForEach(Array(snap.lines.enumerated()), id: \.offset) { _, line in
                                Text(line)
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(Color(rgba: vm.activeTheme?.foreground ?? 0xE6EDF3FF))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        } else {
                            Text("No active session. Select a host or launch Local Emulator.")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .padding()
                        }
                    }
                    .padding(8)
                }
                .background(Color(rgba: vm.activeTheme?.background ?? 0x0D1117FF))

                if !suggestions.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack {
                            ForEach(suggestions, id: \.self) { sug in
                                Button(sug) { inputLine = sug }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                            }
                        }
                        .padding(.horizontal, 8).padding(.vertical, 4)
                    }
                }

                if showSnippets && !vm.snippets.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(vm.snippets, id: \.id) { snip in
                                Button("▶ \(snip.name)") { vm.runSnippet(snip) }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                            }
                        }
                        .padding(.horizontal, 8).padding(.vertical, 4)
                    }
                }

                // Touch-first accessory bar
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        Button("ESC") { vm.sendSpecialKey("esc") }
                        Button("TAB") { vm.sendSpecialKey("tab") }
                        Button("CTRL+C") { vm.sendSpecialKey("c", ctrl: true) }
                        Button(ctrlActive ? "CTRL*" : "CTRL") { ctrlActive.toggle() }
                        Button(altActive ? "ALT*" : "ALT") { altActive.toggle() }
                        Button("↑") { vm.sendSpecialKey("up") }
                        Button("↓") { vm.sendSpecialKey("down") }
                        Button("←") { vm.sendSpecialKey("left") }
                        Button("→") { vm.sendSpecialKey("right") }
                        Button("|") { vm.sendTerminalText("|") }
                        Button("/") { vm.sendTerminalText("/") }
                        Button("~") { vm.sendTerminalText("~") }
                        Button("-") { vm.sendTerminalText("-") }
                        Button("Snips") { showSnippets.toggle() }
                        Button("AI") { showAi.toggle() }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .padding(.horizontal, 8).padding(.vertical, 4)
                }

                HStack {
                    TextField("Command / keystroke...", text: $inputLine)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                    Button("Send") {
                        if ctrlActive && inputLine.count == 1 {
                            vm.sendSpecialKey(inputLine, ctrl: true, alt: altActive)
                            ctrlActive = false
                            altActive = false
                        } else {
                            vm.sendTerminalText(inputLine + "\r")
                        }
                        inputLine = ""
                    }
                    .buttonStyle(.borderedProminent)
                }
                .padding(8)
            }
            .navigationTitle(vm.activeHostTitle)
            .toolbar {
                Button("Emulator") { vm.openLocalEmulator() }
            }
        }
    }
}

extension Color {
    init(rgba: UInt32) {
        let r = Double((rgba >> 24) & 0xff) / 255.0
        let g = Double((rgba >> 16) & 0xff) / 255.0
        let b = Double((rgba >> 8) & 0xff) / 255.0
        self.init(red: r, green: g, blue: b)
    }
}
