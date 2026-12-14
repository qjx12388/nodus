package dev.nodus.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.nodus.app.NodusViewModel

@Composable
fun LockScreen(vm: NodusViewModel, onRequestBiometric: () -> Unit) {
    var password by remember { mutableStateOf("") }
    var bioEnabled by remember { mutableStateOf(true) }

    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text("Nodus Vault", style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(6.dp))
        Text(
            if (vm.isInitialized) "Argon2id + XChaCha20-Poly1305 Zero-Knowledge Vault"
            else "Create Master Password",
            style = MaterialTheme.typography.bodySmall
        )
        Spacer(Modifier.height(16.dp))
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text("Master Password") },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Checkbox(checked = bioEnabled, onCheckedChange = { bioEnabled = it })
            Text("Enable Biometric Quick Unlock")
        }
        vm.errorMessage?.let {
            Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
        Spacer(Modifier.height(12.dp))
        if (vm.isInitialized) {
            Button(onClick = { vm.unlockWithPassword(password, bioEnabled) }, modifier = Modifier.fillMaxWidth()) {
                Text("Unlock Vault")
            }
            if (vm.hasBiometricKek()) {
                Spacer(Modifier.height(8.dp))
                OutlinedButton(onClick = onRequestBiometric, modifier = Modifier.fillMaxWidth()) {
                    Text("Unlock with Biometrics")
                }
            }
        } else {
            Button(onClick = { vm.initVault(password, bioEnabled) }, modifier = Modifier.fillMaxWidth()) {
                Text("Initialize Encrypted Vault")
            }
        }
        vm.recoveryKeyNotice?.let { rk ->
            Spacer(Modifier.height(12.dp))
            Card {
                Text("Recovery Key:\n$rk", fontFamily = FontFamily.Monospace, modifier = Modifier.padding(12.dp))
            }
        }
    }
}

@Composable
fun HostsScreen(vm: NodusViewModel, onOpenTerminal: () -> Unit, onOpenSftp: () -> Unit) {
    var search by remember { mutableStateOf("") }
    var showAdd by remember { mutableStateOf(false) }
    var showQuick by remember { mutableStateOf(false) }
    var quickTarget by remember { mutableStateOf("") }
    var newLabel by remember { mutableStateOf("") }
    var newAddr by remember { mutableStateOf("") }
    var newPort by remember { mutableStateOf("22") }
    var newUser by remember { mutableStateOf("") }

    Column(Modifier.fillMaxSize().padding(12.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                placeholder = { Text("Search hosts...") },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            Spacer(Modifier.width(6.dp))
            OutlinedButton(onClick = { showQuick = true }) { Text("⚡ Quick") }
            Spacer(Modifier.width(6.dp))
            Button(onClick = { showAdd = true }) { Text("+ Host") }
        }
        Spacer(Modifier.height(8.dp))
        val filtered = vm.hosts.filter {
            search.isBlank() || it.label.contains(search, ignoreCase = true) || it.address.contains(search, ignoreCase = true)
        }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(filtered, key = { it.id }) { host ->
                Card(Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(12.dp).fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(host.label, fontWeight = FontWeight.SemiBold)
                            Text("${host.protocol} • ${host.username ?: "default"}@${host.address}:${host.port}", style = MaterialTheme.typography.bodySmall)
                        }
                        Button(onClick = { vm.connectHost(host); onOpenTerminal() }) { Text("SSH") }
                        Spacer(Modifier.width(6.dp))
                        OutlinedButton(onClick = { vm.openSftp(host); onOpenSftp() }) { Text("SFTP") }
                    }
                }
            }
        }
    }

    if (showAdd) {
        AlertDialog(
            onDismissRequest = { showAdd = false },
            title = { Text("Add SSH Host") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(newLabel, { newLabel = it }, label = { Text("Label") })
                    OutlinedTextField(newAddr, { newAddr = it }, label = { Text("Host / IP") })
                    OutlinedTextField(newPort, { newPort = it }, label = { Text("Port") })
                    OutlinedTextField(newUser, { newUser = it }, label = { Text("Username") })
                }
            },
            confirmButton = {
                Button(onClick = {
                    vm.addHost(newLabel, newAddr, newPort.toIntOrNull() ?: 22, "ssh", newUser)
                    showAdd = false
                }) { Text("Save") }
            },
            dismissButton = { TextButton(onClick = { showAdd = false }) { Text("Cancel") } }
        )
    }

    if (showQuick) {
        AlertDialog(
            onDismissRequest = { showQuick = false },
            title = { Text("Quick Connect SSH") },
            text = {
                OutlinedTextField(quickTarget, { quickTarget = it }, label = { Text("user@host:port") }, singleLine = true)
            },
            confirmButton = {
                Button(onClick = {
                    vm.quickConnect(quickTarget)
                    showQuick = false
                    onOpenTerminal()
                }) { Text("Connect") }
            },
            dismissButton = { TextButton(onClick = { showQuick = false }) { Text("Cancel") } }
        )
    }
}

@Composable
fun TerminalScreen(vm: NodusViewModel) {
    var input by remember { mutableStateOf("") }
    var ctrl by remember { mutableStateOf(false) }
    var alt by remember { mutableStateOf(false) }
    var showAi by remember { mutableStateOf(false) }
    var showSnips by remember { mutableStateOf(false) }
    var aiPrompt by remember { mutableStateOf("") }
    val suggestions = remember(input) { vm.suggestOffline(input) }

    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(vm.activeHostTitle, fontWeight = FontWeight.SemiBold)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(onClick = { vm.startLocalEmulator() }) { Text("Emu") }
                OutlinedButton(onClick = { vm.openUsbOtgSerial() }) { Text("USB") }
                OutlinedButton(onClick = { showSnips = !showSnips }) { Text("Snips") }
                OutlinedButton(onClick = { showAi = !showAi }) { Text("AI") }
            }
        }
        if (showAi) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(aiPrompt, { aiPrompt = it }, label = { Text("AI Prompt (redacted)") }, modifier = Modifier.weight(1f))
                Button(onClick = { vm.askAi(aiPrompt) }) { Text("Ask") }
            }
            if (vm.aiLastReply.isNotEmpty()) {
                Row(Modifier.padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(vm.aiLastReply, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                    TextButton(onClick = { input = vm.aiLastReply }) { Text("Insert") }
                }
            }
        }
        val bg = vm.activeTheme()?.background?.let { Color(((it.toLong() ushr 8) or 0xFF000000L)) } ?: Color(0xFF0D1117)
        val fg = vm.activeTheme()?.foreground?.let { Color(((it.toLong() ushr 8) or 0xFF000000L)) } ?: Color(0xFFE6EDF3)
        LazyColumn(
            modifier = Modifier.weight(1f).fillMaxWidth().background(bg).padding(8.dp)
        ) {
            val lines = vm.terminalSnapshot?.lines ?: listOf("Tap SSH on a host or Emulator / USB OTG above.")
            items(lines) { line ->
                Text(line, color = fg, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
            }
        }
        if (showSnips && vm.snippets.isNotEmpty()) {
            Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 8.dp, vertical = 4.dp)) {
                vm.snippets.forEach { s ->
                    AssistChip(onClick = { vm.runSnippet(s.script) }, label = { Text("▶ ${s.name}") }, modifier = Modifier.padding(end = 6.dp))
                }
            }
        }
        if (suggestions.isNotEmpty()) {
            Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 8.dp, vertical = 4.dp)) {
                suggestions.forEach { s ->
                    AssistChip(onClick = { input = s }, label = { Text(s) }, modifier = Modifier.padding(end = 6.dp))
                }
            }
        }
        Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 8.dp, vertical = 4.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            FilledTonalButton(onClick = { vm.sendSpecial("esc") }) { Text("ESC") }
            FilledTonalButton(onClick = { vm.sendSpecial("tab") }) { Text("TAB") }
            FilledTonalButton(onClick = { vm.sendSpecial("c", ctrl = true) }) { Text("CTRL+C") }
            FilledTonalButton(onClick = { ctrl = !ctrl }) { Text(if (ctrl) "CTRL*" else "CTRL") }
            FilledTonalButton(onClick = { alt = !alt }) { Text(if (alt) "ALT*" else "ALT") }
            FilledTonalButton(onClick = { vm.sendSpecial("up") }) { Text("↑") }
            FilledTonalButton(onClick = { vm.sendSpecial("down") }) { Text("↓") }
            FilledTonalButton(onClick = { vm.sendSpecial("left") }) { Text("←") }
            FilledTonalButton(onClick = { vm.sendSpecial("right") }) { Text("→") }
            FilledTonalButton(onClick = { vm.sendText("|") }) { Text("|") }
            FilledTonalButton(onClick = { vm.sendText("/") }) { Text("/") }
            FilledTonalButton(onClick = { vm.sendText("~") }) { Text("~") }
            FilledTonalButton(onClick = { vm.sendText("-") }) { Text("-") }
        }
        Row(Modifier.fillMaxWidth().padding(8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(input, { input = it }, placeholder = { Text("Command...") }, modifier = Modifier.weight(1f), singleLine = true)
            Spacer(Modifier.width(8.dp))
            Button(onClick = {
                if (ctrl && input.length == 1) {
                    vm.sendSpecial(input, ctrl = true, alt = alt)
                    ctrl = false; alt = false
                } else {
                    vm.sendText(input + "\r")
                }
                input = ""
            }) { Text("Send") }
        }
    }
}

@Composable
fun KeychainScreen(vm: NodusViewModel) {
    var label by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().padding(12.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(label, { label = it }, label = { Text("New Ed25519 Key Label") }, modifier = Modifier.weight(1f))
            Button(onClick = { if (label.isNotBlank()) { vm.generateKey(label, "ed25519"); label = "" } }) { Text("Generate") }
        }
        Spacer(Modifier.height(8.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(vm.keys, key = { it.id }) { k ->
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(10.dp)) {
                        Text("${k.label} (${k.algorithm})", fontWeight = FontWeight.SemiBold)
                        Text(k.fingerprintSha256, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                    }
                }
            }
        }
    }
}

@Composable
fun SftpScreen(vm: NodusViewModel) {
    Column(Modifier.fillMaxSize().padding(12.dp)) {
        Text("SFTP Path: ${vm.sftpPath}", fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(8.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(vm.sftpEntries, key = { it.fullPath }) { e ->
                Card(onClick = { if (e.isDir) vm.navSftp(e.fullPath) }, modifier = Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(10.dp).fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(if (e.isDir) "[DIR] ${e.name}" else e.name)
                        Text("${e.size} B", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}

@Composable
fun SnippetsAndSettingsScreen(vm: NodusViewModel) {
    var snipName by remember { mutableStateOf("") }
    var snipScript by remember { mutableStateOf("") }
    var accountPass by remember { mutableStateOf("") }

    LazyColumn(Modifier.fillMaxSize().padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Text("Snippets (${vm.snippets.size}) & Tunnels (${vm.tunnels.size})", fontWeight = FontWeight.Bold)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(snipName, { snipName = it }, label = { Text("Name") }, modifier = Modifier.weight(1f))
                OutlinedTextField(snipScript, { snipScript = it }, label = { Text("Script") }, modifier = Modifier.weight(1f))
                Button(onClick = { if (snipName.isNotBlank()) { vm.addSnippet(snipName, snipScript); snipName = ""; snipScript = "" } }) { Text("Add") }
            }
        }
        items(vm.tunnels, key = { it.id }) { t ->
            Card(Modifier.fillMaxWidth()) {
                Row(Modifier.padding(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(t.label, fontWeight = FontWeight.SemiBold)
                        Text("${t.kind} ${t.bindAddress}:${t.bindPort} -> ${t.targetHost}:${t.targetPort}", style = MaterialTheme.typography.bodySmall)
                    }
                    Button(onClick = { vm.startTunnel(t) }) { Text("Start") }
                }
            }
        }
        item {
            HorizontalDivider()
            Text("Cloud Sync & AI Settings", fontWeight = FontWeight.Bold)
            OutlinedTextField(vm.syncServerUrl, { vm.syncServerUrl = it }, label = { Text("nodusd Server URL") }, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(vm.syncEmail, { vm.syncEmail = it }, label = { Text("Account Email") }, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(accountPass, { accountPass = it }, label = { Text("Account Password") }, visualTransformation = PasswordVisualTransformation(), modifier = Modifier.fillMaxWidth())
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { vm.syncLoginAndNow(accountPass, false) }) { Text("Login & Sync") }
                OutlinedButton(onClick = { vm.syncLoginAndNow(accountPass, true) }) { Text("Register") }
            }
            OutlinedTextField(vm.aiEndpoint, { vm.aiEndpoint = it }, label = { Text("AI Endpoint (OpenAI/Ollama/Anthropic)") }, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(vm.aiModel, { vm.aiModel = it }, label = { Text("AI Model") }, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(6.dp))
            Button(onClick = { vm.lock() }, colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)) {
                Text("Lock Vault")
            }
        }
    }
}
