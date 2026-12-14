package dev.nodus.app

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.core.content.ContextCompat
import dev.nodus.app.ui.HostsScreen
import dev.nodus.app.ui.KeychainScreen
import dev.nodus.app.ui.LockScreen
import dev.nodus.app.ui.SftpScreen
import dev.nodus.app.ui.SnippetsAndSettingsScreen
import dev.nodus.app.ui.TerminalScreen

class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val vm = NodusViewModel(applicationContext)

        val promptBiometric = {
            val executor = ContextCompat.getMainExecutor(this)
            val prompt = BiometricPrompt(
                this,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        vm.unlockWithBiometrics()
                    }
                }
            )
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Unlock Nodus Vault")
                .setSubtitle("Authenticate to decrypt your SSH keychain")
                .setNegativeButtonText("Use Master Password")
                .build()
            prompt.authenticate(info)
        }

        setContent {
            val termiusDark = darkColorScheme(
                primary = Color(0xFF00CC7A),
                onPrimary = Color(0xFF0B1219),
                secondary = Color(0xFF5294FF),
                background = Color(0xFF141724),
                surface = Color(0xFF1A1F2E),
                surfaceVariant = Color(0xFF23293D),
                onBackground = Color(0xFFD7DAE0),
                onSurface = Color(0xFFD7DAE0)
            )
            MaterialTheme(colorScheme = termiusDark) {
                val snackbarHostState = remember { SnackbarHostState() }
                LaunchedEffect(vm.errorMessage, vm.statusMessage) {
                    val msg = vm.errorMessage ?: vm.statusMessage
                    if (msg != null) {
                        snackbarHostState.showSnackbar(msg)
                        vm.errorMessage = null
                        vm.statusMessage = null
                    }
                }

                if (!vm.isInitialized || !vm.isUnlocked) {
                    Scaffold(snackbarHost = { SnackbarHost(snackbarHostState) }) { pad ->
                        Box(Modifier.padding(pad)) {
                            LockScreen(vm = vm, onRequestBiometric = promptBiometric)
                        }
                    }
                } else {
                    var selectedTab by remember { mutableIntStateOf(0) }
                    val tabs = listOf("Hosts", "Term", "SFTP", "Keys", "More")
                    Scaffold(
                        snackbarHost = { SnackbarHost(snackbarHostState) },
                        bottomBar = {
                            NavigationBar {
                                tabs.forEachIndexed { idx, label ->
                                    NavigationBarItem(
                                        selected = selectedTab == idx,
                                        onClick = { selectedTab = idx },
                                        icon = { Text(label.take(1)) },
                                        label = { Text(label) }
                                    )
                                }
                            }
                        }
                    ) { pad ->
                        Box(Modifier.padding(pad)) {
                            when (selectedTab) {
                                0 -> HostsScreen(vm, onOpenTerminal = { selectedTab = 1 }, onOpenSftp = { selectedTab = 2 })
                                1 -> TerminalScreen(vm)
                                2 -> SftpScreen(vm)
                                3 -> KeychainScreen(vm)
                                else -> SnippetsAndSettingsScreen(vm)
                            }
                        }
                    }
                }
            }
        }
    }
}
