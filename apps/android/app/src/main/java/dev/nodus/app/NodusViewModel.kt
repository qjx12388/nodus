package dev.nodus.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.nodus.app.serial.UsbSerialBridge
import dev.nodus.app.service.NodusSessionService
import uniffi.nodus_mobile_ffi.MobileHost
import uniffi.nodus_mobile_ffi.MobileKeyInfo
import uniffi.nodus_mobile_ffi.MobileSftpEntry
import uniffi.nodus_mobile_ffi.MobileSftpSession
import uniffi.nodus_mobile_ffi.MobileSnippet
import uniffi.nodus_mobile_ffi.MobileTerminalSession
import uniffi.nodus_mobile_ffi.MobileTerminalSnapshot
import uniffi.nodus_mobile_ffi.MobileTheme
import uniffi.nodus_mobile_ffi.MobileTunnel
import uniffi.nodus_mobile_ffi.MobileTunnelController
import uniffi.nodus_mobile_ffi.MobileVaultInfo
import uniffi.nodus_mobile_ffi.NodusMobileCore
import java.io.File
import java.security.KeyStore
import java.util.Timer
import java.util.TimerTask
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class NodusViewModel(private val appContext: Context) {
    private val dbPath = File(appContext.filesDir, "nodus/vault.db").absolutePath
    private val core: NodusMobileCore = NodusMobileCore(dbPath)
    private val prefs = appContext.getSharedPreferences("nodus_prefs", Context.MODE_PRIVATE)
    private var tunnelController: MobileTunnelController? = runCatching { MobileTunnelController() }.getOrNull()
    val usbSerial = UsbSerialBridge(appContext)
    private var pollTimer: Timer? = null

    var isInitialized by mutableStateOf(core.isInitialized())
    var isUnlocked by mutableStateOf(core.isUnlocked())
    var recoveryKeyNotice by mutableStateOf<String?>(null)
    var errorMessage by mutableStateOf<String?>(null)
    var statusMessage by mutableStateOf<String?>(null)

    var vaults by mutableStateOf<List<MobileVaultInfo>>(emptyList())
    var activeVaultId by mutableStateOf("")
    var hosts by mutableStateOf<List<MobileHost>>(emptyList())
    var keys by mutableStateOf<List<MobileKeyInfo>>(emptyList())
    var snippets by mutableStateOf<List<MobileSnippet>>(emptyList())
    var tunnels by mutableStateOf<List<MobileTunnel>>(emptyList())
    var themes by mutableStateOf<List<MobileTheme>>(core.listThemes())
    var selectedThemeId by mutableStateOf("termius-dark")

    var activeTerminal by mutableStateOf<MobileTerminalSession?>(null)
    var activeHostTitle by mutableStateOf("Terminal")
    var activeHostId by mutableStateOf<String?>(null)
    var terminalSnapshot by mutableStateOf<MobileTerminalSnapshot?>(null)

    var sftpSession by mutableStateOf<MobileSftpSession?>(null)
    var sftpPath by mutableStateOf(".")
    var sftpEntries by mutableStateOf<List<MobileSftpEntry>>(emptyList())

    var syncServerUrl by mutableStateOf(prefs.getString("sync_url", "") ?: "")
    var syncEmail by mutableStateOf(prefs.getString("sync_email", "") ?: "")
    var aiEndpoint by mutableStateOf(prefs.getString("ai_endpoint", "") ?: "")
    var aiModel by mutableStateOf(prefs.getString("ai_model", "gpt-4o-mini") ?: "gpt-4o-mini")
    var aiApiKey by mutableStateOf("")
    var aiLastReply by mutableStateOf("")

    fun activeTheme(): MobileTheme? = themes.firstOrNull { it.id == selectedThemeId }

    fun initVault(password: String, saveBiometricKek: Boolean) {
        runCatching {
            val rk = core.initPersonal(password)
            recoveryKeyNotice = rk
            val kek = core.unlock(password)
            if (saveBiometricKek) storeBiometricKek(kek)
            isInitialized = true
            isUnlocked = true
            activeVaultId = core.personalVaultId()
            refreshAll()
        }.onFailure { errorMessage = it.message }
    }

    fun unlockWithPassword(password: String, saveBiometricKek: Boolean) {
        runCatching {
            val kek = core.unlock(password)
            if (saveBiometricKek) storeBiometricKek(kek)
            isUnlocked = true
            activeVaultId = core.personalVaultId()
            refreshAll()
        }.onFailure { errorMessage = it.message }
    }

    fun hasBiometricKek(): Boolean = prefs.contains("bio_kek_ct")

    fun unlockWithBiometrics() {
        runCatching {
            val kek = loadBiometricKek() ?: error("Biometric KEK not stored yet")
            core.unlockWithKek(kek)
            isUnlocked = true
            activeVaultId = core.personalVaultId()
            refreshAll()
        }.onFailure { errorMessage = it.message }
    }

    fun lock() {
        pollTimer?.cancel()
        activeTerminal?.disconnect()
        activeTerminal = null
        NodusSessionService.stop(appContext)
        core.lock()
        isUnlocked = false
    }

    fun refreshAll() {
        if (!isUnlocked) return
        runCatching {
            vaults = core.listVaults()
            if (activeVaultId.isEmpty() && vaults.isNotEmpty()) {
                activeVaultId = vaults.first().id
            }
            if (activeVaultId.isEmpty()) return
            hosts = core.listHosts(activeVaultId)
            keys = core.listKeys(activeVaultId)
            snippets = core.listSnippets(activeVaultId)
            tunnels = core.listTunnels(activeVaultId)
        }.onFailure { errorMessage = it.message }
    }

    fun addHost(label: String, address: String, port: Int, protocol: String, username: String?) {
        runCatching {
            core.upsertHost(
                activeVaultId,
                null,
                label,
                address,
                port.toUShort(),
                protocol,
                username?.takeIf { it.isNotBlank() },
                emptyList()
            )
            refreshAll()
        }.onFailure { errorMessage = it.message }
    }

    fun generateKey(label: String, alg: String) {
        runCatching {
            core.generateSshKey(activeVaultId, label, alg)
            refreshAll()
        }.onFailure { errorMessage = it.message }
    }

    fun addSnippet(name: String, script: String) {
        runCatching {
            core.addSnippet(activeVaultId, name, "", script)
            refreshAll()
        }.onFailure { errorMessage = it.message }
    }

    fun connectHost(host: MobileHost) {
        runCatching {
            pollTimer?.cancel()
            activeTerminal?.disconnect()
            val sess = MobileTerminalSession.connectHost(core, activeVaultId, host.id, 80u, 28u)
            activeTerminal = sess
            activeHostTitle = host.label
            activeHostId = host.id
            NodusSessionService.start(appContext, "${host.label} (${host.address})")
            startPolling()
        }.onFailure { errorMessage = it.message }
    }

    fun startLocalEmulator() {
        pollTimer?.cancel()
        val emu = MobileTerminalSession.newEmulator(80u, 24u)
        emu.feedRawBytes("Nodus Android VT100 Emulator Ready\r\n".toByteArray())
        activeTerminal = emu
        activeHostTitle = "Local Emulator"
        activeHostId = null
        terminalSnapshot = emu.snapshotLines(selectedThemeId)
    }

    fun openUsbOtgSerial(baudRate: Int = 115200): Boolean {
        val emu = MobileTerminalSession.newEmulator(80u, 24u)
        val ok = usbSerial.openFirstAvailable(baudRate) { bytes ->
            emu.feedRawBytes(bytes)
        }
        if (ok) {
            activeTerminal = emu
            activeHostTitle = "USB OTG Serial ($baudRate)"
            startPolling()
        } else {
            errorMessage = "No USB serial device with granted permission found"
        }
        return ok
    }

    private fun startPolling() {
        pollTimer?.cancel()
        pollTimer = Timer(true).apply {
            scheduleAtFixedRate(object : TimerTask() {
                override fun run() {
                    val sess = activeTerminal ?: return
                    terminalSnapshot = sess.snapshotLines(selectedThemeId)
                }
            }, 40L, 60L)
        }
    }

    fun sendText(txt: String) {
        val sess = activeTerminal ?: return
        sess.sendInput(txt.toByteArray())
        terminalSnapshot = sess.snapshotLines(selectedThemeId)
    }

    fun sendSpecial(key: String, ctrl: Boolean = false, alt: Boolean = false) {
        val sess = activeTerminal ?: return
        sess.sendSpecialKey(key, ctrl, alt, false)
        terminalSnapshot = sess.snapshotLines(selectedThemeId)
    }

    fun openSftp(host: MobileHost) {
        runCatching {
            val s = MobileSftpSession.connectHost(core, activeVaultId, host.id)
            sftpSession = s
            sftpPath = "."
            sftpEntries = s.listDir(".")
        }.onFailure { errorMessage = it.message }
    }

    fun navSftp(path: String) {
        val s = sftpSession ?: return
        runCatching {
            sftpEntries = s.listDir(path)
            sftpPath = path
        }.onFailure { errorMessage = it.message }
    }

    fun startTunnel(tunnel: MobileTunnel) {
        runCatching {
            val bound = tunnelController?.startTunnel(core, activeVaultId, tunnel.id)
            statusMessage = "Tunnel active on $bound"
        }.onFailure { errorMessage = it.message }
    }

    fun suggestOffline(prefix: String): List<String> =
        core.suggestCommands(activeVaultId.takeIf { it.isNotEmpty() }, activeHostId, prefix)

    fun askAi(prompt: String) {
        prefs.edit().putString("ai_endpoint", aiEndpoint).putString("ai_model", aiModel).apply()
        runCatching {
            aiLastReply = core.aiAskCommand(aiEndpoint, aiApiKey, aiModel, "Linux POSIX shell", prompt)
        }.onFailure { errorMessage = it.message }
    }

    fun syncLoginAndNow(accountPass: String, register: Boolean) {
        prefs.edit().putString("sync_url", syncServerUrl).putString("sync_email", syncEmail).apply()
        runCatching {
            core.syncLogin(syncServerUrl, syncEmail, accountPass, null, register)
            val rep = core.syncNow()
            statusMessage = "Synced ${rep.vaultsSynced} vault(s): ↑${rep.pushed} ↓${rep.pulled}"
            refreshAll()
        }.onFailure { errorMessage = it.message }
    }

    private fun getOrCreateAesKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val alias = "nodus_biometric_kek_wrap"
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    private fun storeBiometricKek(kek: ByteArray) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateAesKey())
        val ct = cipher.doFinal(kek)
        prefs.edit()
            .putString("bio_kek_ct", Base64.encodeToString(ct, Base64.NO_WRAP))
            .putString("bio_kek_iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .apply()
    }

    private fun loadBiometricKek(): ByteArray? {
        val ctB64 = prefs.getString("bio_kek_ct", null) ?: return null
        val ivB64 = prefs.getString("bio_kek_iv", null) ?: return null
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            getOrCreateAesKey(),
            GCMParameterSpec(128, Base64.decode(ivB64, Base64.NO_WRAP))
        )
        return cipher.doFinal(Base64.decode(ctB64, Base64.NO_WRAP))
    }
}
