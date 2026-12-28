#!/usr/bin/env python3
from pathlib import Path
import sys
root = Path(sys.argv[1])

def edit(rel, old, new):
    p = root / rel
    s = p.read_text(encoding="utf-8")
    if new in s:
        return
    if old not in s:
        raise SystemExit(f"Anchor not found in {rel}: {old[:120]!r}")
    p.write_text(s.replace(old, new, 1), encoding="utf-8")

edit("app/src/main/java/com/agon/app/data/Models.kt",
     '    val securityMode: Boolean = false,',
     '    val securityMode: Boolean = false,\n    val adultContentProtection: Boolean = false,')

edit("app/src/main/java/com/agon/app/data/CoinBank.kt",
     '    fun setSecurityMode(enabled: Boolean): Boolean = tx { it.copy(securityMode = enabled) }',
     """    fun setSecurityMode(enabled: Boolean): Boolean = tx { it.copy(securityMode = enabled) }

    fun setAdultContentProtection(enabled: Boolean): Boolean = tx { s ->
        if (s.adultContentProtection == enabled) return@tx null
        s.copy(adultContentProtection = enabled)
    }

    /** Called only after Hidden Apps PIN confirmation and successful device-policy release. */
    fun purchaseAdultContentProtectionRelease(): Boolean = tx { s ->
        if (!s.adultContentProtection) return@tx null
        val paid = debit(s, 10_000, System.currentTimeMillis()) ?: return@tx null
        paid.copy(adultContentProtection = false)
            .log(-10_000, "Adult content protection release", "Paid 10000 Coins to disable device-wide family DNS filtering")
    }""")

edit("app/src/main/java/com/agon/app/enforcement/DeviceOwner.kt",
     'import com.agon.app.MainActivity\n',
     'import com.agon.app.MainActivity\nimport com.agon.app.data.CoinBank\n')

edit("app/src/main/java/com/agon/app/enforcement/DeviceOwner.kt",
     '    /** Hardening applied automatically whenever Device Owner is active. Returns list of applied policies. */',
     """    private const val FAMILY_DNS_HOST = "family-filter-dns.cleanbrowsing.org"
    private const val DNS_PREFS = "meferes_adult_dns_backup"

    /** Apply Android 10+ device-wide Family Filter. Must run off the UI thread. */
    fun enableAdultContentProtection(ctx: Context): Boolean {
        if (Build.VERSION.SDK_INT < 29 || !isOwner(ctx)) return false
        val d = dpm(ctx); val a = admin(ctx)
        val prefs = ctx.getSharedPreferences(DNS_PREFS, Context.MODE_PRIVATE)
        return try {
            if (d.getGlobalPrivateDnsMode(a) == DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME &&
                d.getGlobalPrivateDnsHost(a) == FAMILY_DNS_HOST) {
                if (!prefs.getBoolean("backup_valid", false)) {
                    prefs.edit().putInt("old_mode", DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME)
                        .putString("old_host", FAMILY_DNS_HOST).putBoolean("backup_valid", true).apply()
                }
                d.addUserRestriction(a, UserManager.DISALLOW_CONFIG_PRIVATE_DNS)
                true
            } else {
                val oldMode = d.getGlobalPrivateDnsMode(a)
                val oldHost = d.getGlobalPrivateDnsHost(a).orEmpty()
                val result = d.setGlobalPrivateDnsModeSpecifiedHost(a, FAMILY_DNS_HOST)
                if (result != DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR) return false
                try {
                    d.addUserRestriction(a, UserManager.DISALLOW_CONFIG_PRIVATE_DNS)
                    prefs.edit().putInt("old_mode", oldMode).putString("old_host", oldHost).putBoolean("backup_valid", true).apply()
                    true
                } catch (t: Throwable) {
                    restorePrivateDns(d, a, oldMode, oldHost)
                    false
                }
            }
        } catch (_: Throwable) { false }
    }

    /** Remove the restriction and restore the previous host/mode as closely as Android allows. */
    fun disableAdultContentProtection(ctx: Context): Boolean {
        if (Build.VERSION.SDK_INT < 29 || !isOwner(ctx)) return false
        val d = dpm(ctx); val a = admin(ctx)
        val prefs = ctx.getSharedPreferences(DNS_PREFS, Context.MODE_PRIVATE)
        return try {
            d.clearUserRestriction(a, UserManager.DISALLOW_CONFIG_PRIVATE_DNS)
            if (prefs.getBoolean("backup_valid", false)) {
                val oldMode = prefs.getInt("old_mode", DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC)
                val oldHost = prefs.getString("old_host", null)
                val restored = restorePrivateDns(d, a, oldMode, oldHost)
                if (!restored) {
                    d.addUserRestriction(a, UserManager.DISALLOW_CONFIG_PRIVATE_DNS)
                    return false
                }
            } else {
                val result = d.setGlobalPrivateDnsModeOpportunistic(a)
                if (result != DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR) {
                    d.addUserRestriction(a, UserManager.DISALLOW_CONFIG_PRIVATE_DNS)
                    return false
                }
            }
            prefs.edit().clear().apply()
            true
        } catch (_: Throwable) { false }
    }

    private fun restorePrivateDns(d: DevicePolicyManager, a: ComponentName, mode: Int, host: String?): Boolean =
        try {
            val result = if (mode == DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME && !host.isNullOrBlank())
                d.setGlobalPrivateDnsModeSpecifiedHost(a, host)
            else
                // Android's public DPM API exposes opportunistic restore but no explicit OFF setter.
                d.setGlobalPrivateDnsModeOpportunistic(a)
            result == DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR
        } catch (_: Throwable) { false }

    /** Hardening applied automatically whenever Device Owner is active. Returns list of applied policies. */""")

edit("app/src/main/java/com/agon/app/enforcement/DeviceOwner.kt",
     '        val d = dpm(ctx); val a = admin(ctx); val applied = mutableListOf<String>()',
     """        val d = dpm(ctx); val a = admin(ctx); val applied = mutableListOf<String>()
        if (CoinBank.state.value.adultContentProtection && Build.VERSION.SDK_INT >= 29) {
            // Private DNS validation is blocking; restore the policy on a worker thread.
            Thread { enableAdultContentProtection(ctx) }.start()
            applied += "Adult-content Family DNS protection requested"
        }""")

edit("app/src/main/java/com/agon/app/ui/screens/SettingsScreen.kt",
     'import androidx.compose.runtime.Composable\n',
     'import androidx.compose.runtime.Composable\nimport androidx.compose.runtime.rememberCoroutineScope\nimport kotlinx.coroutines.Dispatchers\nimport kotlinx.coroutines.launch\nimport kotlinx.coroutines.withContext\n')
edit("app/src/main/java/com/agon/app/ui/screens/SettingsScreen.kt",
     '    var securityPin by remember { mutableStateOf("") }\n',
     """    var securityPin by remember { mutableStateOf("") }
    var adultPinDialog by remember { mutableStateOf(false) }
    var adultConfirmDialog by remember { mutableStateOf(false) }
    var adultPin by remember { mutableStateOf("") }
    var adultBusy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
""")

card = """            item {
                SectionLabel("Adult Content Protection", Modifier.padding(start = 20.dp, top = 16.dp))
                LuxCard(Modifier.fillMaxWidth().padding(horizontal = 16.dp), padding = PaddingValues(14.dp)) {
                    Text(if (currentState.adultContentProtection) "Family content filter is ON" else "Block adult websites across device connections", color = Ivory, fontWeight = FontWeight.SemiBold)
                    Text("Uses CleanBrowsing Family Filter through Android Private DNS and locks Private DNS settings. Requires Android 10+ and MEFERES Device Owner; Device Administrator alone is not enough.", color = Muted, fontSize = 12.sp)
                    Text("When enabled, turning it off requires the Hidden Apps PIN, explicit confirmation, and 10,000 Coins. The charge is made only if Android policy release succeeds.", color = Muted, fontSize = 12.sp)
                    if (!currentState.adultContentProtection) {
                        TextButton(enabled = !adultBusy, onClick = {
                            if (Build.VERSION.SDK_INT < 29) notify("Requires Android 10 or newer")
                            else if (!isOwner) notify("Device Owner is required; Device Administrator is not sufficient")
                            else if (!CoinBank.hasHiddenPin()) notify("Create a Hidden Apps PIN first")
                            else {
                                adultBusy = true
                                scope.launch {
                                    val ok = withContext(Dispatchers.IO) { DeviceOwner.enableAdultContentProtection(ctx) }
                                    if (ok && CoinBank.setAdultContentProtection(true)) notify("Adult Content Protection enabled")
                                    else {
                                        if (ok) withContext(Dispatchers.IO) { DeviceOwner.disableAdultContentProtection(ctx) }
                                        notify("Could not enable Family Filter. Check internet access and Device Owner status.")
                                    }
                                    adultBusy = false
                                }
                            }
                        }) { Text(if (adultBusy) "Applying…" else "Enable protection", color = Gold) }
                    } else {
                        TextButton(enabled = !adultBusy, onClick = { adultPin = ""; adultPinDialog = true }) {
                            Text(if (adultBusy) "Processing…" else "Disable · 10,000 Coins", color = Ruby)
                        }
                    }
                    Text("Filter provider: CleanBrowsing Family Filter. DNS filtering blocks listed domains, not every image/video embedded in apps; browser/app Secure DNS, VPNs, proxies, alternate user profiles or factory reset may bypass it.", color = Muted, fontSize = 11.sp)
                    Text(if (isOwner) "Device Owner: active" else "Device Owner: not active", color = if (isOwner) Emerald else Ruby, fontSize = 11.sp)
                }
            }
"""
edit("app/src/main/java/com/agon/app/ui/screens/SettingsScreen.kt",
     '            item {\n                SectionLabel("Tasks backup · .mfrs", Modifier.padding(start = 20.dp, top = 16.dp))',
     card + '            item {\n                SectionLabel("Tasks backup · .mfrs", Modifier.padding(start = 20.dp, top = 16.dp))')

dialogs = """    if (adultPinDialog) AlertDialog(
        onDismissRequest = { adultPinDialog = false; adultPin = "" },
        title = { Text("Hidden Apps PIN") },
        text = { OutlinedTextField(value = adultPin, onValueChange = { adultPin = it.filter(Char::isDigit).take(12) }, label = { Text("Enter PIN to disable adult protection") }, singleLine = true) },
        confirmButton = { TextButton(onClick = {
            if (CoinBank.verifyHiddenPin(adultPin)) { adultPinDialog = false; adultConfirmDialog = true }
            else notify("Incorrect PIN")
        }) { Text("Continue") } },
        dismissButton = { TextButton(onClick = { adultPinDialog = false; adultPin = "" }) { Text("Cancel") } },
    )

    if (adultConfirmDialog) AlertDialog(
        onDismissRequest = { adultConfirmDialog = false; adultPin = "" },
        title = { Text("Confirm protection release") },
        text = { Text("You are about to disable system-wide Family DNS filtering. 10,000 Coins will be deducted. This cannot be undone after confirmation.") },
        confirmButton = { TextButton(enabled = !adultBusy, onClick = {
            adultConfirmDialog = false
            if (CoinBank.balance() < 10_000) {
                notify("Insufficient balance: 10,000 Coins required")
                adultPin = ""
            } else {
                adultBusy = true
                scope.launch {
                    val policyReleased = withContext(Dispatchers.IO) { DeviceOwner.disableAdultContentProtection(ctx) }
                    if (!policyReleased) {
                        notify("Android could not release the protection. No Coins were deducted.")
                    } else if (!CoinBank.purchaseAdultContentProtectionRelease()) {
                        withContext(Dispatchers.IO) { DeviceOwner.enableAdultContentProtection(ctx) }
                        notify("Payment failed. Protection was restored; no access was granted.")
                    } else {
                        notify("Protection disabled. 10,000 Coins deducted.")
                    }
                    adultBusy = false
                    adultPin = ""
                }
            }
        }) { Text("Confirm · Pay 10,000") } },
        dismissButton = { TextButton(onClick = { adultConfirmDialog = false; adultPin = "" }) { Text("Keep protection") } },
    )

"""
edit("app/src/main/java/com/agon/app/ui/screens/SettingsScreen.kt",
     '    if (securityPinDialog) AlertDialog(\n        onDismissRequest = { securityPinDialog = false; securityPin = "" },',
     dialogs + '    if (securityPinDialog) AlertDialog(\n        onDismissRequest = { securityPinDialog = false; securityPin = "" },')

print("Adult Content Protection patch applied.")
