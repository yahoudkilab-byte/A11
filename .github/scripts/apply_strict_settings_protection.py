#!/usr/bin/env python3
from pathlib import Path
import sys

root = Path(sys.argv[1])

def edit(rel, old, new):
    p = root / rel
    src = p.read_text(encoding="utf-8")
    if old not in src:
        raise SystemExit(f"Expected source anchor not found in {rel}: {old[:100]!r}")
    p.write_text(src.replace(old, new, 1), encoding="utf-8")

# Persist the feature toggle with the existing app state.
edit(
    "app/src/main/java/com/agon/app/data/Models.kt",
    '    val securityMode: Boolean = false,',
    '    val securityMode: Boolean = false,\n    val strictSettingsProtection: Boolean = false,'
)

# Store the setting and charge only after explicit PIN + payment confirmation.
edit(
    "app/src/main/java/com/agon/app/data/CoinBank.kt",
    '    fun setSecurityMode(enabled: Boolean): Boolean = tx { it.copy(securityMode = enabled) }',
    '''    fun setSecurityMode(enabled: Boolean): Boolean = tx { it.copy(securityMode = enabled) }
    fun setStrictSettingsProtection(enabled: Boolean): Boolean =
        tx { it.copy(strictSettingsProtection = enabled) }

    /** Charges only after the user confirms the one-time Settings override in the PIN screen. */
    fun purchaseStrictSettingsOverride(): Boolean = tx { s ->
        if (!s.strictSettingsProtection) return@tx null
        val paid = debit(s, 2000, System.currentTimeMillis()) ?: return@tx null
        paid.log(-2000, "Strict Settings override", "Paid 2000 Coins for temporary Device Admin settings access")
    }'''
)

# Ensure the receiver callback can update the Coins-backed app state.
device_owner_path = root / "app/src/main/java/com/agon/app/enforcement/DeviceOwner.kt"
device_owner_source = device_owner_path.read_text(encoding="utf-8")
if "import com.agon.app.data.CoinBank" not in device_owner_source:
    needle = "import com.agon.app.MainActivity" + chr(10)
    device_owner_source = device_owner_source.replace(
        needle,
        needle + "import com.agon.app.data.CoinBank" + chr(10),
        1
    )
    device_owner_path.write_text(device_owner_source, encoding="utf-8")

# If Device Admin is actually turned off during the paid temporary window, retire this guard.
edit(
    "app/src/main/java/com/agon/app/enforcement/DeviceOwner.kt",
    "class AdminReceiver : DeviceAdminReceiver()",
    '''class AdminReceiver : DeviceAdminReceiver() {
    override fun onDisabled(context: Context, intent: Intent) {
        super.onDisabled(context, intent)
        if (StrictSettingsProtection.isTemporaryAccessAllowed()) {
            CoinBank.init(context)
            CoinBank.setStrictSettingsProtection(false)
        }
    }
}'''
)

service_rel = "app/src/main/java/com/agon/app/enforcement/MeferesAccessibilityService.kt"
service = (root / service_rel).read_text(encoding="utf-8")
service = service.replace(
    "import android.content.ComponentName\n",
    "import android.content.ComponentName\nimport android.content.Intent\nimport android.os.SystemClock\n",
    1
)
service = service.replace(
    "    private val activityCache = HashMap<String, Boolean>()\n",
    "    private val activityCache = HashMap<String, Boolean>()\n    private var lastStrictPromptAt = 0L\n",
    1
)
old_event = '''    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event?.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return
        val pkg = event.packageName?.toString() ?: return
        val cls = event.className?.toString() ?: return
        val key = "$pkg/$cls"
        val isActivity = activityCache.getOrPut(key) {
            try { packageManager.getActivityInfo(ComponentName(pkg, cls), 0); true } catch (_: Throwable) { false }
        }
        if (isActivity) Enforcer.onForegroundActivity(pkg)
    }'''
new_event = '''    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val pkg = event.packageName?.toString() ?: return
        if ((pkg == "com.android.settings" || pkg.endsWith(".settings")) &&
            CoinBank.state.value.strictSettingsProtection &&
            !StrictSettingsProtection.isTemporaryAccessAllowed() &&
            (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED ||
                event.eventType == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED) &&
            isDeviceAdminSettingsPage(event)
        ) {
            val now = SystemClock.elapsedRealtime()
            if (now - lastStrictPromptAt > 1800L) {
                lastStrictPromptAt = now
                try {
                    startActivity(Intent(this, StrictSettingsProtectionActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP))
                } catch (_: Throwable) { }
            }
            return
        }
        if (event.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return
        val cls = event.className?.toString() ?: return
        val key = "$pkg/$cls"
        val isActivity = activityCache.getOrPut(key) {
            try { packageManager.getActivityInfo(ComponentName(pkg, cls), 0); true } catch (_: Throwable) { false }
        }
        if (isActivity) Enforcer.onForegroundActivity(pkg)
    }

    private fun isDeviceAdminSettingsPage(event: AccessibilityEvent): Boolean {
        val phrases = listOf(
            "device admin apps", "device administrators", "device admin app",
            "تطبيقات مسؤول الجهاز", "تطبيقات مسؤولي الجهاز", "مسؤولو الجهاز",
            "مسؤولي الجهاز", "مديرو الجهاز", "إدارة مسؤولي الجهاز"
        )
        val eventText = event.text?.joinToString(" ") { it.toString() }.orEmpty()
        if (phrases.any { eventText.contains(it, ignoreCase = true) }) return true
        val root = rootInActiveWindow ?: return false
        return phrases.any { phrase ->
            try { root.findAccessibilityNodeInfosByText(phrase).isNotEmpty() }
            catch (_: Throwable) { false }
        }
    }'''
if old_event not in service:
    raise SystemExit("Expected onAccessibilityEvent implementation not found")
service = service.replace(old_event, new_event, 1)
(root / service_rel).write_text(service, encoding="utf-8")

# Read view text only for the targeted Device Admin screen.
edit(
    "app/src/main/res/xml/accessibility_config.xml",
    'android:accessibilityEventTypes="typeWindowStateChanged"',
    'android:accessibilityEventTypes="typeWindowStateChanged|typeWindowContentChanged"'
)
edit(
    "app/src/main/res/xml/accessibility_config.xml",
    'android:canRetrieveWindowContent="false"',
    'android:canRetrieveWindowContent="true"'
)

# Register the internal PIN/payment screen.
edit(
    "app/src/main/AndroidManifest.xml",
    '''        <activity
            android:name=".ui.GateActivity"
            android:exported="false"
            android:excludeFromRecents="true"
            android:launchMode="singleTask"
            android:taskAffinity="com.agon.app.gate"
            android:windowSoftInputMode="adjustResize" />''',
    '''        <activity
            android:name=".ui.GateActivity"
            android:exported="false"
            android:excludeFromRecents="true"
            android:launchMode="singleTask"
            android:taskAffinity="com.agon.app.gate"
            android:windowSoftInputMode="adjustResize" />

        <activity
            android:name=".enforcement.StrictSettingsProtectionActivity"
            android:exported="false"
            android:excludeFromRecents="true"
            android:launchMode="singleTop" />'''
)

# Add a Guard card. The toggle can be enabled here; disabling it is only possible
# through the protected Device Admin settings flow, not by tapping the switch off.
settings_card = '''            item {
                SectionLabel("Strict Settings Protection", Modifier.padding(start = 20.dp, top = 16.dp))
                LuxCard(Modifier.fillMaxWidth().padding(horizontal = 16.dp), padding = PaddingValues(14.dp)) {
                    Text("Monitor only the Android Device admin apps page. If it is opened while protection is ON, MEFERES places a PIN and payment screen above it.", color = Ivory, fontWeight = FontWeight.SemiBold)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = currentState.strictSettingsProtection,
                            enabled = !currentState.strictSettingsProtection,
                            onCheckedChange = { enabled ->
                                if (!enabled) {
                                    notify("To release protection, open Device admin apps and confirm the 2000 Coins override with your Hidden Apps PIN.")
                                } else when {
                                    !CoinBank.hasHiddenPin() -> notify("Create a Hidden Apps PIN first")
                                    !Perms.isA11yEnabled(ctx) -> notify("Enable MEFERES Accessibility service first")
                                    else -> {
                                        CoinBank.setStrictSettingsProtection(true)
                                        notify("Strict Settings Protection enabled")
                                    }
                                }
                            }
                        )
                        Column(Modifier.weight(1f)) {
                            Text(if (currentState.strictSettingsProtection) "Protection is ON" else "Protection is OFF", color = Ivory, fontWeight = FontWeight.SemiBold)
                            Text("Temporary access requires the Hidden Apps PIN and a confirmed 2000 Coins payment.", color = Muted, fontSize = 11.sp)
                        }
                    }
                    Text(
                        if (isOwner) "Device Owner is active: Android itself prevents ordinary deactivation of this administrator. No Coins are charged for an action Android does not allow."
                        else "Requires MEFERES Accessibility permission. Screen text is checked only while Android Settings is foregrounded, for the Device admin apps page.",
                        color = Muted, fontSize = 11.sp
                    )
                }
            }
'''
marker = '            item {\n                SectionLabel("Tasks backup · .mfrs", Modifier.padding(start = 20.dp, top = 16.dp))'
edit(
    "app/src/main/java/com/agon/app/ui/screens/SettingsScreen.kt",
    marker,
    settings_card + marker
)

activity = '''package com.agon.app.enforcement

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import com.agon.app.MainActivity
import com.agon.app.data.CoinBank

/** Short-lived, explicit exception after the user enters the Hidden Apps PIN and pays. */
object StrictSettingsProtection {
    @Volatile private var allowUntilElapsed: Long = 0L

    fun isTemporaryAccessAllowed(): Boolean =
        android.os.SystemClock.elapsedRealtime() < allowUntilElapsed

    fun grantTemporaryAccess() {
        allowUntilElapsed = android.os.SystemClock.elapsedRealtime() + 120_000L
    }
}

class StrictSettingsProtectionActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        CoinBank.init(this)

        val ownerActive = DeviceOwner.isOwner(this)
        val pad = (22 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(pad, pad, pad, pad)
            setBackgroundColor(Color.rgb(15, 17, 22))
        }
        fun text(value: String, size: Float, color: Int, bold: Boolean = false): TextView =
            TextView(this).apply {
                text = value
                textSize = size
                setTextColor(color)
                if (bold) setTypeface(typeface, android.graphics.Typeface.BOLD)
                setPadding(0, pad / 3, 0, pad / 3)
            }

        root.addView(text("MEFERES · STRICT SETTINGS PROTECTION", 17f, Color.WHITE, true))
        root.addView(text(
            if (ownerActive)
                "Device Owner is active. Android already protects this app from ordinary deactivation as a device administrator. No Coins are needed or charged."
            else
                "Access to the Device admin apps page is protected. Enter your Hidden Apps PIN and confirm the 2000 Coins payment to open it temporarily.",
            14f, Color.LTGRAY
        ))

        if (ownerActive) {
            root.addView(Button(this).apply {
                text = "Return to MEFERES"
                setOnClickListener { returnHome() }
            }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        } else {
            root.addView(text("Balance: ${CoinBank.balance()} Coins", 14f, Color.WHITE, true))
            val pin = EditText(this).apply {
                hint = "Hidden Apps PIN"
                setHintTextColor(Color.GRAY)
                setTextColor(Color.WHITE)
                inputType = android.text.InputType.TYPE_CLASS_NUMBER or android.text.InputType.TYPE_NUMBER_VARIATION_PASSWORD
                setSingleLine(true)
            }
            root.addView(pin, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            val message = text("", 13f, Color.rgb(255, 120, 100))
            root.addView(message)
            root.addView(Button(this).apply {
                text = "Confirm · Pay 2000 Coins · Open Settings"
                setOnClickListener {
                    val entered = pin.text?.toString().orEmpty()
                    val adminIntent = Intent("android.settings.DEVICE_ADMIN_SETTINGS")
                    val target = if (adminIntent.resolveActivity(packageManager) != null) adminIntent
                        else Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS)
                    when {
                        !CoinBank.verifyHiddenPin(entered) -> message.text = "Incorrect PIN"
                        target.resolveActivity(packageManager) == null -> message.text = "Android Settings page is unavailable. No Coins were charged."
                        CoinBank.balance() < 2000 -> message.text = "Insufficient Coins. 2000 Coins are required."
                        !CoinBank.purchaseStrictSettingsOverride() -> message.text = "Payment failed. No access was granted."
                        else -> {
                            StrictSettingsProtection.grantTemporaryAccess()
                            startActivity(target)
                            finish()
                        }
                    }
                }
            }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            root.addView(Button(this).apply {
                text = "Cancel"
                setOnClickListener { returnHome() }
            }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        setContentView(root)
    }

    private fun returnHome() {
        startActivity(Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP))
        finish()
    }
}
'''
new_path = root / "app/src/main/java/com/agon/app/enforcement/StrictSettingsProtection.kt"
if new_path.exists():
    raise SystemExit("StrictSettingsProtection.kt already exists")
new_path.write_text(activity, encoding="utf-8")
print("Strict Settings Protection source changes applied.")
