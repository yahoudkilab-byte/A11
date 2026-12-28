#!/usr/bin/env python3
from pathlib import Path
import sys
root = Path(sys.argv[1])

def edit(rel, old, new, count=1):
    p = root / rel
    s = p.read_text(encoding='utf-8')
    if new and new in s:
        return
    if old not in s:
        raise SystemExit(f'Anchor missing in {rel}: {old[:100]!r}')
    p.write_text(s.replace(old, new, count), encoding='utf-8')

# --- Adult-content protection via a local DNS-only VPN; no Device Owner needed. ---
manifest = 'app/src/main/AndroidManifest.xml'
edit(manifest,
     '        <service\n            android:name=".enforcement.GuardService"',
     '''        <service
            android:name=".enforcement.AdultContentVpnService"
            android:exported="false"
            android:permission="android.permission.BIND_VPN_SERVICE"
            android:foregroundServiceType="specialUse">
            <property
                android:name="android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE"
                android:value="Local DNS filtering for user-enabled adult website protection" />
            <intent-filter>
                <action android:name="android.net.VpnService" />
            </intent-filter>
        </service>

        <service
            android:name=".enforcement.GuardService"''')

service = r'''package com.agon.app.enforcement

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.agon.app.MainActivity
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean

/** DNS-only VPN: only packets to the configured CleanBrowsing resolvers enter this tunnel. */
class AdultContentVpnService : VpnService() {
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private var worker: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stopTunnel(); stopSelf(); return START_NOT_STICKY }
        startNotification()
        if (!running.get()) startTunnel()
        return START_STICKY
    }

    private fun startNotification() {
        val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26)
            manager.createNotificationChannel(NotificationChannel(CHANNEL, "Adult content protection", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL) else Notification.Builder(this)
        val notification = builder.setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("MEFERES · Adult protection")
            .setContentText("Family DNS filtering is active")
            .setContentIntent(open).setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(NOTIFICATION_ID, notification)
    }

    private fun startTunnel() {
        val fd = try {
            Builder().setSession("MEFERES Adult Protection").setMtu(1500)
                .addAddress("10.111.222.1", 32)
                .addDnsServer(DNS_PRIMARY).addDnsServer(DNS_SECONDARY)
                .addRoute(DNS_PRIMARY, 32).addRoute(DNS_SECONDARY, 32)
                .addDisallowedApplication(packageName).establish()
        } catch (_: Throwable) { null }
        if (fd == null) { stopSelf(); return }
        tunnel = fd
        running.set(true)
        worker = Thread({ pump(fd) }, "Meferes-DNS-VPN").apply { isDaemon = true; start() }
    }

    private fun pump(fd: ParcelFileDescriptor) {
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val packet = ByteArray(32767)
        try {
            while (running.get()) {
                val size = input.read(packet)
                if (size <= 0) continue
                forwardDns(packet, size)?.let { output.write(it) }
            }
        } catch (_: Throwable) {
        } finally {
            running.set(false)
            try { input.close() } catch (_: Throwable) { }
            try { output.close() } catch (_: Throwable) { }
        }
    }

    private fun forwardDns(packet: ByteArray, size: Int): ByteArray? {
        if (size < 28 || (packet[0].toInt() ushr 4 and 0xF) != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || size < ihl + 8 || (packet[9].toInt() and 0xFF) != 17) return null
        val dst = packet.copyOfRange(16, 20).joinToString(".") { (it.toInt() and 255).toString() }
        if (dst != DNS_PRIMARY && dst != DNS_SECONDARY) return null
        val srcPort = u16(packet, ihl)
        val dstPort = u16(packet, ihl + 2)
        if (dstPort != 53) return null
        val udpLen = u16(packet, ihl + 4)
        if (udpLen < 8 || ihl + udpLen > size) return null
        val query = packet.copyOfRange(ihl + 8, ihl + udpLen)
        val reply = ByteArray(4096)
        val socket = DatagramSocket()
        return try {
            if (!protect(socket)) return null
            socket.soTimeout = 3500
            socket.send(DatagramPacket(query, query.size, InetAddress.getByName(dst), 53))
            val incoming = DatagramPacket(reply, reply.size)
            socket.receive(incoming)
            val dns = reply.copyOf(incoming.length)
            val total = ihl + 8 + dns.size
            val out = ByteArray(total)
            packet.copyInto(out, 0, 0, ihl)
            packet.copyInto(out, 12, 16, 20)
            packet.copyInto(out, 16, 12, 16)
            put16(out, 2, total)
            out[8] = 64; out[10] = 0; out[11] = 0
            put16(out, 10, checksum(out, 0, ihl))
            put16(out, ihl, dstPort); put16(out, ihl + 2, srcPort)
            put16(out, ihl + 4, 8 + dns.size)
            out[ihl + 6] = 0; out[ihl + 7] = 0
            dns.copyInto(out, ihl + 8)
            out
        } catch (_: Throwable) { null } finally { socket.close() }
    }

    private fun u16(b: ByteArray, p: Int) = ((b[p].toInt() and 255) shl 8) or (b[p + 1].toInt() and 255)
    private fun put16(b: ByteArray, p: Int, v: Int) { b[p] = (v ushr 8).toByte(); b[p + 1] = v.toByte() }
    private fun checksum(b: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L; var i = offset
        while (i + 1 < offset + length) { sum += u16(b, i); i += 2 }
        if (i < offset + length) sum += (b[i].toInt() and 255) shl 8
        while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum.inv().toInt() and 0xFFFF
    }

    private fun stopTunnel() {
        running.set(false)
        try { tunnel?.close() } catch (_: Throwable) { }
        tunnel = null
        worker?.interrupt(); worker = null
        stopForeground(STOP_FOREGROUND_REMOVE)
    }
    override fun onRevoke() { stopTunnel(); stopSelf(); super.onRevoke() }
    override fun onDestroy() { stopTunnel(); super.onDestroy() }

    companion object {
        const val ACTION_START = "com.agon.app.ADULT_DNS_START"
        const val ACTION_STOP = "com.agon.app.ADULT_DNS_STOP"
        const val PREFS = "adult_content_filter"
        const val PREF_ENABLED = "enabled"
        private const val CHANNEL = "meferes_adult_protection"
        private const val NOTIFICATION_ID = 7311
        private const val DNS_PRIMARY = "185.228.168.168"
        private const val DNS_SECONDARY = "185.228.169.168"
    }
}
'''
svc_path = root / 'app/src/main/java/com/agon/app/enforcement/AdultContentVpnService.kt'
svc_path.parent.mkdir(parents=True, exist_ok=True)
svc_path.write_text(service, encoding='utf-8')

# Guard UI: VPN consent replaces the old Device Owner dependency.
settings = 'app/src/main/java/com/agon/app/ui/screens/SettingsScreen.kt'
edit(settings, 'import android.net.Uri\n',
     'import android.net.Uri\nimport android.net.VpnService\nimport androidx.core.content.ContextCompat\nimport com.agon.app.enforcement.AdultContentVpnService\n')
edit(settings, '    val currentState by CoinBank.state.collectAsStateWithLifecycle()\n',
'''    val currentState by CoinBank.state.collectAsStateWithLifecycle()
    val adultPrefs = remember { ctx.getSharedPreferences(AdultContentVpnService.PREFS, Context.MODE_PRIVATE) }
    var adultVpnEnabled by remember { mutableStateOf(adultPrefs.getBoolean(AdultContentVpnService.PREF_ENABLED, false)) }
    val adultVpnConsent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == android.app.Activity.RESULT_OK) {
            ContextCompat.startForegroundService(ctx, Intent(ctx, AdultContentVpnService::class.java).setAction(AdultContentVpnService.ACTION_START))
            adultPrefs.edit().putBoolean(AdultContentVpnService.PREF_ENABLED, true).apply()
            adultVpnEnabled = true
            notify("Adult content DNS protection enabled")
        } else notify("VPN permission was not granted; protection remains off")
    }
''')
card = '''            item {
                SectionLabel("Adult Content Protection", Modifier.padding(start = 20.dp, top = 16.dp))
                LuxCard(Modifier.fillMaxWidth().padding(horizontal = 16.dp), padding = PaddingValues(14.dp)) {
                    Text(if (adultVpnEnabled) "Adult website filtering is ON" else "Filter adult websites using a local VPN", color = Ivory, fontWeight = FontWeight.SemiBold)
                    Text("Does not require Device Owner or a factory reset. Android asks for VPN permission once. Device Administrator alone cannot filter network traffic; VPN permission performs the filtering.", color = Muted, fontSize = 12.sp)
                    TextButton(onClick = {
                        if (adultVpnEnabled) {
                            ctx.stopService(Intent(ctx, AdultContentVpnService::class.java).setAction(AdultContentVpnService.ACTION_STOP))
                            adultPrefs.edit().putBoolean(AdultContentVpnService.PREF_ENABLED, false).apply()
                            adultVpnEnabled = false
                            notify("Adult content protection disabled")
                        } else {
                            val prepare = VpnService.prepare(ctx)
                            if (prepare == null) {
                                ContextCompat.startForegroundService(ctx, Intent(ctx, AdultContentVpnService::class.java).setAction(AdultContentVpnService.ACTION_START))
                                adultPrefs.edit().putBoolean(AdultContentVpnService.PREF_ENABLED, true).apply()
                                adultVpnEnabled = true
                                notify("Adult content DNS protection enabled")
                            } else adultVpnConsent.launch(prepare)
                        }
                    }) { Text(if (adultVpnEnabled) "Disable protection" else "Enable protection", color = if (adultVpnEnabled) Ruby else Gold) }
                    Text("Uses CleanBrowsing Family Filter DNS (185.228.168.168 / 185.228.169.168). It blocks known adult domains, not every image/video inside apps. Apps using encrypted DNS, another VPN or proxy may bypass it. This first version does not cover DNS-over-TCP or IPv6-specific DNS paths.", color = Muted, fontSize = 11.sp)
                    Text("VPN status: ${if (adultVpnEnabled) "Enabled" else "Disabled"} · Device Owner: not required", color = if (adultVpnEnabled) Emerald else Muted, fontSize = 11.sp)
                }
            }
'''
edit(settings, '            item {\n                SectionLabel("Tasks backup · .mfrs", Modifier.padding(start = 20.dp, top = 16.dp))',
     card + '            item {\n                SectionLabel("Tasks backup · .mfrs", Modifier.padding(start = 20.dp, top = 16.dp))')

# --- Remove Break Mode UI and all break prompts from Home. ---
home = 'app/src/main/java/com/agon/app/ui/screens/HomeScreen.kt'
edit(home,
'''    var breakConfirmDialog by remember { mutableStateOf(false) }
    var disableBreakDialog by remember { mutableStateOf(false) }
    var skipBreakConfirm by remember { mutableStateOf(false) }
    var breakShownDay by remember { mutableStateOf("") }
''', '')
edit(home,
'''    val usageMs = remember(now / 60_000L) { dailyUsageMillis(context) }
    val dayKey = remember(now / 60_000L) { SimpleDateFormat("yyyyMMdd", Locale.US).format(Date(now)) }
    LaunchedEffect(usageMs, state.breakEnabled, state.activeMode, dayKey) {
        if (state.breakEnabled && state.activeMode != "KIDS" && hasUsageAccess(context) && usageMs >= 3_600_000L && breakShownDay != dayKey) {
            breakShownDay = dayKey
            breakConfirmDialog = true
        }
    }
''', '')
edit(home,
'''                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("Break Mode", color = GoldLight, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                            Text(if (state.breakEnabled) "Enabled · reminder after 1 hour" else "Disabled", color = Muted, fontSize = 10.sp)
                        }
                        TextButton(enabled = !state.securityMode, onClick = {
                            if (state.breakEnabled) disableBreakDialog = true
                            else if (CoinBank.setBreakEnabled(true)) notify("Break Mode enabled")
                        }) { Text(if (state.breakEnabled) "Disable · 1000 Coins" else "Enable", color = Gold) }
                    }
''', '')
home_path = root / home
home_src = home_path.read_text(encoding='utf-8')
a, b = '    if (disableBreakDialog) AlertDialog(\n', '    modeEditor?.let { mode ->\n'
if a in home_src and b in home_src:
    i, j = home_src.index(a), home_src.index(b, home_src.index(a))
    home_path.write_text(home_src[:i] + home_src[j:], encoding='utf-8')

# --- Replace the app-opening chooser with a silent default one-minute session. ---
gate = 'app/src/main/java/com/agon/app/ui/GateActivity.kt'
(root / gate).write_text(r'''package com.agon.app.ui

import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import com.agon.app.data.AppCatalog
import com.agon.app.data.CoinBank
import com.agon.app.data.SessionMode
import com.agon.app.data.StartResult
import com.agon.app.enforcement.Enforcer

/** Silent gate: default one-minute session, without an app-opening chooser screen. */
class GateActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pkg = intent.getStringExtra(EXTRA_PKG) ?: run { finish(); return }
        val label = intent.getStringExtra(EXTRA_LABEL) ?: pkg
        when (CoinBank.startSession(pkg, label, SessionMode.FREE, 1)) {
            StartResult.OK -> AppCatalog.launch(this, pkg)
            StartResult.INSUFFICIENT -> {
                Toast.makeText(this, "Insufficient Coins", Toast.LENGTH_SHORT).show()
                Enforcer.goHome(this)
            }
            StartResult.INVALID -> Enforcer.goHome(this)
        }
        finish()
    }
    companion object {
        const val EXTRA_PKG = "pkg"
        const val EXTRA_LABEL = "label"
    }
}
''', encoding='utf-8')

# Restore the VPN on reboot when the user previously enabled it.
system = 'app/src/main/java/com/agon/app/enforcement/SystemReceiver.kt'
edit(system, '                DeviceOwner.applyHardening(context)\n                GuardService.start(context)\n',
'''                DeviceOwner.applyHardening(context)
                if (context.getSharedPreferences(AdultContentVpnService.PREFS, Context.MODE_PRIVATE)
                        .getBoolean(AdultContentVpnService.PREF_ENABLED, false)) {
                    try {
                        val vpn = Intent(context, AdultContentVpnService::class.java).setAction(AdultContentVpnService.ACTION_START)
                        if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(vpn) else context.startService(vpn)
                    } catch (_: Throwable) { }
                }
                GuardService.start(context)
''')
edit(system, 'import android.os.PowerManager\n', 'import android.os.PowerManager\nimport android.os.Build\n')

# The Coins auto-open patch runs immediately before this script.
main = 'app/src/main/java/com/agon/app/MainActivity.kt'
main_src = (root / main).read_text(encoding='utf-8')
main_src = main_src.replace('else -> launchTarget = app', 'else -> Toast.makeText(ctx, "Insufficient Coins", Toast.LENGTH_SHORT).show()')
main_src = main_src.replace('} else launchTarget = app', '} else Toast.makeText(ctx, "Insufficient Coins", Toast.LENGTH_SHORT).show()')
modal_start = '    launchTarget?.let { app ->\n'
modal_end = '    actionTarget?.let { app ->\n'
if modal_start in main_src and modal_end in main_src:
    i, j = main_src.index(modal_start), main_src.index(modal_end)
    main_src = main_src[:i] + main_src[j:]
main_src = main_src.replace(
    'onOpen = { actionTarget = null; launchTarget = app }, notify = notify)',
    '''onOpen = {
                actionTarget = null
                when (CoinBank.startSession(app.pkg, app.label, com.agon.app.data.SessionMode.FREE, 1)) {
                    StartResult.OK -> if (!AppCatalog.launch(ctx, app.pkg)) Toast.makeText(ctx, "Could not open ${app.label}", Toast.LENGTH_SHORT).show()
                    else -> Toast.makeText(ctx, "Insufficient Coins", Toast.LENGTH_SHORT).show()
                }
            }, notify = notify)'''
)
(root / main).write_text(main_src, encoding='utf-8')

print('Applied VPN adult filtering, removed Break Mode UI, and removed app-opening chooser UI.')

# --- Session break: Work uses 15 minutes then 5 minutes; other modes retain 50/30. ---
models = 'app/src/main/java/com/agon/app/data/Models.kt'
edit(models,
     '    val strictSettingsProtection: Boolean = false,',
     '    val strictSettingsProtection: Boolean = false,\n    val sessionBreakEnabled: Boolean = true,')

coinbank = 'app/src/main/java/com/agon/app/data/CoinBank.kt'
edit(coinbank,
     '    fun setStrictSettingsProtection(enabled: Boolean): Boolean =\n        tx { it.copy(strictSettingsProtection = enabled) }',
     '''    fun setStrictSettingsProtection(enabled: Boolean): Boolean =
        tx { it.copy(strictSettingsProtection = enabled) }

    fun setSessionBreakEnabled(enabled: Boolean): Boolean =
        tx { it.copy(sessionBreakEnabled = enabled) }

    fun purchaseDisableSessionBreak(): Boolean = tx { s ->
        if (!s.sessionBreakEnabled) return@tx null
        val paid = debit(s, 5000, System.currentTimeMillis()) ?: return@tx null
        paid.copy(sessionBreakEnabled = false)
            .log(-5000, "Session break disabled", "Paid 5000 Coins to disable the 50-minute session break")
    }''')

# Repair the app-launch fallback: only insufficient balance blocks launching.
main = 'app/src/main/java/com/agon/app/MainActivity.kt'
mp = root / main
ms = mp.read_text(encoding='utf-8')
ms = ms.replace(
    'else -> Toast.makeText(ctx, "Insufficient Coins", Toast.LENGTH_SHORT).show()',
    'StartResult.INSUFFICIENT -> Toast.makeText(ctx, "Insufficient Coins", Toast.LENGTH_SHORT).show()\n                                StartResult.INVALID -> if (!AppCatalog.launch(ctx, app.pkg)) Toast.makeText(ctx, "Could not open ${app.label}", Toast.LENGTH_SHORT).show()'
)
mp.write_text(ms, encoding='utf-8')

# Add Guard control; disabling is a confirmed 5000-Coins purchase.
settings = 'app/src/main/java/com/agon/app/ui/screens/SettingsScreen.kt'
session_card = '''            item {
                SectionLabel("Session Break · Work 15 / 5 minutes", Modifier.padding(start = 20.dp, top = 16.dp))
                LuxCard(Modifier.fillMaxWidth().padding(horizontal = 16.dp), padding = PaddingValues(14.dp)) {
                    Text("Phone session rest", color = Ivory, fontWeight = FontWeight.SemiBold)
                    Text("In Work mode, 15 minutes of continuous use triggers a 5-minute break. Other supported modes retain 50 minutes of use and a 30-minute break. Kids mode is excluded.", color = Muted, fontSize = 12.sp)
                    Text(if (currentState.sessionBreakEnabled) "Status: Enabled" else "Status: Disabled", color = if (currentState.sessionBreakEnabled) Emerald else Muted, fontSize = 12.sp)
                    TextButton(onClick = {
                        if (currentState.sessionBreakEnabled) {
                            if (CoinBank.purchaseDisableSessionBreak()) notify("Session Break disabled · 5000 Coins paid")
                            else notify("Insufficient Coins · 5000 Coins required")
                        } else {
                            if (CoinBank.setSessionBreakEnabled(true)) notify("Session Break enabled")
                            else notify("Could not enable Session Break")
                        }
                    }) {
                        Text(if (currentState.sessionBreakEnabled) "Disable · 5000 Coins" else "Enable · Free", color = if (currentState.sessionBreakEnabled) Ruby else Gold)
                    }
                }
            }
'''
edit(settings,
     '            item {\n                SectionLabel("Adult Content Protection", Modifier.padding(start = 20.dp, top = 16.dp))',
     session_card + '            item {\n                SectionLabel("Adult Content Protection", Modifier.padding(start = 20.dp, top = 16.dp))')

manifest = 'app/src/main/AndroidManifest.xml'
edit(manifest,
     '        <service\n            android:name=".enforcement.AdultContentVpnService"',
     '''        <receiver android:name=".enforcement.SessionBreakReceiver" android:exported="false">
            <intent-filter>
                <action android:name="android.intent.action.SCREEN_OFF" />
                <action android:name="android.intent.action.SCREEN_ON" />
                <action android:name="android.intent.action.USER_PRESENT" />
            </intent-filter>
        </receiver>

        <activity
            android:name=".enforcement.SessionBreakActivity"
            android:exported="false"
            android:excludeFromRecents="true"
            android:launchMode="singleTask"
            android:showWhenLocked="true"
            android:turnScreenOn="true" />

        <service
            android:name=".enforcement.AdultContentVpnService"''')

service_rel = 'app/src/main/java/com/agon/app/enforcement/MeferesAccessibilityService.kt'
service_path = root / service_rel
service_src = service_path.read_text(encoding='utf-8')
needle = '        if (isActivity) Enforcer.onForegroundActivity(pkg)'
if needle not in service_src:
    raise SystemExit('Could not find foreground activity callback for session-break monitor')
service_src = service_src.replace(
    needle,
    '''        if (isActivity) {
            Enforcer.onForegroundActivity(pkg)
            SessionBreakMonitor.onForeground(this, pkg)
        }''',
    1
)
service_path.write_text(service_src, encoding='utf-8')

monitor = r'''package com.agon.app.enforcement

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.SystemClock
import com.agon.app.data.CoinBank

object SessionBreakMonitor {
    @Volatile private var screenReceiverRegistered = false
    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> onScreenOff(context)
                Intent.ACTION_SCREEN_ON -> onScreenOn(context)
            }
        }
    }

    private fun ensureScreenReceiver(context: Context) {
        if (screenReceiverRegistered) return
        synchronized(this) {
            if (screenReceiverRegistered) return
            val app = context.applicationContext
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_SCREEN_ON)
            }
            try {
                if (Build.VERSION.SDK_INT >= 33) {
                    app.registerReceiver(screenReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
                } else {
                    @Suppress("DEPRECATION")
                    app.registerReceiver(screenReceiver, filter)
                }
                screenReceiverRegistered = true
            } catch (_: Throwable) { }
        }
    }

    private const val PREFS = "meferes_session_break"
    private const val START = "session_start_elapsed"
    private const val LAST = "session_last_seen_elapsed"
    private const val ACCUMULATED = "session_accumulated_elapsed"
    private const val BREAK_END = "session_break_end_wall"
    private const val BREAK_START = "session_break_start_wall"

    fun onScreenOff(context: Context) {
        // Pause the active session and preserve its elapsed time across screen lock.
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val start = prefs.getLong(START, 0L)
        if (start != 0L) {
            val accumulated = prefs.getLong(ACCUMULATED, 0L) +
                (SystemClock.elapsedRealtime() - start).coerceAtLeast(0L)
            prefs.edit().putLong(ACCUMULATED, accumulated).remove(START).remove(LAST).apply()
        }
    }

    fun onScreenOn(context: Context) {
        val state = CoinBank.state.value
        val mode = state.activeMode.toString().uppercase()
        if (!state.sessionBreakEnabled || mode.contains("KID") || mode.contains("CHILD")) return
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.getLong(BREAK_END, 0L) > System.currentTimeMillis()) return
        // Start at screen-on/unlock, never at the time the screen was previously turned off.
        if (prefs.getLong(START, 0L) == 0L) {
            val now = SystemClock.elapsedRealtime()
            prefs.edit().putLong(START, now).putLong(LAST, now).apply()
        }
    }

    fun onForeground(context: Context, foregroundPackage: String) {
        ensureScreenReceiver(context)
        val state = CoinBank.state.value
        val mode = state.activeMode.toString().uppercase()
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (!state.sessionBreakEnabled || mode.contains("KID") || mode.contains("CHILD")) {
            prefs.edit().remove(BREAK_END).remove(BREAK_START).remove(START).remove(LAST).apply()
            return
        }
        val nowElapsed = SystemClock.elapsedRealtime()
        val nowWall = System.currentTimeMillis()
        val breakEnd = prefs.getLong(BREAK_END, 0L)

        if (breakEnd > nowWall) {
            if (foregroundPackage != context.packageName) {
                Enforcer.goHome(context)
                context.startActivity(Intent(context, SessionBreakActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP))
            }
            return
        } else if (breakEnd != 0L) {
            prefs.edit().remove(BREAK_END).remove(BREAK_START).remove(START).remove(LAST).apply()
        }

        var start = prefs.getLong(START, 0L)
        if (start == 0L) {
            start = nowElapsed
            prefs.edit().putLong(START, start).apply()
        }
        prefs.edit().putLong(LAST, nowElapsed).apply()

        val sessionMinutes = if (mode.contains("WORK")) 15L else 50L
        val breakMinutes = if (mode.contains("WORK")) 5L else 30L
        val accumulated = prefs.getLong(ACCUMULATED, 0L)
        val activeElapsed = accumulated + (nowElapsed - start).coerceAtLeast(0L)
        if (activeElapsed >= sessionMinutes * 60L * 1000L) {
            prefs.edit().putLong(BREAK_START, nowWall)
                .putLong(BREAK_END, nowWall + breakMinutes * 60L * 1000L)
                .remove(START).remove(LAST).remove(ACCUMULATED).apply()
            context.startActivity(Intent(context, SessionBreakActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP))
        }
    }

    fun sessionElapsedMillis(context: Context): Long {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val start = prefs.getLong(START, 0L)
        val running = if (start == 0L) 0L else (SystemClock.elapsedRealtime() - start).coerceAtLeast(0L)
        return prefs.getLong(ACCUMULATED, 0L) + running
    }

    fun remainingMillis(context: Context): Long =
        (context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong(BREAK_END, 0L)
            - System.currentTimeMillis()).coerceAtLeast(0L)

    fun elapsedPercent(context: Context): Int {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val start = prefs.getLong(BREAK_START, 0L)
        if (start == 0L) return 0
        val mode = CoinBank.state.value.activeMode.toString().uppercase()
        val breakMinutes = if (mode.contains("WORK")) 5L else 30L
        val elapsed = (System.currentTimeMillis() - start).coerceIn(0L, breakMinutes * 60L * 1000L)
        return ((elapsed * 100L) / (breakMinutes * 60L * 1000L)).toInt()
    }
}

class SessionBreakReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        when (intent?.action) {
            Intent.ACTION_SCREEN_OFF -> SessionBreakMonitor.onScreenOff(context)
            Intent.ACTION_SCREEN_ON, Intent.ACTION_USER_PRESENT -> SessionBreakMonitor.onScreenOn(context)
        }
    }
}
'''
(root / 'app/src/main/java/com/agon/app/enforcement/SessionBreakMonitor.kt').write_text(monitor, encoding='utf-8')

activity = r'''package com.agon.app.enforcement

import android.app.Activity
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import com.agon.app.data.CoinBank
import java.util.Locale

class SessionBreakActivity : Activity() {
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var countdown: TextView
    private lateinit var progress: ProgressBar
    private lateinit var progressLabel: TextView
    private val tick = object : Runnable {
        override fun run() {
            if (isFinishing) return
            val remaining = SessionBreakMonitor.remainingMillis(this@SessionBreakActivity)
            if (remaining <= 0L) { finish(); return }
            val totalSeconds = (remaining + 999L) / 1000L
            countdown.text = String.format(Locale.getDefault(), "%02d:%02d:%02d",
                totalSeconds / 3600L, (totalSeconds / 60L) % 60L, totalSeconds % 60L)
            val elapsedPercent = SessionBreakMonitor.elapsedPercent(this@SessionBreakActivity)
            val remainingPercent = 100 - elapsedPercent
            progress.progress = elapsedPercent
            progressLabel.text = "Elapsed: $elapsedPercent%     Remaining: $remainingPercent%"
            handler.postDelayed(this, 1000L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        CoinBank.init(this)
        if (CoinBank.state.value.activeMode.toString().uppercase().contains("KID")) { finish(); return }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(48, 48, 48, 48)
            setBackgroundColor(android.graphics.Color.rgb(12, 16, 24))
        }
        root.addView(TextView(this).apply {
            text = "MEFERES · REST TIME"
            textSize = 23f
            setTextColor(android.graphics.Color.WHITE)
            gravity = Gravity.CENTER
        })
        root.addView(TextView(this).apply {
            text = "Your phone session limit was reached.\nPlease take a break."
            textSize = 16f
            setTextColor(android.graphics.Color.LTGRAY)
            gravity = Gravity.CENTER
            setPadding(0, 24, 0, 24)
        })
        countdown = TextView(this).apply {
            textSize = 42f
            setTextColor(android.graphics.Color.rgb(255, 190, 70))
            gravity = Gravity.CENTER
        }
        root.addView(countdown)
        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            progress = 0
            progressTintList = android.content.res.ColorStateList.valueOf(android.graphics.Color.rgb(255, 190, 70))
            progressBackgroundTintList = android.content.res.ColorStateList.valueOf(android.graphics.Color.DKGRAY)
        }
        root.addView(progress, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, 18
        ).apply { topMargin = 28 })
        progressLabel = TextView(this).apply {
            textSize = 14f
            setTextColor(android.graphics.Color.LTGRAY)
            gravity = Gravity.CENTER
            setPadding(0, 12, 0, 0)
        }
        root.addView(progressLabel)

        // Keep four essential apps available while the mandatory rest screen is active.
        val shortcuts = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(0, 32, 0, 0)
        }
        fun addShortcutRow(firstLabel: String, firstIntent: android.content.Intent,
                           secondLabel: String, secondIntent: android.content.Intent) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER
            }
            fun addShortcut(label: String, launchIntent: android.content.Intent) {
                val button = android.widget.Button(this).apply {
                    text = label
                    isAllCaps = false
                    textSize = 14f
                    setOnClickListener {
                        try {
                            startActivity(launchIntent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
                        } catch (_: Throwable) { }
                    }
                }
                row.addView(button, LinearLayout.LayoutParams(0, 56, 1f).apply {
                    setMargins(6, 6, 6, 6)
                })
            }
            addShortcut(firstLabel, firstIntent)
            addShortcut(secondLabel, secondIntent)
            shortcuts.addView(row, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ))
        }
        addShortcutRow("الهاتف", android.content.Intent(android.content.Intent.ACTION_DIAL),
            "الرسائل", android.content.Intent(android.content.Intent.ACTION_SENDTO,
                android.net.Uri.parse("smsto:")))
        addShortcutRow("المنبه", android.content.Intent(android.provider.AlarmClock.ACTION_SET_ALARM),
            "الخرائط", android.content.Intent(android.content.Intent.ACTION_VIEW,
                android.net.Uri.parse("geo:0,0?q=nearby places")))
        root.addView(shortcuts)
        setContentView(root)
        tick.run()
    }

    override fun onResume() {
        super.onResume()
        if (CoinBank.state.value.activeMode.toString().uppercase().contains("KID")) { finish(); return }
        if (::countdown.isInitialized) tick.run()
    }
    override fun onDestroy() { handler.removeCallbacksAndMessages(null); super.onDestroy() }
    @Deprecated("Back is disabled during the mandatory rest")
    override fun onBackPressed() { }
}
'''
(root / 'app/src/main/java/com/agon/app/enforcement/SessionBreakActivity.kt').write_text(activity, encoding='utf-8')
print('Session Break and app-launch fallback changes applied.')


# --- Home-screen session hourglass indicator, positioned near the battery area. ---
monitor_rel = 'app/src/main/java/com/agon/app/enforcement/SessionBreakMonitor.kt'
edit(monitor_rel,
'''    fun elapsedPercent(context: Context): Int {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val start = prefs.getLong(BREAK_START, 0L)
        if (start == 0L) return 0
        val mode = CoinBank.state.value.activeMode.toString().uppercase()
        val breakMinutes = if (mode.contains("WORK")) 5L else 30L
        val elapsed = (System.currentTimeMillis() - start).coerceIn(0L, breakMinutes * 60L * 1000L)
        return ((elapsed * 100L) / (breakMinutes * 60L * 1000L)).toInt()
    }''',
'''    fun elapsedPercent(context: Context): Int {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val start = prefs.getLong(BREAK_START, 0L)
        if (start == 0L) return 0
        val mode = CoinBank.state.value.activeMode.toString().uppercase()
        val breakMinutes = if (mode.contains("WORK")) 5L else 30L
        val elapsed = (System.currentTimeMillis() - start).coerceIn(0L, breakMinutes * 60L * 1000L)
        return ((elapsed * 100L) / (breakMinutes * 60L * 1000L)).toInt()
    }

    fun sessionElapsedPercent(context: Context): Int {
        val mode = CoinBank.state.value.activeMode.toString().uppercase()
        val sessionMinutes = if (mode.contains("WORK")) 15L else 50L
        val elapsed = sessionElapsedMillis(context).coerceIn(0L, sessionMinutes * 60L * 1000L)
        return ((elapsed * 100L) / (sessionMinutes * 60L * 1000L)).toInt()
    }

    fun isBreakActive(context: Context): Boolean = remainingMillis(context) > 0L''')
service_rel = 'app/src/main/java/com/agon/app/enforcement/MeferesAccessibilityService.kt'
sp = root / service_rel
ss = sp.read_text(encoding='utf-8')
call = '            SessionBreakMonitor.onForeground(this, pkg)'
if call not in ss:
    raise SystemExit('SessionBreakMonitor callback anchor missing for hourglass indicator')
ss = ss.replace(call, call + '\n            SessionBreakIndicator.update(this, pkg == packageName)', 1)
sp.write_text(ss, encoding='utf-8')

indicator = r'''package com.agon.app.enforcement

import android.accessibilityservice.AccessibilityService
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import java.util.Locale

/** Small hourglass + progress strip shown only over the MEFERES home screen. */
object SessionBreakIndicator {
    private var windowManager: WindowManager? = null
    private var root: LinearLayout? = null
    private var percentText: TextView? = null
    private var timerText: TextView? = null
    private var bar: ProgressBar? = null
    private var attached = false
    private val handler = Handler(Looper.getMainLooper())
    private var contextRef: AccessibilityService? = null

    private val ticker = object : Runnable {
        override fun run() {
            val ctx = contextRef ?: return
            if (!attached) return
            if (SessionBreakMonitor.isBreakActive(ctx)) { hide(); return }
            val percent = SessionBreakMonitor.sessionElapsedPercent(ctx)
            if (percent >= 100) {
                SessionBreakMonitor.onForeground(ctx, ctx.packageName)
                if (SessionBreakMonitor.isBreakActive(ctx)) { hide(); return }
            }
            val elapsedMs = SessionBreakMonitor.sessionElapsedMillis(ctx)
            if (elapsedMs <= 0L) { hide(); return }
            val mode = com.agon.app.data.CoinBank.state.value.activeMode.toString().uppercase()
            val sessionMinutes = if (mode.contains("WORK")) 15L else 50L
            val remainingMs = (sessionMinutes * 60L * 1000L - elapsedMs).coerceAtLeast(0L)
            val mins = remainingMs / 60000L
            val secs = (remainingMs / 1000L) % 60L
            percentText?.text = "$percent%"
            timerText?.text = String.format(Locale.getDefault(), "%02d:%02d", mins, secs)
            bar?.progress = percent
            handler.postDelayed(this, 1000L)
        }
    }

    fun update(service: AccessibilityService, isHome: Boolean) {
        if (!isHome || SessionBreakMonitor.isBreakActive(service) ||
            SessionBreakMonitor.sessionElapsedPercent(service) <= 0 &&
            service.getSharedPreferences("meferes_session_break", 0).getLong("session_start_elapsed", 0L) == 0L) {
            hide()
            return
        }
        contextRef = service
        if (!attached) show(service)
        handler.removeCallbacks(ticker)
        ticker.run()
    }

    private fun show(service: AccessibilityService) {
        val density = service.resources.displayMetrics.density
        fun dp(v: Int) = (v * density).toInt()
        val label = TextView(service).apply {
            text = "⌛"
            textSize = 17f
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
        }
        percentText = TextView(service).apply {
            text = "0%"
            textSize = 11f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
        }
        timerText = TextView(service).apply {
            text = if (com.agon.app.data.CoinBank.state.value.activeMode.toString().uppercase().contains("WORK")) "15:00" else "50:00"
            textSize = 10f
            setTextColor(Color.LTGRAY)
        }
        bar = ProgressBar(service, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            progress = 0
            progressTintList = android.content.res.ColorStateList.valueOf(Color.rgb(255, 190, 70))
            progressBackgroundTintList = android.content.res.ColorStateList.valueOf(Color.DKGRAY)
        }
        val details = LinearLayout(service).apply {
            orientation = LinearLayout.VERTICAL
            addView(percentText)
            addView(bar, LinearLayout.LayoutParams(dp(48), dp(4)).apply { topMargin = dp(2) })
            addView(timerText)
        }
        root = LinearLayout(service).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(7), dp(5), dp(7), dp(5))
            background = android.graphics.drawable.GradientDrawable().apply {
                setColor(0xCC151922.toInt())
                cornerRadius = dp(12).toFloat()
                setStroke(dp(1), 0x887F8794.toInt())
            }
            addView(label, LinearLayout.LayoutParams(dp(24), dp(36)))
            addView(details, LinearLayout.LayoutParams(dp(52), dp(42)))
        }
        windowManager = service.getSystemService(AccessibilityService.WINDOW_SERVICE) as WindowManager
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.END
            x = dp(10)
            y = dp(78)
        }
        try {
            windowManager?.addView(root, params)
            attached = true
        } catch (_: Throwable) { attached = false }
    }

    fun hide() {
        handler.removeCallbacks(ticker)
        if (attached) try { windowManager?.removeView(root) } catch (_: Throwable) { }
        attached = false
        root = null
        percentText = null
        timerText = null
        bar = null
        contextRef = null
    }
}
'''
(root / 'app/src/main/java/com/agon/app/enforcement/SessionBreakIndicator.kt').write_text(indicator, encoding='utf-8')
print('Added session hourglass indicator beside the home-screen battery area.')
