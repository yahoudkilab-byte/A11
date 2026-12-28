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
