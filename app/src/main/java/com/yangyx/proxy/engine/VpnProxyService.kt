package com.yangyx.proxy.engine

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.net.wifi.WifiManager
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import com.yangyx.proxy.MainActivity
import com.yangyx.proxy.R
import com.yangyx.proxy.data.db.AppDatabase
import com.yangyx.proxy.data.model.ConnectionLog
import com.yangyx.proxy.data.model.ProxyRule
import com.yangyx.proxy.data.model.ProxyServer
import com.yangyx.proxy.data.model.RuleAction
import com.yangyx.proxy.data.model.cleanHost
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.TreeMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class VpnProxyService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var trafficJob: Job? = null
    private var configObserverJob: Job? = null
    private var logWriterJob: Job? = null
    private var speedJob: Job? = null
    private var startJob: Job? = null

    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    private val outStreamLock = Any()

    // Cached rules/proxies updated via Room Flows (zero SQLite hits on packet hot loop)
    @Volatile
    private var cachedAllProxies: List<ProxyServer> = emptyList()

    @Volatile
    private var cachedActiveProxy: ProxyServer? = null

    @Volatile
    private var cachedRules: List<ProxyRule> = emptyList()

    @Volatile
    private var cachedUpstreamDns: List<String> = DnsPacketHandler.FALLBACK_DNS_SERVERS

    private val logChannel = Channel<ConnectionLog>(capacity = 256, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    private val activeTcpSessions = ConcurrentHashMap<String, TcpRelaySession>()

    private val secBytesUp = AtomicLong(0L)
    private val secBytesDown = AtomicLong(0L)

    companion object {
        const val CHANNEL_ID = "proxifier_vpn_channel"
        const val NOTIF_ID = 1001

        const val ACTION_START = "com.yangyx.proxy.action.START_VPN"
        const val ACTION_STOP = "com.yangyx.proxy.action.STOP_VPN"
        const val ACTION_RESTART = "com.yangyx.proxy.action.RESTART_VPN"

        private const val VPN_MTU = 1500
        private const val TCP_MSS = 1400 // Safely below MTU 1500 (1400 + 20 IP + 20 TCP = 1440)
        private const val MAX_OOO_SEGMENTS = 32
        private const val CONNECT_TIMEOUT_MS = 8000

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning

        private val _lastError = MutableStateFlow<String?>(null)
        val lastError: StateFlow<String?> = _lastError

        fun clearLastError() {
            _lastError.value = null
        }

        private val _bytesUpSec = MutableStateFlow(0L)
        val bytesUpSec: StateFlow<Long> = _bytesUpSec

        private val _bytesDownSec = MutableStateFlow(0L)
        val bytesDownSec: StateFlow<Long> = _bytesDownSec

        private val _totalBytesUp = MutableStateFlow(0L)
        val totalBytesUp: StateFlow<Long> = _totalBytesUp

        private val _totalBytesDown = MutableStateFlow(0L)
        val totalBytesDown: StateFlow<Long> = _totalBytesDown

        fun start(context: Context) {
            val intent = Intent(context, VpnProxyService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun restart(context: Context) {
            val intent = Intent(context, VpnProxyService::class.java).apply {
                action = ACTION_RESTART
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, VpnProxyService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                stopSelf()
            }
            ACTION_RESTART -> {
                startVpn(forceRestart = true)
            }
            else -> {
                startVpn(forceRestart = false)
            }
        }
        return START_STICKY
    }

    private fun startVpn(forceRestart: Boolean) {
        _lastError.value = null
        if (_isRunning.value && !forceRestart) return

        val notification = buildNotification("Proxifier VPN 运行中", "正在按优先级规则与 Fake-IP 域名解析分流")
        startForeground(NOTIF_ID, notification)

        startJob?.cancel()
        startJob = serviceScope.launch {
            if (forceRestart) {
                cleanupRuntimeResources(keepForeground = true)
            }

            try {
                acquireWakeLocks()
                refreshPhysicalDns()
                registerPhysicalNetworkCallback()

                val db = AppDatabase.getInstance(applicationContext)
                cachedAllProxies = db.proxyDao().getAllProxiesSync()
                cachedActiveProxy = db.proxyDao().getActiveProxySync()
                cachedRules = db.proxyRuleDao().getEnabledRulesSync().sortedBy { it.priority }

                startConfigObservers(db)
                startLogWriter(db)

                val rules = cachedRules
                val builder = Builder()
                    .setMtu(VPN_MTU)
                    .addAddress("10.8.0.2", 32)
                    .addAddress("fd00:10:8::2", 128)
                    // Virtual DNS server inside 198.18.0.0/15 so we don't hijack real 1.1.1.1/8.8.8.8 traffic
                    .addDnsServer(FakeIpManager.VIRTUAL_DNS_IP)
                    .addRoute("198.18.0.0", 15)
                    .setSession("ProxifierCore")

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    builder.setMetered(false)
                }

                // Determine whether any rule requires full VPN capture
                val hasCatchAllProxy = rules.any { rule ->
                    rule.action == RuleAction.PROXY &&
                        rule.targetIps.none { it.isNotBlank() } &&
                        rule.targetDomains.none { it.isNotBlank() } &&
                        rule.targetPorts.none { it.isNotBlank() } &&
                        rule.targetPackages.none { it.isNotBlank() }
                }

                val hasIpOrDomainOrPortProxy = rules.any { rule ->
                    rule.action == RuleAction.PROXY && (
                        rule.targetIps.any { it.isNotBlank() } ||
                            rule.targetDomains.any { it.isNotBlank() } ||
                            rule.targetPorts.any { it.isNotBlank() }
                        )
                }

                val hasPackageOnlyProxy = !hasCatchAllProxy && !hasIpOrDomainOrPortProxy && rules.any { rule ->
                    rule.action == RuleAction.PROXY && rule.targetPackages.any { it.isNotBlank() }
                }

                val hasPortProxy = rules.any { rule ->
                    rule.action == RuleAction.PROXY &&
                        rule.targetPorts.any { it.isNotBlank() } &&
                        rule.targetIps.none { it.isNotBlank() } &&
                        rule.targetDomains.none { it.isNotBlank() }
                }

                // Android forbids calling BOTH addAllowedApplication and addDisallowedApplication on the same Builder.
                if (hasPackageOnlyProxy) {
                    builder.addRoute("0.0.0.0", 0)
                    builder.addRoute("::", 0)
                    val allowedPkgs = rules
                        .filter { it.action == RuleAction.PROXY }
                        .flatMap { it.targetPackages }
                        .filter { it.isNotBlank() && it != packageName }
                        .distinct()
                    for (pkg in allowedPkgs) {
                        runCatching { builder.addAllowedApplication(pkg) }
                    }
                } else {
                    // Always disallow our own app to prevent proxy loop
                    runCatching { builder.addDisallowedApplication(packageName) }

                    if (hasCatchAllProxy || hasPortProxy) {
                        builder.addRoute("0.0.0.0", 0)
                        builder.addRoute("::", 0)

                        for (rule in rules) {
                            if (rule.action == RuleAction.DIRECT &&
                                rule.targetIps.none { it.isNotBlank() } &&
                                rule.targetDomains.none { it.isNotBlank() } &&
                                rule.targetPorts.none { it.isNotBlank() }
                            ) {
                                for (pkg in rule.targetPackages) {
                                    if (pkg.isNotBlank()) {
                                        runCatching { builder.addDisallowedApplication(pkg) }
                                    }
                                }
                            }
                        }
                    } else {
                        // Split-tunneling mode: Fake-IP 198.18.0.0/15 is already routed above for domain rules!
                        // Add explicit IP/CIDR routes for IP proxy rules.
                        for (rule in rules) {
                            if (rule.action == RuleAction.PROXY) {
                                for (ipStr in rule.targetIps) {
                                    addCidrRoute(builder, ipStr)
                                }
                            }
                        }
                    }
                }

                val pfd = try {
                    builder.establish()
                } catch (e: Exception) {
                    _lastError.value = "VPN建立异常 (${e.javaClass.simpleName}): ${e.localizedMessage ?: e.message}"
                    null
                }

                if (pfd == null) {
                    if (_lastError.value == null) {
                        _lastError.value = "VPN建立失败(返回null)：请检查系统是否已允许VPN权限或已被其他VPN占用"
                    }
                    _isRunning.value = false
                    cleanupRuntimeResources(keepForeground = false)
                    com.yangyx.proxy.service.ProxyTileService.requestTileUpdate(applicationContext)
                    stopSelf()
                    return@launch
                }

                vpnInterface = pfd
                _isRunning.value = true
                com.yangyx.proxy.service.ProxyTileService.requestTileUpdate(applicationContext)
                startRealTrafficProcessing(pfd)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                e.printStackTrace()
                _lastError.value = "VPN启动异常 (${e.javaClass.simpleName}): ${e.localizedMessage ?: e.message}"
                stopVpn()
                stopSelf()
            }
        }
    }

    private fun addCidrRoute(builder: Builder, rawIp: String) {
        val clean = rawIp.trim()
        if (clean.isEmpty() || clean == "*") return
        if (clean.contains("/")) {
            val parts = clean.split("/")
            val ip = parts[0].trim().removePrefix("[").removeSuffix("]")
            val prefix = parts.getOrNull(1)?.trim()?.toIntOrNull() ?: return
            runCatching { builder.addRoute(ip, prefix) }
        } else if (clean.contains(":")) {
            val ip = clean.removePrefix("[").removeSuffix("]")
            runCatching { builder.addRoute(ip, 128) }
        } else if (clean.contains(".")) {
            runCatching { builder.addRoute(clean, 32) }
        }
    }

    private fun startConfigObservers(db: AppDatabase) {
        configObserverJob?.cancel()
        configObserverJob = serviceScope.launch {
            launch {
                db.proxyDao().getAllProxies().collect { cachedAllProxies = it }
            }
            launch {
                db.proxyDao().getActiveProxy().collect { cachedActiveProxy = it }
            }
            launch {
                db.proxyRuleDao().getAllRules().collect { all ->
                    cachedRules = all.filter { it.isEnabled }.sortedBy { r -> r.priority }
                }
            }
        }
    }

    private fun startLogWriter(db: AppDatabase) {
        logWriterJob?.cancel()
        logWriterJob = serviceScope.launch {
            for (log in logChannel) {
                runCatching { db.connectionLogDao().insertLog(log) }
            }
        }
    }

    private fun acquireWakeLocks() {
        runCatching {
            if (wakeLock == null) {
                val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
                wakeLock = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Proxifier:VpnWakeLock")
            }
            if (wakeLock?.isHeld != true) {
                wakeLock?.acquire(12 * 60 * 60 * 1000L)
            }
        }
        runCatching {
            if (wifiLock == null) {
                val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                @Suppress("DEPRECATION")
                wifiLock = wm?.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "Proxifier:VpnWifiLock")
            }
            if (wifiLock?.isHeld != true) {
                wifiLock?.acquire()
            }
        }
    }

    private fun releaseWakeLocks() {
        runCatching { if (wakeLock?.isHeld == true) wakeLock?.release() }
        runCatching { if (wifiLock?.isHeld == true) wifiLock?.release() }
    }

    private fun refreshPhysicalDns() {
        cachedUpstreamDns = DnsPacketHandler.getPhysicalDnsServers(applicationContext)
    }

    private fun registerPhysicalNetworkCallback() {
        runCatching {
            unregisterPhysicalNetworkCallback()
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    refreshPhysicalDns()
                }

                override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) {
                    refreshPhysicalDns()
                }

                override fun onLost(network: Network) {
                    refreshPhysicalDns()
                }
            }
            cm.registerNetworkCallback(request, callback)
            networkCallback = callback
        }
    }

    private fun unregisterPhysicalNetworkCallback() {
        runCatching {
            val cb = networkCallback ?: return
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            cm?.unregisterNetworkCallback(cb)
        }
        networkCallback = null
    }

    private fun startRealTrafficProcessing(pfd: ParcelFileDescriptor) {
        trafficJob?.cancel()
        speedJob?.cancel()

        speedJob = serviceScope.launch {
            while (_isRunning.value) {
                delay(1000)
                val up = secBytesUp.getAndSet(0L)
                val down = secBytesDown.getAndSet(0L)
                _bytesUpSec.value = up
                _bytesDownSec.value = down
                _totalBytesUp.value += up
                _totalBytesDown.value += down
            }
        }

        trafficJob = serviceScope.launch {
            val inStream = FileInputStream(pfd.fileDescriptor)
            val outStream = FileOutputStream(pfd.fileDescriptor)
            val buffer = ByteArray(32768)

            try {
                while (_isRunning.value) {
                    val readLen = try {
                        inStream.read(buffer)
                    } catch (e: Exception) {
                        if (!_isRunning.value) break
                        delay(15)
                        continue
                    }

                    if (readLen < 0) {
                        // TUN descriptor closed
                        break
                    }
                    if (readLen == 0) {
                        delay(5)
                        continue
                    }

                    val packetCopy = buffer.copyOf(readLen)
                    val parsedPacket = parseIpPacket(packetCopy, readLen) ?: continue

                    if (parsedPacket.version == 4 && parsedPacket.protocol == "UDP" && parsedPacket.destPort == 53) {
                        handleDnsUdpPacket(parsedPacket, packetCopy, readLen, outStream)
                    } else if (parsedPacket.version == 4 && parsedPacket.protocol == "TCP") {
                        handleTcpPacket(parsedPacket, packetCopy, readLen, outStream)
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (_isRunning.value) {
                    _lastError.value = "VPN 数据通道异常: ${e.localizedMessage ?: e.message}"
                }
            } finally {
                speedJob?.cancel()
                if (_isRunning.value) {
                    // TUN unexpectedly closed; reset state cleanly so UI reflects stopped status
                    stopVpn()
                    stopSelf()
                }
            }
        }
    }

    private fun handleDnsUdpPacket(
        packet: ParsedPacket,
        buffer: ByteArray,
        readLen: Int,
        outStream: FileOutputStream
    ) {
        serviceScope.launch {
            try {
                val ihl = (buffer[0].toInt() and 0x0F) * 4
                val dnsPayloadOffset = ihl + 8
                if (readLen <= dnsPayloadOffset) return@launch

                val dnsPayload = buffer.copyOfRange(dnsPayloadOffset, readLen)
                val question = DnsPacketHandler.parseQuery(dnsPayload, dnsPayload.size)

                val respPayload: ByteArray? = if (question != null) {
                    val decision = RuleMatcher.matchDomainForDns(
                        domain = question.domain,
                        rules = cachedRules,
                        allProxies = cachedAllProxies,
                        defaultActiveProxy = cachedActiveProxy
                    )
                    when (decision) {
                        RuleMatcher.DnsDecision.FAKE_IP_PROXY -> {
                            when (question.qtype) {
                                DnsPacketHandler.TYPE_A -> {
                                    val fakeIp = FakeIpManager.getOrAllocate(question.domain)
                                    enqueueLog(
                                        destHost = question.domain,
                                        destPort = 53,
                                        actionApplied = "FAKE-IP ($fakeIp)",
                                        proxyNameUsed = "待代理远程解析",
                                        status = "DNS_FAKE_IP",
                                        protocol = "DNS",
                                        detail = "Domain rule matched -> Fake-IP $fakeIp assigned (no local DNS leak)"
                                    )
                                    DnsPacketHandler.buildFakeIpAResponse(dnsPayload, question, fakeIp)
                                }
                                else -> {
                                    // Return empty NOERROR for AAAA/HTTPS so client uses Fake-IPv4 immediately
                                    DnsPacketHandler.buildEmptyNoErrorResponse(dnsPayload, question)
                                }
                            }
                        }
                        RuleMatcher.DnsDecision.REJECT -> {
                            enqueueLog(
                                destHost = question.domain,
                                destPort = 53,
                                actionApplied = "REJECT (NXDOMAIN)",
                                proxyNameUsed = "拦截",
                                status = "BLOCKED",
                                protocol = "DNS",
                                detail = "Blocked by domain REJECT rule"
                            )
                            DnsPacketHandler.buildNxDomainResponse(dnsPayload, question)
                        }
                        RuleMatcher.DnsDecision.REAL_DNS -> {
                            val resp = DnsPacketHandler.forwardQuery(
                                queryBytes = dnsPayload,
                                queryLen = dnsPayload.size,
                                upstreamServers = cachedUpstreamDns,
                                timeoutMs = 2000,
                                protectSocket = { ds -> protect(ds) }
                            )
                            if (resp != null) {
                                DnsPacketHandler.snoopResponse(resp, resp.size, question.domain)
                            }
                            resp
                        }
                    }
                } else {
                    DnsPacketHandler.forwardQuery(
                        queryBytes = dnsPayload,
                        queryLen = dnsPayload.size,
                        upstreamServers = cachedUpstreamDns,
                        timeoutMs = 2000,
                        protectSocket = { ds -> protect(ds) }
                    )
                }

                if (respPayload == null) return@launch
                writeUdpIpPacket(
                    outStream = outStream,
                    srcIp = packet.destIp,
                    destIp = packet.srcIp,
                    srcPort = if (packet.destPort > 0) packet.destPort else 53,
                    destPort = packet.srcPort,
                    payload = respPayload
                )
            } catch (_: Exception) {
                // Ignore transient errors
            }
        }
    }

    private fun writeUdpIpPacket(
        outStream: FileOutputStream,
        srcIp: String,
        destIp: String,
        srcPort: Int,
        destPort: Int,
        payload: ByteArray
    ) {
        val srcIpBytes = DnsPacketHandler.ipv4ToBytes(srcIp) ?: return
        val destIpBytes = DnsPacketHandler.ipv4ToBytes(destIp) ?: return

        val totalPacketLen = 20 + 8 + payload.size
        val respBuffer = ByteArray(totalPacketLen)

        respBuffer[0] = 0x45.toByte()
        respBuffer[1] = 0x00.toByte()
        respBuffer[2] = ((totalPacketLen ushr 8) and 0xFF).toByte()
        respBuffer[3] = (totalPacketLen and 0xFF).toByte()
        respBuffer[4] = 0x12.toByte()
        respBuffer[5] = 0x34.toByte()
        respBuffer[6] = 0x00.toByte()
        respBuffer[7] = 0x00.toByte()
        respBuffer[8] = 64.toByte()
        respBuffer[9] = 17.toByte() // UDP

        System.arraycopy(srcIpBytes, 0, respBuffer, 12, 4)
        System.arraycopy(destIpBytes, 0, respBuffer, 16, 4)

        val ipChecksum = DnsPacketHandler.calculateIpChecksum(respBuffer, 0, 20)
        respBuffer[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        respBuffer[11] = (ipChecksum and 0xFF).toByte()

        val udpLen = 8 + payload.size
        respBuffer[20] = ((srcPort ushr 8) and 0xFF).toByte()
        respBuffer[21] = (srcPort and 0xFF).toByte()
        respBuffer[22] = ((destPort ushr 8) and 0xFF).toByte()
        respBuffer[23] = (destPort and 0xFF).toByte()
        respBuffer[24] = ((udpLen ushr 8) and 0xFF).toByte()
        respBuffer[25] = (udpLen and 0xFF).toByte()
        // UDP checksum 0 is valid for IPv4
        respBuffer[26] = 0x00.toByte()
        respBuffer[27] = 0x00.toByte()

        System.arraycopy(payload, 0, respBuffer, 28, payload.size)

        synchronized(outStreamLock) {
            runCatching {
                outStream.write(respBuffer)
                outStream.flush()
            }
        }
    }

    private enum class SessionState { CONNECTING, ESTABLISHED, CLOSING, CLOSED }

    private inner class TcpRelaySession(
        val key: String,
        val srcIp: String,
        val destIp: String,
        val srcPort: Int,
        val destPort: Int,
        val destDomain: String?,
        val initialClientSeq: Long,
        val outStream: FileOutputStream
    ) {
        val stateLock = Any()

        @Volatile
        var state: SessionState = SessionState.CONNECTING

        @Volatile
        var socket: Socket? = null

        var expectedClientSeq: Long = addUint32(initialClientSeq, 1)
        var mySeq: Long = (2000L + (Math.random() * 60000000L).toLong()) and 0xFFFFFFFFL
        var synAckSeq: Long = mySeq

        var clientFinReceived = false
        var remoteFinSent = false

        // Strictly FIFO ordered channel for client -> upstream socket writes
        val writeChannel = Channel<ByteArray>(capacity = Channel.UNLIMITED)
        private val outOfOrderSegments = TreeMap<Int, ByteArray>()

        val activeJobs = AtomicInteger(0)

        fun onClientPayload(seq: Long, payload: ByteArray) {
            val toWrite = mutableListOf<ByteArray>()
            var ackToSend: Long
            var seqForAck: Long
            var shouldSendAck = false

            synchronized(stateLock) {
                if (state == SessionState.CLOSED) return

                val diff = seqDiff(seq, expectedClientSeq)
                when {
                    diff == 0 -> {
                        // In-order segment
                        toWrite.add(payload)
                        expectedClientSeq = addUint32(expectedClientSeq, payload.size)

                        // Drain contiguous buffered out-of-order segments
                        drainOutOfOrderLocked(toWrite)

                        ackToSend = expectedClientSeq
                        seqForAck = mySeq
                        shouldSendAck = true
                    }
                    diff < 0 -> {
                        // Retransmitted / overlapping segment
                        val overlap = -diff
                        if (payload.size > overlap) {
                            val fresh = payload.copyOfRange(overlap, payload.size)
                            toWrite.add(fresh)
                            expectedClientSeq = addUint32(expectedClientSeq, fresh.size)
                            drainOutOfOrderLocked(toWrite)
                        }
                        // Always ACK current expectedClientSeq so peer stays synchronized
                        ackToSend = expectedClientSeq
                        seqForAck = mySeq
                        shouldSendAck = true
                    }
                    else -> {
                        // Future out-of-order segment: buffer relative to seq (store unsigned 32-bit int key)
                        if (outOfOrderSegments.size < MAX_OOO_SEGMENTS && diff < 262144) {
                            outOfOrderSegments[seq.toInt()] = payload
                        }
                        // Send duplicate ACK for expectedClientSeq so peer fast-retransmits missing segment
                        ackToSend = expectedClientSeq
                        seqForAck = mySeq
                        shouldSendAck = true
                    }
                }
            }

            for (chunk in toWrite) {
                secBytesUp.addAndGet(chunk.size.toLong())
                writeChannel.trySend(chunk)
            }

            if (shouldSendAck) {
                sendControlPacket(seq = seqForAck, ack = ackToSend, flags = 0x10) // ACK
            }
        }

        private fun drainOutOfOrderLocked(outList: MutableList<ByteArray>) {
            var progressed = true
            while (progressed && outOfOrderSegments.isNotEmpty()) {
                progressed = false
                val iter = outOfOrderSegments.entries.iterator()
                while (iter.hasNext()) {
                    val entry = iter.next()
                    val segSeq = entry.key.toLong() and 0xFFFFFFFFL
                    val segData = entry.value
                    val d = seqDiff(segSeq, expectedClientSeq)
                    if (d == 0) {
                        outList.add(segData)
                        expectedClientSeq = addUint32(expectedClientSeq, segData.size)
                        iter.remove()
                        progressed = true
                        break
                    } else if (d < 0) {
                        val overlap = -d
                        if (segData.size > overlap) {
                            val fresh = segData.copyOfRange(overlap, segData.size)
                            outList.add(fresh)
                            expectedClientSeq = addUint32(expectedClientSeq, fresh.size)
                        }
                        iter.remove()
                        progressed = true
                        break
                    }
                }
            }
        }

        fun onClientFin(finSeq: Long) {
            var seqForAck: Long
            var ackToSend: Long
            var closeNow = false
            synchronized(stateLock) {
                if (state == SessionState.CLOSED) return
                clientFinReceived = true
                if (seqDiff(addUint32(finSeq, 1), expectedClientSeq) > 0) {
                    expectedClientSeq = addUint32(finSeq, 1)
                }
                seqForAck = mySeq
                ackToSend = expectedClientSeq
                if (state == SessionState.CONNECTING) {
                    state = SessionState.CLOSED
                    closeNow = true
                } else {
                    state = SessionState.CLOSING
                }
            }
            sendControlPacket(seq = seqForAck, ack = ackToSend, flags = 0x10) // ACK client FIN
            writeChannel.close()
            if (closeNow) {
                closeSocketAndRemove()
            }
        }

        fun onClientRst() {
            synchronized(stateLock) {
                state = SessionState.CLOSED
            }
            writeChannel.close()
            closeSocketAndRemove()
        }

        fun sendSynAck() {
            val ack: Long
            val seq: Long
            synchronized(stateLock) {
                if (state != SessionState.ESTABLISHED) return
                seq = synAckSeq
                ack = expectedClientSeq
            }
            sendControlPacket(seq = seq, ack = ack, flags = 0x12) // SYN + ACK
        }

        fun sendRemoteDataChunked(data: ByteArray, length: Int) {
            var offset = 0
            while (offset < length) {
                val chunkLen = (length - offset).coerceAtMost(TCP_MSS)
                val chunk = data.copyOfRange(offset, offset + chunkLen)
                val pktSeq: Long
                val pktAck: Long
                synchronized(stateLock) {
                    if (state == SessionState.CLOSED) return
                    pktSeq = mySeq
                    pktAck = expectedClientSeq
                    mySeq = addUint32(mySeq, chunkLen)
                }
                val isLast = (offset + chunkLen >= length)
                val flags = if (isLast) 0x18 else 0x10 // PSH+ACK on last chunk
                val pkt = buildTcpIpPacket(
                    srcIp = destIp,
                    destIp = srcIp,
                    srcPort = destPort,
                    destPort = srcPort,
                    seq = pktSeq,
                    ack = pktAck,
                    flags = flags,
                    payload = chunk
                )
                if (pkt != null) {
                    synchronized(outStreamLock) {
                        runCatching {
                            outStream.write(pkt)
                            outStream.flush()
                        }
                    }
                }
                secBytesDown.addAndGet(chunkLen.toLong())
                offset += chunkLen
            }
        }

        fun sendRemoteFinAndClose() {
            val pktSeq: Long
            val pktAck: Long
            val shouldSend: Boolean
            synchronized(stateLock) {
                if (state == SessionState.CLOSED || remoteFinSent) {
                    shouldSend = false
                    pktSeq = mySeq
                    pktAck = expectedClientSeq
                } else {
                    remoteFinSent = true
                    pktSeq = mySeq
                    pktAck = expectedClientSeq
                    mySeq = addUint32(mySeq, 1)
                    state = SessionState.CLOSED
                    shouldSend = true
                }
            }
            if (shouldSend) {
                sendControlPacket(seq = pktSeq, ack = pktAck, flags = 0x11) // FIN + ACK
            }
            writeChannel.close()
            closeSocketAndRemove()
        }

        fun sendRstAndClose() {
            val pktSeq: Long
            val pktAck: Long
            val shouldSend: Boolean
            synchronized(stateLock) {
                if (state == SessionState.CLOSED) {
                    shouldSend = false
                    pktSeq = mySeq
                    pktAck = expectedClientSeq
                } else {
                    pktSeq = mySeq
                    pktAck = expectedClientSeq
                    state = SessionState.CLOSED
                    shouldSend = true
                }
            }
            if (shouldSend) {
                sendControlPacket(seq = pktSeq, ack = pktAck, flags = 0x14) // RST + ACK
            }
            writeChannel.close()
            closeSocketAndRemove()
        }

        fun sendControlPacket(seq: Long, ack: Long, flags: Int) {
            val pkt = buildTcpIpPacket(
                srcIp = destIp,
                destIp = srcIp,
                srcPort = destPort,
                destPort = srcPort,
                seq = seq,
                ack = ack,
                flags = flags
            ) ?: return
            synchronized(outStreamLock) {
                runCatching {
                    outStream.write(pkt)
                    outStream.flush()
                }
            }
        }

        fun closeSocketAndRemove() {
            activeTcpSessions.remove(key, this)
            runCatching { socket?.close() }
            socket = null
        }
    }

    private fun handleTcpPacket(
        packet: ParsedPacket,
        buffer: ByteArray,
        readLen: Int,
        outStream: FileOutputStream
    ) {
        val ihl = (buffer[0].toInt() and 0x0F) * 4
        if (readLen < ihl + 20) return

        val tcpFlags = buffer[ihl + 13].toInt() and 0xFF
        val clientSeq = getUint32(buffer, ihl + 4)
        val tcpHeaderLen = ((buffer[ihl + 12].toInt() and 0xF0) ushr 4) * 4
        val payloadOffset = ihl + tcpHeaderLen
        val payloadLen = (readLen - payloadOffset).coerceAtLeast(0)

        val key = "${packet.srcIp}:${packet.srcPort}->${packet.destIp}:${packet.destPort}"

        val isSyn = (tcpFlags and 0x02) != 0
        val isAck = (tcpFlags and 0x10) != 0
        val isFin = (tcpFlags and 0x01) != 0
        val isRst = (tcpFlags and 0x04) != 0

        if (isSyn && !isAck) {
            val existing = activeTcpSessions[key]
            if (existing != null) {
                // Handle duplicate SYN cleanly without opening duplicate proxy sockets
                if (existing.state == SessionState.ESTABLISHED && existing.initialClientSeq == clientSeq) {
                    existing.sendSynAck()
                }
                return
            }

            val domainForIp = FakeIpManager.resolveDomainForIp(packet.destIp)
            val session = TcpRelaySession(
                key = key,
                srcIp = packet.srcIp,
                destIp = packet.destIp,
                srcPort = packet.srcPort,
                destPort = packet.destPort,
                destDomain = domainForIp,
                initialClientSeq = clientSeq,
                outStream = outStream
            )

            // Reserve key immediately so retransmitted SYNs are ignored while connecting
            if (activeTcpSessions.putIfAbsent(key, session) != null) return

            serviceScope.launch {
                val appPkgs = SocketUidResolver.getPackagesForPort(
                    applicationContext,
                    packet.srcPort,
                    packet.destIp,
                    packet.destPort
                )
                val match = RuleMatcher.matchRule(
                    destDomain = domainForIp,
                    destIp = packet.destIp,
                    destPort = packet.destPort,
                    appPackages = appPkgs,
                    rules = cachedRules,
                    allProxies = cachedAllProxies,
                    defaultActiveProxy = cachedActiveProxy,
                    fallbackAction = RuleAction.DIRECT
                )

                val displayHost = domainForIp ?: packet.destIp
                val mainPkg = appPkgs.firstOrNull() ?: ""
                val appLabel = if (mainPkg.isNotEmpty()) SocketUidResolver.getAppNameForPackage(applicationContext, mainPkg) else ""
                val proxyLabel = match.targetProxy?.name ?: when (match.action) {
                    RuleAction.DIRECT -> "直连 (DIRECT)"
                    RuleAction.REJECT -> "拦截 (REJECT)"
                    else -> "未指定"
                }

                if (match.action == RuleAction.REJECT) {
                    enqueueLog(
                        appName = appLabel,
                        packageName = mainPkg,
                        destHost = displayHost,
                        destPort = packet.destPort,
                        actionApplied = "REJECT [${match.ruleName}]",
                        proxyNameUsed = proxyLabel,
                        status = "BLOCKED",
                        protocol = "TCP",
                        detail = "Blocked by rule: ${match.ruleName}"
                    )
                    session.sendRstAndClose()
                    return@launch
                }

                var sock: Socket? = null
                var connectError: String? = null
                val connected: Boolean = try {
                    sock = Socket().apply {
                        tcpNoDelay = true
                        keepAlive = true
                    }
                    protect(sock)

                    when (match.action) {
                        RuleAction.DIRECT -> {
                            // If a Fake-IP domain hit a DIRECT rule (e.g. app bypass rule), resolve its real IP first
                            val realTargetIp = if (FakeIpManager.isFakeIp(packet.destIp) && !domainForIp.isNullOrBlank()) {
                                DnsPacketHandler.resolveDomainToIpv4(
                                    domain = domainForIp,
                                    upstreamServers = cachedUpstreamDns,
                                    protectSocket = { ds -> protect(ds) }
                                )
                            } else {
                                packet.destIp
                            }
                            if (realTargetIp.isNullOrBlank()) {
                                connectError = "Cannot resolve real IP for direct Fake-IP domain: $domainForIp"
                                false
                            } else {
                                sock.connect(InetSocketAddress(realTargetIp, packet.destPort), CONNECT_TIMEOUT_MS)
                                true
                            }
                        }
                        RuleAction.PROXY -> {
                            val proxy = match.targetProxy
                            if (proxy == null || proxy.cleanHost.isBlank() || proxy.port <= 0) {
                                connectError = "No active proxy configured"
                                false
                            } else {
                                sock.connect(InetSocketAddress(proxy.cleanHost, proxy.port), CONNECT_TIMEOUT_MS)
                                // Pass exact domain name to SOCKS5 (ATYP=0x03) / HTTP CONNECT for remote proxy resolution!
                                val targetHost = if (!domainForIp.isNullOrBlank()) domainForIp else packet.destIp
                                val hs = ProxyHandshakeHelper.performHandshake(
                                    socket = sock,
                                    proxy = proxy,
                                    destHost = targetHost,
                                    destPort = packet.destPort,
                                    timeoutMs = CONNECT_TIMEOUT_MS
                                )
                                if (!hs.success) {
                                    connectError = hs.errorMessage
                                }
                                hs.success
                            }
                        }
                        RuleAction.REJECT -> false
                    }
                } catch (e: Exception) {
                    connectError = "${e.javaClass.simpleName}: ${e.localizedMessage ?: e.message}"
                    false
                }

                val isFakeIpDomain = FakeIpManager.isFakeIp(packet.destIp) && !domainForIp.isNullOrBlank()
                enqueueLog(
                    appName = appLabel,
                    packageName = mainPkg,
                    destHost = displayHost,
                    destPort = packet.destPort,
                    actionApplied = "${match.action} [${match.ruleName}]",
                    proxyNameUsed = proxyLabel,
                    status = if (connected) "CONNECTED" else "FAILED_HANDSHAKE",
                    protocol = if (isFakeIpDomain) "TCP/DOMAIN" else "TCP",
                    detail = buildString {
                        append("VPN TUN | Rule: ${match.ruleName} | Target: $proxyLabel")
                        if (isFakeIpDomain) append(" | FakeIP: ${packet.destIp} -> $domainForIp (远程解析)")
                        if (!connectError.isNullOrBlank()) append(" | Err: $connectError")
                    },
                    detailError = connectError
                )

                if (!connected || sock == null) {
                    runCatching { sock?.close() }
                    session.sendRstAndClose()
                    return@launch
                }

                val synAckSeq: Long
                val ackNum: Long
                val shouldAbort: Boolean
                synchronized(session.stateLock) {
                    if (session.state == SessionState.CLOSED || !_isRunning.value) {
                        shouldAbort = true
                        synAckSeq = 0L
                        ackNum = 0L
                    } else {
                        shouldAbort = false
                        session.socket = sock
                        session.state = SessionState.ESTABLISHED
                        synAckSeq = session.mySeq
                        session.synAckSeq = synAckSeq
                        ackNum = session.expectedClientSeq
                        session.mySeq = addUint32(session.mySeq, 1)
                    }
                }

                if (shouldAbort) {
                    runCatching { sock.close() }
                    session.closeSocketAndRemove()
                    return@launch
                }

                runCatching { sock.soTimeout = 0 }
                session.sendControlPacket(seq = synAckSeq, ack = ackNum, flags = 0x12) // SYN+ACK

                // Start strictly ordered client -> upstream writer
                startTunToSocketWriter(session, sock)
                // Start chunked upstream -> client reader
                startSocketToTunRelay(session, sock)
            }
        } else if (isRst) {
            activeTcpSessions[key]?.onClientRst()
        } else {
            val session = activeTcpSessions[key] ?: return
            if (payloadLen > 0) {
                val payloadBytes = buffer.copyOfRange(payloadOffset, payloadOffset + payloadLen)
                session.onClientPayload(clientSeq, payloadBytes)
            }
            if (isFin) {
                val finSeq = addUint32(clientSeq, payloadLen)
                session.onClientFin(finSeq)
            }
        }
    }

    private fun startTunToSocketWriter(session: TcpRelaySession, socket: Socket) {
        serviceScope.launch {
            try {
                val out = socket.getOutputStream()
                for (chunk in session.writeChannel) {
                    if (!_isRunning.value || socket.isClosed) break
                    out.write(chunk)
                    out.flush()
                }
                // Client sent FIN -> half-close upstream write side cleanly
                if (!socket.isClosed) {
                    runCatching { socket.shutdownOutput() }
                }
            } catch (_: Exception) {
                session.sendRstAndClose()
            }
        }
    }

    private fun startSocketToTunRelay(session: TcpRelaySession, socket: Socket) {
        serviceScope.launch {
            val recvBuf = ByteArray(16384)
            var cleanEof = false
            try {
                val inStream = socket.getInputStream()
                while (_isRunning.value && !socket.isClosed) {
                    val r = inStream.read(recvBuf)
                    if (r < 0) {
                        cleanEof = true
                        break
                    }
                    if (r == 0) continue
                    session.sendRemoteDataChunked(recvBuf, r)
                }
            } catch (_: Exception) {
                cleanEof = false
            } finally {
                if (cleanEof) {
                    session.sendRemoteFinAndClose()
                } else {
                    session.sendRstAndClose()
                }
            }
        }
    }

    private fun enqueueLog(
        appName: String = "",
        packageName: String = "",
        destHost: String,
        destPort: Int,
        actionApplied: String,
        proxyNameUsed: String?,
        status: String,
        protocol: String,
        detail: String,
        detailError: String? = null
    ) {
        logChannel.trySend(
            ConnectionLog(
                appName = appName,
                packageName = packageName,
                destHost = destHost,
                destPort = destPort,
                actionApplied = actionApplied,
                proxyNameUsed = proxyNameUsed,
                status = status,
                handshakeDetail = detail,
                protocol = protocol,
                detailError = detailError
            )
        )
    }

    private fun buildTcpIpPacket(
        srcIp: String,
        destIp: String,
        srcPort: Int,
        destPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        payload: ByteArray? = null
    ): ByteArray? {
        val srcIpBytes = DnsPacketHandler.ipv4ToBytes(srcIp) ?: return null
        val destIpBytes = DnsPacketHandler.ipv4ToBytes(destIp) ?: return null

        val payloadBytes = payload ?: EMPTY_BYTES
        val ipHeaderLen = 20
        val tcpHeaderLen = 20
        val totalLen = ipHeaderLen + tcpHeaderLen + payloadBytes.size

        val packet = ByteArray(totalLen)
        packet[0] = 0x45.toByte()
        packet[1] = 0x00.toByte()
        packet[2] = ((totalLen ushr 8) and 0xFF).toByte()
        packet[3] = (totalLen and 0xFF).toByte()
        packet[4] = 0x12.toByte()
        packet[5] = 0x34.toByte()
        packet[6] = 0x40.toByte() // Don't Fragment
        packet[7] = 0x00.toByte()
        packet[8] = 64.toByte()
        packet[9] = 6.toByte() // TCP

        System.arraycopy(srcIpBytes, 0, packet, 12, 4)
        System.arraycopy(destIpBytes, 0, packet, 16, 4)

        val ipChecksum = DnsPacketHandler.calculateIpChecksum(packet, 0, 20)
        packet[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        packet[11] = (ipChecksum and 0xFF).toByte()

        val tcpOffset = ipHeaderLen
        packet[tcpOffset] = ((srcPort ushr 8) and 0xFF).toByte()
        packet[tcpOffset + 1] = (srcPort and 0xFF).toByte()
        packet[tcpOffset + 2] = ((destPort ushr 8) and 0xFF).toByte()
        packet[tcpOffset + 3] = (destPort and 0xFF).toByte()

        packet[tcpOffset + 4] = ((seq ushr 24) and 0xFF).toByte()
        packet[tcpOffset + 5] = ((seq ushr 16) and 0xFF).toByte()
        packet[tcpOffset + 6] = ((seq ushr 8) and 0xFF).toByte()
        packet[tcpOffset + 7] = (seq and 0xFF).toByte()

        packet[tcpOffset + 8] = ((ack ushr 24) and 0xFF).toByte()
        packet[tcpOffset + 9] = ((ack ushr 16) and 0xFF).toByte()
        packet[tcpOffset + 10] = ((ack ushr 8) and 0xFF).toByte()
        packet[tcpOffset + 11] = (ack and 0xFF).toByte()

        packet[tcpOffset + 12] = 0x50.toByte() // Header length 20 bytes
        packet[tcpOffset + 13] = flags.toByte()

        // Receive window 65535
        packet[tcpOffset + 14] = 0xFF.toByte()
        packet[tcpOffset + 15] = 0xFF.toByte()

        if (payloadBytes.isNotEmpty()) {
            System.arraycopy(payloadBytes, 0, packet, ipHeaderLen + tcpHeaderLen, payloadBytes.size)
        }

        val tcpLen = tcpHeaderLen + payloadBytes.size
        val tcpChecksum = calculateTcpChecksum(srcIpBytes, destIpBytes, packet, tcpOffset, tcpLen)
        packet[tcpOffset + 16] = ((tcpChecksum ushr 8) and 0xFF).toByte()
        packet[tcpOffset + 17] = (tcpChecksum and 0xFF).toByte()

        return packet
    }

    private fun calculateTcpChecksum(
        srcIpBytes: ByteArray,
        destIpBytes: ByteArray,
        packet: ByteArray,
        tcpOffset: Int,
        tcpLen: Int
    ): Int {
        var sum = 0L
        sum += ((srcIpBytes[0].toInt() and 0xFF) shl 8) or (srcIpBytes[1].toInt() and 0xFF)
        sum += ((srcIpBytes[2].toInt() and 0xFF) shl 8) or (srcIpBytes[3].toInt() and 0xFF)
        sum += ((destIpBytes[0].toInt() and 0xFF) shl 8) or (destIpBytes[1].toInt() and 0xFF)
        sum += ((destIpBytes[2].toInt() and 0xFF) shl 8) or (destIpBytes[3].toInt() and 0xFF)
        sum += 6L
        sum += tcpLen.toLong()

        var i = 0
        while (i < tcpLen - 1) {
            val word = ((packet[tcpOffset + i].toInt() and 0xFF) shl 8) or (packet[tcpOffset + i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (tcpLen % 2 != 0) {
            sum += (packet[tcpOffset + tcpLen - 1].toInt() and 0xFF) shl 8
        }
        while (sum ushr 16 > 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv().toInt() and 0xFFFF
    }

    private fun addUint32(seq: Long, delta: Int): Long = (seq + delta) and 0xFFFFFFFFL

    private fun seqDiff(a: Long, b: Long): Int = ((a and 0xFFFFFFFFL) - (b and 0xFFFFFFFFL)).toInt()

    private fun getUint32(buffer: ByteArray, offset: Int): Long {
        return ((buffer[offset].toLong() and 0xFF) shl 24) or
            ((buffer[offset + 1].toLong() and 0xFF) shl 16) or
            ((buffer[offset + 2].toLong() and 0xFF) shl 8) or
            (buffer[offset + 3].toLong() and 0xFF)
    }

    private data class ParsedPacket(
        val version: Int,
        val protocol: String,
        val srcIp: String,
        val destIp: String,
        val srcPort: Int,
        val destPort: Int,
        val length: Int
    )

    private fun parseIpPacket(buffer: ByteArray, length: Int): ParsedPacket? {
        if (length < 20) return null
        val version = (buffer[0].toInt() and 0xF0) ushr 4
        if (version == 4) {
            val ihl = (buffer[0].toInt() and 0x0F) * 4
            if (ihl < 20 || length < ihl) return null
            val protocolNum = buffer[9].toInt() and 0xFF
            val protocolStr = when (protocolNum) {
                6 -> "TCP"
                17 -> "UDP"
                1 -> "ICMP"
                else -> "IP($protocolNum)"
            }
            val srcIp = "${buffer[12].toInt() and 0xFF}.${buffer[13].toInt() and 0xFF}.${buffer[14].toInt() and 0xFF}.${buffer[15].toInt() and 0xFF}"
            val destIp = "${buffer[16].toInt() and 0xFF}.${buffer[17].toInt() and 0xFF}.${buffer[18].toInt() and 0xFF}.${buffer[19].toInt() and 0xFF}"

            var srcPort = 0
            var destPort = 0
            if ((protocolNum == 6 || protocolNum == 17) && length >= ihl + 4) {
                srcPort = ((buffer[ihl].toInt() and 0xFF) shl 8) or (buffer[ihl + 1].toInt() and 0xFF)
                destPort = ((buffer[ihl + 2].toInt() and 0xFF) shl 8) or (buffer[ihl + 3].toInt() and 0xFF)
            }
            return ParsedPacket(4, protocolStr, srcIp, destIp, srcPort, destPort, length)
        } else if (version == 6) {
            if (length < 40) return null
            val nextHeader = buffer[6].toInt() and 0xFF
            val protocolStr = when (nextHeader) {
                6 -> "TCP"
                17 -> "UDP"
                58 -> "ICMPv6"
                else -> "IPv6($nextHeader)"
            }
            val srcBytes = buffer.copyOfRange(8, 24)
            val destBytes = buffer.copyOfRange(24, 40)
            val srcIp = formatIPv6(srcBytes)
            val destIp = formatIPv6(destBytes)

            var srcPort = 0
            var destPort = 0
            if ((nextHeader == 6 || nextHeader == 17) && length >= 44) {
                srcPort = ((buffer[40].toInt() and 0xFF) shl 8) or (buffer[41].toInt() and 0xFF)
                destPort = ((buffer[42].toInt() and 0xFF) shl 8) or (buffer[43].toInt() and 0xFF)
            }
            return ParsedPacket(6, protocolStr, srcIp, destIp, srcPort, destPort, length)
        }
        return null
    }

    private fun formatIPv6(bytes: ByteArray): String {
        val parts = IntArray(8)
        for (i in 0 until 8) {
            parts[i] = ((bytes[i * 2].toInt() and 0xFF) shl 8) or (bytes[i * 2 + 1].toInt() and 0xFF)
        }
        return parts.joinToString(":") { Integer.toHexString(it) }
    }

    private fun cleanupRuntimeResources(keepForeground: Boolean) {
        trafficJob?.cancel()
        speedJob?.cancel()
        configObserverJob?.cancel()
        logWriterJob?.cancel()

        // Close all active TCP relay sockets cleanly
        val sessions = activeTcpSessions.values.toList()
        activeTcpSessions.clear()
        for (s in sessions) {
            s.writeChannel.close()
            runCatching { s.socket?.close() }
            s.socket = null
        }

        runCatching { vpnInterface?.close() }
        vpnInterface = null

        _bytesUpSec.value = 0L
        _bytesDownSec.value = 0L

        if (!keepForeground) {
            unregisterPhysicalNetworkCallback()
            releaseWakeLocks()
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
    }

    private fun stopVpn() {
        _isRunning.value = false
        startJob?.cancel()
        cleanupRuntimeResources(keepForeground = false)
        com.yangyx.proxy.service.ProxyTileService.requestTileUpdate(applicationContext)
    }

    override fun onRevoke() {
        stopVpn()
        stopSelf()
        super.onRevoke()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Proxifier Core Service",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shows SOCKS5 proxy routing status"
            }
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(title: String, content: String) =
        NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(content)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setOngoing(true)
            .setContentIntent(
                PendingIntent.getActivity(
                    this,
                    0,
                    Intent(this, MainActivity::class.java),
                    PendingIntent.FLAG_IMMUTABLE
                )
            )
            .build()

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }
}

private val EMPTY_BYTES = ByteArray(0)
