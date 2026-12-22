package com.yangyx.proxy.engine

import android.content.Context
import com.yangyx.proxy.data.model.ConnectionLog
import com.yangyx.proxy.data.model.ProxyRule
import com.yangyx.proxy.data.model.ProxyServer
import com.yangyx.proxy.data.model.RuleAction
import com.yangyx.proxy.data.model.cleanHost
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import android.os.Build
import android.system.Os
import java.io.File
import java.io.FileDescriptor
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

object LocalTransparentProxyServer {

    const val DEFAULT_TCP_PORT = 1080
    const val DEFAULT_DNS_PORT = LocalDnsProxyServer.DEFAULT_PORT

    private var serverSocket: ServerSocket? = null
    private var serverJob: Job? = null
    private var speedJob: Job? = null

    private fun daemonThreadFactory(prefix: String): ThreadFactory {
        val seq = AtomicInteger(1)
        return ThreadFactory { r ->
            Thread(r, "$prefix-${seq.getAndIncrement()}").apply { isDaemon = true }
        }
    }

    // Isolated from Dispatchers.IO so long-lived TCP connections never starve DNS, accepts, or Room DB.
    private val controlScope = CoroutineScope(
        SupervisorJob() + Executors.newFixedThreadPool(4, daemonThreadFactory("px-tcp-ctrl")).asCoroutineDispatcher()
    )
    private val relayExecutor = ThreadPoolExecutor(
        8,
        512,
        30L,
        TimeUnit.SECONDS,
        SynchronousQueue(),
        daemonThreadFactory("px-tcp-relay")
    ).apply {
        allowCoreThreadTimeOut(true)
    }

    private val activeSockets: MutableSet<Socket> = ConcurrentHashMap.newKeySet()
    private val activeRelayCount = AtomicInteger(0)

    fun runtimeStats(): String =
        "active_sockets=${activeSockets.size} active_relays=${activeRelayCount.get()} tcp_pool=${relayExecutor.activeCount}/${relayExecutor.poolSize}/${relayExecutor.maximumPoolSize}"

    fun getTcpPoolMetrics(): TcpPoolMetrics = TcpPoolMetrics(
        activeSockets = activeSockets.size,
        activeRelays = activeRelayCount.get(),
        activeThreads = relayExecutor.activeCount,
        poolSize = relayExecutor.poolSize,
        maxThreads = relayExecutor.maximumPoolSize
    )

    data class TcpPoolMetrics(
        val activeSockets: Int,
        val activeRelays: Int,
        val activeThreads: Int,
        val poolSize: Int,
        val maxThreads: Int
    )

    private fun closeAllActiveSockets() {
        val snapshot = activeSockets.toList()
        activeSockets.clear()
        for (s in snapshot) {
            runCatching { s.close() }
        }
    }

    private val _isRunning = MutableStateFlow(false)
    val isRunning: StateFlow<Boolean> = _isRunning

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError

    @Volatile
    var activeProxy: ProxyServer? = null

    @Volatile
    var allProxiesList: List<ProxyServer> = emptyList()

    @Volatile
    var activeRules: List<ProxyRule> = emptyList()

    @Volatile
    var onLogCallback: ((ConnectionLog) -> Unit)? = null

    val bytesUpSec = MutableStateFlow(0L)
    val bytesDownSec = MutableStateFlow(0L)
    val totalBytesUp = MutableStateFlow(0L)
    val totalBytesDown = MutableStateFlow(0L)

    private val currentUp = AtomicLong(0)
    private val currentDown = AtomicLong(0)

    @Volatile
    var appContext: Context? = null

    @Volatile
    private var currentPort: Int = DEFAULT_TCP_PORT

    @Volatile
    private var conntrackSuSupported: Boolean? = null

    private val lastSockOptError = ThreadLocal<String?>()

    private val SOCKADDR_STR_REGEX = Regex("""(?:/)?([0-9a-fA-F.:]+)[,:\s]+(?:port=)?(\d+)""")
    private val CONNTRACK_REGEX = Regex("""src=(\S+)\s+dst=(\S+)\s+sport=(\d+)\s+dport=(\d+)""")

    fun clearLastError() {
        _lastError.value = null
    }

    /**
     * Updates active proxy node, proxy list, and rules live without restarting the listening sockets.
     */
    fun updateConfig(
        proxy: ProxyServer?,
        proxies: List<ProxyServer>,
        rules: List<ProxyRule>
    ) {
        activeProxy = proxy
        allProxiesList = proxies
        activeRules = rules
        LocalDnsProxyServer.updateConfig(proxy, proxies, rules)
    }

    @Synchronized
    fun start(
        context: Context? = null,
        port: Int = DEFAULT_TCP_PORT,
        proxy: ProxyServer?,
        proxies: List<ProxyServer> = emptyList(),
        rules: List<ProxyRule>,
        onLog: (ConnectionLog) -> Unit,
        skipIfRunning: Boolean = false
    ) {
        appContext = context?.applicationContext ?: appContext
        updateConfig(proxy, proxies, rules)
        onLogCallback = onLog

        if (skipIfRunning && _isRunning.value && currentPort == port && serverSocket?.isClosed == false) {
            return
        }

        _lastError.value = null
        conntrackSuSupported = null
        bypassHiddenApiRestrictions()
        currentPort = port

        // Start companion local DNS proxy for Fake-IP domain resolution
        LocalDnsProxyServer.start(
            context = appContext,
            port = DEFAULT_DNS_PORT,
            proxy = proxy,
            proxies = proxies,
            rules = rules,
            onLog = { log -> onLogCallback?.invoke(log) },
            onError = { err -> _lastError.value = err }
        )

        val oldJob = serverJob
        val oldSpeedJob = speedJob
        _isRunning.value = false
        oldJob?.cancel()
        oldSpeedJob?.cancel()
        runCatching { serverSocket?.close() }
        serverSocket = null
        closeAllActiveSockets()

        val readyLatch = CountDownLatch(1)

        serverJob = controlScope.launch {
            oldJob?.cancelAndJoin()

            try {
                runCatching { serverSocket?.close() }
                serverSocket = null

                val socket = ServerSocket()
                socket.reuseAddress = true
                socket.bind(InetSocketAddress("0.0.0.0", port), 256)
                serverSocket = socket

                _isRunning.value = true
                readyLatch.countDown()
                appContext?.let { com.yangyx.proxy.service.ProxyTileService.requestTileUpdate(it) }

                onLogCallback?.invoke(
                    ConnectionLog(
                        appName = "Transparent Proxy",
                        packageName = appContext?.packageName ?: "com.yangyx.proxy",
                        destHost = "0.0.0.0:$port",
                        destPort = port,
                        actionApplied = "TCP_READY",
                        proxyNameUsed = activeProxy?.name,
                        status = "CONNECTED",
                        protocol = "TCP",
                        handshakeDetail = "LocalTransparentProxyServer listening on 0.0.0.0:$port"
                    )
                )

                speedJob = controlScope.launch {
                    while (_isRunning.value) {
                        val up = currentUp.getAndSet(0)
                        val down = currentDown.getAndSet(0)
                        bytesUpSec.value = up
                        bytesDownSec.value = down
                        totalBytesUp.value += up
                        totalBytesDown.value += down
                        delay(1000)
                    }
                }

                while (_isRunning.value && serverSocket?.isClosed == false) {
                    val clientSocket = try {
                        serverSocket?.accept() ?: break
                    } catch (e: Exception) {
                        if (!_isRunning.value || e is CancellationException ||
                            (e is SocketException && e.message?.contains("closed", ignoreCase = true) == true)
                        ) {
                            break
                        } else {
                            continue
                        }
                    }
                    activeSockets.add(clientSocket)
                    try {
                        relayExecutor.execute {
                            handleClient(clientSocket)
                        }
                    } catch (_: Throwable) {
                        activeSockets.remove(clientSocket)
                        runCatching { clientSocket.close() }
                    }
                }
            } catch (e: Exception) {
                readyLatch.countDown()
                if (e !is CancellationException) {
                    val isClosedSocket = e is SocketException && e.message?.contains("closed", ignoreCase = true) == true
                    if (!isClosedSocket) {
                        e.printStackTrace()
                        val msg = "透明代理监听服务启动失败 (${e.javaClass.simpleName}): ${e.localizedMessage ?: e.message}"
                        _lastError.value = msg
                        onLogCallback?.invoke(
                            ConnectionLog(
                                appName = "Transparent Proxy",
                                packageName = appContext?.packageName ?: "com.yangyx.proxy",
                                destHost = "0.0.0.0:$port",
                                destPort = port,
                                actionApplied = "TCP_BIND_FAILED",
                                proxyNameUsed = null,
                                status = "FAILED_HANDSHAKE",
                                protocol = "TCP",
                                handshakeDetail = "LocalTransparentProxyServer bind error on port $port",
                                detailError = msg
                            )
                        )
                    }
                }
            } finally {
                _isRunning.value = false
                readyLatch.countDown()
                speedJob?.cancel()
                runCatching { serverSocket?.close() }
                serverSocket = null
                appContext?.let { com.yangyx.proxy.service.ProxyTileService.requestTileUpdate(it) }
            }
        }

        runCatching { readyLatch.await(1500, TimeUnit.MILLISECONDS) }
    }

    @Synchronized
    fun stop() {
        _isRunning.value = false
        LocalDnsProxyServer.stop()
        appContext?.let { com.yangyx.proxy.service.ProxyTileService.requestTileUpdate(it) }
        speedJob?.cancel()
        serverJob?.cancel()
        runCatching { serverSocket?.close() }
        serverSocket = null
        closeAllActiveSockets()
        bytesUpSec.value = 0L
        bytesDownSec.value = 0L
    }

    private fun handleClient(clientSocket: Socket) {
        var targetSocket: Socket? = null
        var handingOffToRelay = false
        try {
            clientSocket.tcpNoDelay = true
            clientSocket.keepAlive = true
            clientSocket.soTimeout = 1500

            val clientPort = clientSocket.port
            val originalDst = getOriginalDestination(clientSocket)
            val destIp = originalDst?.hostString ?: ""
            val originalPort = originalDst?.port ?: 0

            val inStream = clientSocket.getInputStream()

            // Check Fake-IP mapping BEFORE reading client bytes so non-TLS / server-first protocols work instantly
            val fakeIpDomain = if (FakeIpManager.isFakeIp(destIp)) FakeIpManager.getDomain(destIp) else null
            val snoopedDomain = if (fakeIpDomain == null) FakeIpManager.getSnoopedDomain(destIp) else null

            // Peek initial payload for TLS SNI / HTTP Host unless we already have an exact Fake-IP domain
            val buffer = ByteArray(8192)
            var readLen = 0
            var sniDomain: String? = null
            var destPort = originalPort

            if (fakeIpDomain == null) {
                readLen = peekClientHello(inStream, buffer, originalPort)
                if (readLen > 0) {
                    val inferredPort = when {
                        originalPort > 0 -> originalPort
                        readLen >= 5 && buffer[0] == 0x16.toByte() && buffer[1] == 0x03.toByte() -> 443
                        readLen >= 4 && (buffer[0] == 'G'.toByte() || buffer[0] == 'P'.toByte() || buffer[0] == 'C'.toByte() || buffer[0] == 'H'.toByte()) -> 80
                        else -> 0
                    }
                    val parsedSni = parseSniOrHost(buffer, readLen, inferredPort)
                    sniDomain = parsedSni?.first
                    if (parsedSni != null && parsedSni.second > 0) {
                        destPort = parsedSni.second
                    }
                }
            }

            val rawResolved = fakeIpDomain ?: sniDomain ?: snoopedDomain
            val effectiveDestIp = when {
                destIp.isNotBlank() -> destIp
                sniDomain != null && RuleMatcher.isIpLiteral(sniDomain) -> sniDomain.trim().removePrefix("[").removeSuffix("]")
                else -> ""
            }
            val effectiveDomain = rawResolved?.takeIf { !RuleMatcher.isIpLiteral(it) }
            val destHost = effectiveDomain ?: effectiveDestIp

            val ctx = appContext
            val appPackages = if (ctx != null) {
                SocketUidResolver.getPackagesForPort(ctx, clientPort, effectiveDestIp, if (originalPort > 0) originalPort else destPort)
            } else emptyList()
            val mainPackage = appPackages.firstOrNull() ?: ""
            val displayAppName = if (ctx != null && appPackages.isNotEmpty()) {
                SocketUidResolver.getAppNameForPackage(ctx, mainPackage)
            } else ""

            val packetHex = if (readLen > 0) bytesToHex(buffer, readLen) else ""
            val protocolName = when {
                fakeIpDomain != null -> "TCP/DOMAIN"
                readLen >= 3 && buffer[0] == 0x03.toByte() && buffer[1] == 0x00.toByte() -> "TPKT"
                readLen >= 5 && buffer[0] == 0x16.toByte() && buffer[1] == 0x03.toByte() -> "TLS / HTTPS"
                readLen >= 4 && (buffer[0] == 'G'.toByte() || buffer[0] == 'P'.toByte() || buffer[0] == 'C'.toByte() || buffer[0] == 'H'.toByte()) -> "HTTP"
                else -> "TCP"
            }

            if (destHost.isBlank() || destHost == "127.0.0.1" || destHost == "0.0.0.0") {
                val fdObj = getSocketFd(clientSocket)
                val ctFile = File("/proc/net/nf_conntrack")
                val ctState = when {
                    !ctFile.exists() -> "missing"
                    !ctFile.canRead() -> "unreadable"
                    else -> "readable_nomatch"
                }
                val diagDetail = buildString {
                    append("SO_ORIGINAL_DST: ")
                    append(if (originalDst != null) "${originalDst.hostString}:${originalDst.port}" else "NULL/Failed")
                    val sockErr = lastSockOptError.get()
                    if (originalDst == null && !sockErr.isNullOrBlank()) {
                        append(" ($sockErr)")
                    }
                    append(" | FD: ")
                    append(if (fdObj != null && fdObj.valid()) "Valid" else "NULL(${clientSocket.javaClass.simpleName})")
                    append(" | nf_ct: $ctState")
                    append(" | ClientPort: $clientPort")
                    append(" | ReadLen: $readLen B")
                    append(" | SNI: ${sniDomain ?: "None"}")
                }
                onLogCallback?.invoke(
                    ConnectionLog(
                        appName = displayAppName,
                        packageName = mainPackage,
                        destHost = if (destHost.isNotBlank()) destHost else "Unknown",
                        destPort = destPort,
                        actionApplied = "NONE",
                        proxyNameUsed = null,
                        status = "FAILED_HANDSHAKE",
                        packetHex = packetHex,
                        handshakeDetail = diagDetail,
                        protocol = protocolName,
                        detailError = "Cannot resolve original destination IP for redirected socket (client port $clientPort)"
                    )
                )
                return
            }

            val ruleMatch = RuleMatcher.matchRule(
                destDomain = effectiveDomain,
                destIp = effectiveDestIp,
                destPort = destPort,
                appPackages = appPackages,
                rules = activeRules,
                allProxies = allProxiesList,
                defaultActiveProxy = activeProxy,
                fallbackAction = RuleAction.PROXY
            )

            val targetProxy = if (ruleMatch.action == RuleAction.PROXY) {
                ruleMatch.targetProxy ?: activeProxy
            } else null

            val actionName = when (ruleMatch.action) {
                RuleAction.DIRECT -> "DIRECT"
                RuleAction.REJECT -> "REJECT"
                RuleAction.PROXY -> "PROXY (${targetProxy?.name ?: "Default"})"
            }

            val handshakeLog = buildString {
                append("SO_ORIGINAL_DST: $destIp:$originalPort")
                if (fakeIpDomain != null) append(" | FakeIP -> $fakeIpDomain (远程解析)")
                else if (effectiveDomain != null && sniDomain != null) append(" | SNI -> $effectiveDomain (远程解析)")
                else if (destIp.isBlank() && effectiveDestIp.isNotBlank()) append(" | HostIP -> $effectiveDestIp")
                append(" | Rule: ${ruleMatch.ruleName} | Protocol: $protocolName | Proxy: ${targetProxy?.name ?: "Direct"}")
            }

            if (ruleMatch.action == RuleAction.REJECT) {
                onLogCallback?.invoke(
                    ConnectionLog(
                        appName = displayAppName,
                        packageName = mainPackage,
                        destHost = destHost,
                        destPort = destPort,
                        actionApplied = actionName,
                        proxyNameUsed = targetProxy?.name,
                        status = "REJECTED",
                        packetHex = packetHex,
                        handshakeDetail = handshakeLog,
                        protocol = protocolName,
                        detailError = "Blocked by rule: ${ruleMatch.ruleName}"
                    )
                )
                return
            }

            val tSock = Socket().apply {
                tcpNoDelay = true
                keepAlive = true
            }
            targetSocket = tSock
            activeSockets.add(tSock)

            var handshakeErrorMsg: String? = null
            val connected: Boolean = if (ruleMatch.action == RuleAction.DIRECT) {
                try {
                    val connectIp = if (FakeIpManager.isFakeIp(effectiveDestIp) && !effectiveDomain.isNullOrBlank()) {
                        val upstreams = DnsPacketHandler.getPhysicalDnsServers(appContext)
                        DnsPacketHandler.resolveDomainToIpv4(effectiveDomain, upstreams) ?: effectiveDestIp
                    } else if (effectiveDestIp.isNotBlank() && effectiveDestIp != "0.0.0.0") {
                        effectiveDestIp
                    } else {
                        destHost
                    }
                    tSock.connect(InetSocketAddress(connectIp, destPort), 8000)
                    true
                } catch (e: Exception) {
                    handshakeErrorMsg = "Direct connect failed: ${e.localizedMessage}"
                    false
                }
            } else {
                val proxy = targetProxy
                if (proxy != null && proxy.cleanHost.isNotBlank() && proxy.port > 0) {
                    try {
                        tSock.connect(InetSocketAddress(proxy.cleanHost, proxy.port), 8000)
                        // Always pass domain name (Fake-IP / SNI / DNS snoop) to proxy for remote resolution!
                        val proxyTargetHost = if (!effectiveDomain.isNullOrBlank()) effectiveDomain else effectiveDestIp
                        val hs = ProxyHandshakeHelper.performHandshake(
                            socket = tSock,
                            proxy = proxy,
                            destHost = proxyTargetHost,
                            destPort = destPort,
                            timeoutMs = 8000
                        )
                        if (!hs.success) {
                            handshakeErrorMsg = hs.errorMessage ?: "Proxy handshake failed with ${proxy.type} ${proxy.cleanHost}:${proxy.port}"
                        }
                        hs.success
                    } catch (e: Exception) {
                        handshakeErrorMsg = "Connect proxy ${proxy.cleanHost}:${proxy.port} failed: ${e.localizedMessage}"
                        false
                    }
                } else {
                    handshakeErrorMsg = "No active proxy configured"
                    false
                }
            }

            onLogCallback?.invoke(
                ConnectionLog(
                    appName = displayAppName,
                    packageName = mainPackage,
                    destHost = destHost,
                    destPort = destPort,
                    actionApplied = actionName,
                    proxyNameUsed = targetProxy?.name,
                    status = if (connected) "CONNECTED" else "FAILED_HANDSHAKE",
                    packetHex = packetHex,
                    handshakeDetail = handshakeLog,
                    protocol = protocolName,
                    detailError = handshakeErrorMsg
                )
            )

            if (!connected) {
                return
            }

            if (readLen > 0) {
                tSock.getOutputStream().write(buffer, 0, readLen)
                tSock.getOutputStream().flush()
                currentUp.addAndGet(readLen.toLong())
            }

            clientSocket.soTimeout = 0
            tSock.soTimeout = 0

            handingOffToRelay = true
            relaySockets(clientSocket, tSock)
        } catch (_: Throwable) {
            // Cleaned up in finally
        } finally {
            if (!handingOffToRelay) {
                activeSockets.remove(clientSocket)
                targetSocket?.let { activeSockets.remove(it) }
                runCatching { clientSocket.close() }
                runCatching { targetSocket?.close() }
            }
        }
    }

    /**
     * Reads the initial client bytes to capture TLS SNI (including large post-quantum TLS 1.3 ClientHello
     * packets > 2KB and fragmented TCP reads) or HTTP Host header. Returns 0 on peek timeout so
     * server-first protocols can still proceed cleanly.
     */
    private fun peekClientHello(inStream: InputStream, buffer: ByteArray, defaultPort: Int): Int {
        var total = 0
        try {
            val firstRead = inStream.read(buffer, 0, buffer.size)
            if (firstRead <= 0) return 0
            total = firstRead

            // If this looks like a TLS ClientHello (0x16 ...), first ensure we have the 5-byte record header
            // (handles TLS record splitting where the client sends 1-2 bytes first), then read until SNI is found.
            if (buffer[0] == 0x16.toByte()) {
                while (total < 5) {
                    val more = try {
                        inStream.read(buffer, total, 5 - total)
                    } catch (_: SocketTimeoutException) {
                        break
                    }
                    if (more <= 0) break
                    total += more
                }
                if (total >= 5 && buffer[1] == 0x03.toByte()) {
                    val expectedRecordLen = 5 + (((buffer[3].toInt() and 0xFF) shl 8) or (buffer[4].toInt() and 0xFF))
                    val targetLen = expectedRecordLen.coerceAtMost(buffer.size)
                    while (total < targetLen) {
                        if (extractTlsSni(buffer, total) != null) break
                        val more = try {
                            inStream.read(buffer, total, targetLen - total)
                        } catch (_: SocketTimeoutException) {
                            break
                        }
                        if (more <= 0) break
                        total += more
                    }
                }
            }
        } catch (_: SocketTimeoutException) {
            // Server-first protocol: proceed without client bytes
        } catch (_: Exception) {
            // Return whatever we already read
        }
        return total
    }

    /**
     * Half-close safe bidirectional TCP relay.
     * When one side sends EOF, calls shutdownOutput() on the opposite socket instead of tearing
     * down both sockets immediately (fixes truncated HTTP/1.0, curl, and TLS shutdown responses).
     */
    private fun relaySockets(client: Socket, target: Socket) {
        val openDirs = AtomicInteger(2)
        val closed = AtomicBoolean(false)
        activeRelayCount.incrementAndGet()

        fun closePair() {
            if (closed.compareAndSet(false, true)) {
                activeSockets.remove(client)
                activeSockets.remove(target)
                runCatching { client.close() }
                runCatching { target.close() }
                activeRelayCount.decrementAndGet()
            }
        }

        fun onDirFinished(dst: Socket) {
            runCatching {
                if (!dst.isClosed && !dst.isOutputShutdown) {
                    dst.shutdownOutput()
                }
            }
            // Prevent half-open peers that never send FIN from holding threads/FDs indefinitely
            runCatching {
                if (!dst.isClosed) {
                    dst.soTimeout = 30_000
                }
            }
            if (openDirs.decrementAndGet() <= 0) {
                closePair()
            }
        }

        try {
            relayExecutor.execute {
                var cleanEof = false
                try {
                    val buf = ByteArray(16384)
                    val inS = client.getInputStream()
                    val outS = target.getOutputStream()
                    while (_isRunning.value && !client.isClosed && !target.isClosed) {
                        val r = inS.read(buf)
                        if (r < 0) {
                            cleanEof = true
                            break
                        }
                        if (r == 0) continue
                        outS.write(buf, 0, r)
                        outS.flush()
                        currentUp.addAndGet(r.toLong())
                    }
                } catch (_: Throwable) {
                    cleanEof = false
                }
                if (cleanEof) onDirFinished(target) else closePair()
            }
        } catch (_: Throwable) {
            closePair()
            return
        }

        try {
            relayExecutor.execute {
                var cleanEof = false
                try {
                    val buf = ByteArray(16384)
                    val inS = target.getInputStream()
                    val outS = client.getOutputStream()
                    while (_isRunning.value && !client.isClosed && !target.isClosed) {
                        val r = inS.read(buf)
                        if (r < 0) {
                            cleanEof = true
                            break
                        }
                        if (r == 0) continue
                        outS.write(buf, 0, r)
                        outS.flush()
                        currentDown.addAndGet(r.toLong())
                    }
                } catch (_: Throwable) {
                    cleanEof = false
                }
                if (cleanEof) onDirFinished(client) else closePair()
            }
        } catch (_: Throwable) {
            closePair()
        }
    }

    private fun bytesToHex(bytes: ByteArray, len: Int): String {
        val maxLen = len.coerceAtMost(256)
        val sb = StringBuilder()
        sb.append("[Hex Payload - ").append(len).append(" B]\n")
        for (i in 0 until maxLen) {
            sb.append(String.format("%02X ", bytes[i]))
            if ((i + 1) % 16 == 0 && i + 1 < maxLen) sb.append("\n")
        }
        if (len > maxLen) sb.append("\n... (${len - maxLen} more bytes)")

        sb.append("\n\n[ASCII Preview]\n")
        val asciiLen = len.coerceAtMost(128)
        for (i in 0 until asciiLen) {
            val b = bytes[i].toInt() and 0xFF
            sb.append(if (b in 32..126) b.toChar() else '.')
        }
        if (len > asciiLen) sb.append("...")
        return sb.toString()
    }

    private fun bypassHiddenApiRestrictions() {
        runCatching {
            val vmRuntimeClass = Class.forName("dalvik.system.VMRuntime")
            val getRuntime = vmRuntimeClass.getDeclaredMethod("getRuntime")
            val setHiddenApiExemptions = vmRuntimeClass.getDeclaredMethod("setHiddenApiExemptions", Array<String>::class.java)
            val vmRuntime = getRuntime.invoke(null)
            setHiddenApiExemptions.invoke(vmRuntime, arrayOf("L"))
        }
    }

    private fun getSocketFd(socket: Socket): FileDescriptor? {
        for (mName in listOf("getFileDescriptor$", "getFileDescriptor", "getFD$")) {
            runCatching {
                val m = socket.javaClass.getMethod(mName)
                m.isAccessible = true
                val fd = m.invoke(socket) as? FileDescriptor
                if (fd != null && fd.valid()) return fd
            }
            runCatching {
                val m = Socket::class.java.getDeclaredMethod(mName)
                m.isAccessible = true
                val fd = m.invoke(socket) as? FileDescriptor
                if (fd != null && fd.valid()) return fd
            }
        }

        var sClass: Class<*>? = socket.javaClass
        while (sClass != null && sClass != Any::class.java) {
            for (m in sClass.declaredMethods) {
                if (m.returnType == FileDescriptor::class.java && m.parameterCount == 0) {
                    runCatching {
                        m.isAccessible = true
                        val fd = m.invoke(socket) as? FileDescriptor
                        if (fd != null && fd.valid()) return fd
                    }
                }
            }
            for (f in sClass.declaredFields) {
                if (f.type == FileDescriptor::class.java) {
                    runCatching {
                        f.isAccessible = true
                        val fd = f.get(socket) as? FileDescriptor
                        if (fd != null && fd.valid()) return fd
                    }
                }
            }
            sClass = sClass.superclass
        }

        runCatching {
            val implField = Socket::class.java.getDeclaredField("impl")
            implField.isAccessible = true
            val socketImpl = implField.get(socket)
            if (socketImpl != null) {
                var implClass: Class<*>? = socketImpl.javaClass
                while (implClass != null && implClass != Any::class.java) {
                    for (m in implClass.declaredMethods) {
                        if (m.returnType == FileDescriptor::class.java && m.parameterCount == 0) {
                            runCatching {
                                m.isAccessible = true
                                val fd = m.invoke(socketImpl) as? FileDescriptor
                                if (fd != null && fd.valid()) return fd
                            }
                        }
                    }
                    for (f in implClass.declaredFields) {
                        if (f.type == FileDescriptor::class.java) {
                            runCatching {
                                f.isAccessible = true
                                val fd = f.get(socketImpl) as? FileDescriptor
                                if (fd != null && fd.valid()) return fd
                            }
                        }
                    }
                    implClass = implClass.superclass
                }
            }
        }

        runCatching {
            val channelMethod = socket.javaClass.getMethod("getChannel")
            val channel = channelMethod.invoke(socket)
            if (channel != null) {
                var chClass: Class<*>? = channel.javaClass
                while (chClass != null && chClass != Any::class.java) {
                    for (m in chClass.declaredMethods) {
                        if (m.returnType == FileDescriptor::class.java && m.parameterCount == 0) {
                            runCatching {
                                m.isAccessible = true
                                val fd = m.invoke(channel) as? FileDescriptor
                                if (fd != null && fd.valid()) return fd
                            }
                        }
                    }
                    for (f in chClass.declaredFields) {
                        if (f.type == FileDescriptor::class.java) {
                            runCatching {
                                f.isAccessible = true
                                val fd = f.get(channel) as? FileDescriptor
                                if (fd != null && fd.valid()) return fd
                            }
                        }
                    }
                    chClass = chClass.superclass
                }
            }
        }
        return null
    }

    private fun parseSockaddrBytes(bytes: ByteArray, level: Int): InetSocketAddress? {
        if (bytes.size < 8) return null
        val family = bytes[0].toInt() and 0xFF
        val port = ((bytes[2].toInt() and 0xFF) shl 8) or (bytes[3].toInt() and 0xFF)
        if (port !in 1..65535) return null

        var ip: String? = null
        if (family == 2 || level == 0) {
            ip = "${bytes[4].toInt() and 0xFF}.${bytes[5].toInt() and 0xFF}.${bytes[6].toInt() and 0xFF}.${bytes[7].toInt() and 0xFF}"
        } else if (family == 10 || family == 28 || level == 41) {
            if (bytes.size >= 24 && bytes[18] == 0xFF.toByte() && bytes[19] == 0xFF.toByte()) {
                ip = "${bytes[20].toInt() and 0xFF}.${bytes[21].toInt() and 0xFF}.${bytes[22].toInt() and 0xFF}.${bytes[23].toInt() and 0xFF}"
            } else if (bytes.size >= 24) {
                runCatching {
                    val addrBytes = bytes.sliceArray(8..23)
                    var host = InetAddress.getByAddress(addrBytes).hostAddress
                    if (host != null && host.startsWith("::ffff:")) host = host.substring(7)
                    ip = host
                }
            }
        }

        if (!ip.isNullOrBlank() && ip != "0.0.0.0" && ip != "127.0.0.1") {
            return InetSocketAddress(ip, port)
        }
        return null
    }

    /**
     * Decodes a 16-byte struct sockaddr_in returned inside struct timeval (64-bit Linux:
     * sizeof(struct timeval) == sizeof(struct sockaddr_in) == 16, so tv_sec holds
     * [sin_family (2B), sin_port (2B BE), sin_addr (4B)] and tv_usec holds sin_zero).
     */
    private fun parseStructTimevalSockaddr(tvSec: Long): InetSocketAddress? {
        if (tvSec == 0L) return null
        val order = ByteOrder.nativeOrder()
        val bytes = ByteBuffer.allocate(8)
            .order(order)
            .putLong(tvSec)
            .array()
        val family = if (order == ByteOrder.LITTLE_ENDIAN) {
            (bytes[0].toInt() and 0xFF) or ((bytes[1].toInt() and 0xFF) shl 8)
        } else {
            ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
        }
        if (family != 2) return null // AF_INET
        val port = ((bytes[2].toInt() and 0xFF) shl 8) or (bytes[3].toInt() and 0xFF)
        if (port !in 1..65535) return null
        val ip = "${bytes[4].toInt() and 0xFF}.${bytes[5].toInt() and 0xFF}.${bytes[6].toInt() and 0xFF}.${bytes[7].toInt() and 0xFF}"
        if (ip == "0.0.0.0" || ip == "127.0.0.1") return null
        return InetSocketAddress(ip, port)
    }

    private fun parseStructTimevalObject(res: Any?): InetSocketAddress? {
        if (res == null) return null
        return runCatching {
            val f = res.javaClass.getField("tv_sec")
            val tvSec = (f.get(res) as? Long) ?: return null
            parseStructTimevalSockaddr(tvSec)
        }.getOrNull()
    }

    private fun parseAddressObject(res: Any?, level: Int): InetSocketAddress? {
        if (res == null) return null
        if (res.javaClass.simpleName == "StructTimeval") {
            parseStructTimevalObject(res)?.let { return it }
        }
        if (res is InetSocketAddress) {
            var ip = res.hostString ?: res.address?.hostAddress ?: ""
            if (ip.startsWith("::ffff:")) ip = ip.substring(7)
            if (ip.isNotBlank() && ip != "0.0.0.0" && ip != "127.0.0.1") {
                return InetSocketAddress(ip, res.port)
            }
        }
        if (res is InetAddress) {
            var ip = res.hostAddress ?: ""
            if (ip.startsWith("::ffff:")) ip = ip.substring(7)
            if (ip.isNotBlank() && ip != "0.0.0.0" && ip != "127.0.0.1") {
                return InetSocketAddress(ip, 0)
            }
        }
        if (res is ByteArray && res.size >= 8) {
            parseSockaddrBytes(res, level)?.let { return it }
        }

        runCatching {
            val clazz = res.javaClass
            var ipStr = ""
            var portVal = 0

            for (name in listOf("ipAddress", "address", "host", "inetAddress")) {
                runCatching {
                    val f = clazz.getDeclaredField(name).apply { isAccessible = true }
                    val v = f.get(res)
                    ipStr = when (v) {
                        is InetAddress -> v.hostAddress ?: ""
                        is String -> v
                        else -> ipStr
                    }
                }
                if (ipStr.isNotBlank()) break
                runCatching {
                    val m = clazz.getDeclaredMethod(name).apply { isAccessible = true }
                    val v = m.invoke(res)
                    ipStr = when (v) {
                        is InetAddress -> v.hostAddress ?: ""
                        is String -> v
                        else -> ipStr
                    }
                }
                if (ipStr.isNotBlank()) break
            }

            for (name in listOf("port", "getPort")) {
                runCatching {
                    val f = clazz.getDeclaredField(name).apply { isAccessible = true }
                    portVal = (f.get(res) as? Int) ?: 0
                }
                if (portVal > 0) break
                runCatching {
                    val m = clazz.getDeclaredMethod(name).apply { isAccessible = true }
                    portVal = (m.invoke(res) as? Int) ?: 0
                }
                if (portVal > 0) break
            }

            if (ipStr.startsWith("::ffff:")) ipStr = ipStr.substring(7)
            if (ipStr.startsWith("/")) ipStr = ipStr.substring(1)
            if (ipStr.isNotBlank() && ipStr != "0.0.0.0" && ipStr != "127.0.0.1") {
                return InetSocketAddress(ipStr, portVal)
            }
        }

        runCatching {
            val match = SOCKADDR_STR_REGEX.find(res.toString())
            if (match != null) {
                var ip = match.groupValues[1]
                if (ip.startsWith("::ffff:")) ip = ip.substring(7)
                val p = match.groupValues[2].toIntOrNull() ?: 0
                if (ip.isNotBlank() && ip != "0.0.0.0" && ip != "127.0.0.1") {
                    return InetSocketAddress(ip, p)
                }
            }
        }

        return null
    }

    private fun tryGetsockoptTimeval(fd: FileDescriptor, level: Int, option: Int): InetSocketAddress? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                val tv = Os.getsockoptTimeval(fd, level, option)
                if (tv != null) {
                    val parsed = parseStructTimevalSockaddr(tv.tv_sec)
                    if (parsed != null) return parsed
                    lastSockOptError.set("tv_sec=${tv.tv_sec},tv_usec=${tv.tv_usec}")
                }
            } catch (t: Throwable) {
                lastSockOptError.set("${t.javaClass.simpleName}:${t.message}")
            }
        }
        // Reflection fallback for API 24-28 via libcore.io.Libcore.os.getsockoptTimeval
        try {
            val libcoreClass = Class.forName("libcore.io.Libcore")
            val osField = libcoreClass.getDeclaredField("os").apply { isAccessible = true }
            val osInst = osField.get(null) ?: return null
            val m = osInst.javaClass.getMethod(
                "getsockoptTimeval",
                FileDescriptor::class.java,
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType
            )
            val tvObj = m.invoke(osInst, fd, level, option)
            parseStructTimevalObject(tvObj)?.let { return it }
        } catch (t: Throwable) {
            if (lastSockOptError.get() == null) {
                val cause = t.cause ?: t
                lastSockOptError.set("${cause.javaClass.simpleName}:${cause.message}")
            }
        }
        return null
    }

    private fun tryGetsockoptDestination(fd: FileDescriptor, level: Int, option: Int): InetSocketAddress? {
        // Primary path: 16-byte struct timeval == struct sockaddr_in on 64-bit Linux (works on Android 10-16 without NDK!)
        if (level == 0) {
            tryGetsockoptTimeval(fd, level, option)?.let { return it }
        }

        val osCandidates = mutableListOf<Any>()
        runCatching { osCandidates.add(Class.forName("android.system.Os")) }
        runCatching {
            val libcoreClass = Class.forName("libcore.io.Libcore")
            val osField = libcoreClass.getDeclaredField("os")
            osField.isAccessible = true
            osField.get(null)?.let { osCandidates.add(it) }
        }

        for (target in osCandidates) {
            val clazz = if (target is Class<*>) target else target.javaClass
            val instance = if (target is Class<*>) null else target

            for (m in clazz.declaredMethods + clazz.methods) {
                if (!m.name.contains("getsockopt", ignoreCase = true)) continue
                m.isAccessible = true
                try {
                    val types = m.parameterTypes
                    if (types.isEmpty() || types[0] != FileDescriptor::class.java) continue

                    if (types.size == 3 && types[1] == Int::class.javaPrimitiveType && types[2] == Int::class.javaPrimitiveType) {
                        val res = m.invoke(instance, fd, level, option) ?: continue
                        parseAddressObject(res, level)?.let { return it }
                    }
                    if (types.size == 4 && types[1] == Int::class.javaPrimitiveType && types[2] == Int::class.javaPrimitiveType && types[3] == Int::class.javaPrimitiveType) {
                        val res = m.invoke(instance, fd, level, option, 28)
                        parseAddressObject(res, level)?.let { return it }
                    }
                    if (types.size == 4 && types[1] == Int::class.javaPrimitiveType && types[2] == Int::class.javaPrimitiveType && types[3] == ByteArray::class.java) {
                        val buf = ByteArray(28)
                        m.invoke(instance, fd, level, option, buf)
                        parseAddressObject(buf, level)?.let { return it }
                    }
                } catch (_: Throwable) {}
            }
        }
        return null
    }

    private fun getOriginalDestination(socket: Socket): InetSocketAddress? {
        lastSockOptError.set(null)
        val fd = getSocketFd(socket)
        var sockOptDst: InetSocketAddress? = null

        if (fd != null && fd.valid()) {
            val SO_ORIGINAL_DST = 80
            val levels = intArrayOf(0, 41) // SOL_IP, SOL_IPV6
            for (level in levels) {
                val dst = tryGetsockoptDestination(fd, level, SO_ORIGINAL_DST)
                if (dst != null) {
                    if (dst.port > 0) return dst
                    sockOptDst = dst
                    break
                }
            }
        }

        // Fast direct /proc/net/nf_conntrack lookup before falling back to su
        getConntrackOriginalDstDirect(socket.port)?.let { return it }
        return sockOptDst ?: getConntrackOriginalDstSu(socket.port)
    }

    private fun getConntrackOriginalDstDirect(clientPort: Int): InetSocketAddress? {
        if (clientPort <= 0) return null
        val conntrackFiles = listOf("/proc/net/nf_conntrack", "/proc/net/ip_conntrack")
        for (filePath in conntrackFiles) {
            val file = File(filePath)
            if (file.exists() && file.canRead()) {
                runCatching {
                    file.useLines { lines ->
                        for (line in lines) {
                            if (!line.contains("sport=$clientPort ")) continue
                            for (match in CONNTRACK_REGEX.findAll(line)) {
                                val srcPort = match.groupValues[3].toIntOrNull()
                                if (srcPort == clientPort) {
                                    val dstIp = match.groupValues[2]
                                    val dport = match.groupValues[4].toIntOrNull() ?: continue
                                    if (dstIp != "127.0.0.1" && dstIp != "0.0.0.0" && dport > 0) {
                                        return InetSocketAddress(dstIp, dport)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return null
    }

    private fun getConntrackOriginalDstSu(clientPort: Int): InetSocketAddress? {
        if (clientPort <= 0) return null
        if (conntrackSuSupported == false) return null
        var process: Process? = null
        return try {
            if (conntrackSuSupported == null) {
                val probe = Runtime.getRuntime().exec(
                    arrayOf(
                        "su",
                        "-c",
                        "test -e /proc/net/nf_conntrack -o -e /proc/net/ip_conntrack || command -v conntrack >/dev/null 2>&1"
                    )
                )
                val ok = probe.waitFor() == 0
                runCatching { probe.destroy() }
                conntrackSuSupported = ok
                if (!ok) return null
            }
            process = Runtime.getRuntime().exec(
                arrayOf(
                    "su",
                    "-c",
                    "grep -m 1 'sport=$clientPort ' /proc/net/nf_conntrack /proc/net/ip_conntrack 2>/dev/null || conntrack -L -p tcp --orig-port-src $clientPort 2>/dev/null | head -n 1"
                )
            )
            val line = process.inputStream.bufferedReader().use { it.readLine() }
            if (!line.isNullOrBlank()) {
                for (match in CONNTRACK_REGEX.findAll(line)) {
                    val srcPort = match.groupValues[3].toIntOrNull()
                    if (srcPort == clientPort) {
                        val dstIp = match.groupValues[2]
                        val dport = match.groupValues[4].toIntOrNull() ?: continue
                        if (dstIp != "127.0.0.1" && dstIp != "0.0.0.0" && dport > 0) {
                            return InetSocketAddress(dstIp, dport)
                        }
                    }
                }
            }
            null
        } catch (_: Exception) {
            null
        } finally {
            runCatching { process?.destroy() }
        }
    }

    private fun parseSniOrHost(buffer: ByteArray, len: Int, defaultPort: Int): Pair<String, Int>? {
        if (len > 5 && buffer[0] == 0x16.toByte() && buffer[1] == 0x03.toByte()) {
            val sni = extractTlsSni(buffer, len)
            if (!sni.isNullOrBlank()) {
                return Pair(sni, defaultPort)
            }
        }

        val text = String(buffer, 0, len.coerceAtMost(2048), Charsets.US_ASCII)
        val hostLine = text.lines().firstOrNull { it.startsWith("Host:", ignoreCase = true) }
        if (hostLine != null) {
            val rawHost = hostLine.substringAfter(":").trim()
            if (rawHost.contains(":") && !rawHost.startsWith("[")) {
                val parts = rawHost.split(":")
                return Pair(parts[0], parts[1].toIntOrNull() ?: defaultPort)
            }
            return Pair(rawHost, defaultPort)
        }
        return null
    }

    private fun extractTlsSni(buffer: ByteArray, len: Int): String? {
        try {
            var pos = 5
            if (pos >= len) return null
            val handshakeType = buffer[pos].toInt() and 0xFF
            if (handshakeType != 1) return null // ClientHello
            pos += 38
            if (pos >= len) return null

            val sessionIdLen = buffer[pos].toInt() and 0xFF
            pos += 1 + sessionIdLen
            if (pos + 2 > len) return null

            val cipherSuitesLen = ((buffer[pos].toInt() and 0xFF) shl 8) or (buffer[pos + 1].toInt() and 0xFF)
            pos += 2 + cipherSuitesLen
            if (pos + 1 > len) return null

            val compMethodsLen = buffer[pos].toInt() and 0xFF
            pos += 1 + compMethodsLen
            if (pos + 2 > len) return null

            val extensionsLen = ((buffer[pos].toInt() and 0xFF) shl 8) or (buffer[pos + 1].toInt() and 0xFF)
            pos += 2

            val extensionsEnd = (pos + extensionsLen).coerceAtMost(len)
            while (pos + 4 <= extensionsEnd) {
                val extType = ((buffer[pos].toInt() and 0xFF) shl 8) or (buffer[pos + 1].toInt() and 0xFF)
                val extLen = ((buffer[pos + 2].toInt() and 0xFF) shl 8) or (buffer[pos + 3].toInt() and 0xFF)
                pos += 4

                if (extType == 0) {
                    if (pos + 5 <= extensionsEnd) {
                        val serverNameLen = ((buffer[pos + 3].toInt() and 0xFF) shl 8) or (buffer[pos + 4].toInt() and 0xFF)
                        pos += 5
                        if (pos + serverNameLen <= extensionsEnd) {
                            return String(buffer, pos, serverNameLen, Charsets.US_ASCII)
                        }
                    }
                    break
                }
                pos += extLen
            }
        } catch (_: Exception) {}
        return null
    }
}
