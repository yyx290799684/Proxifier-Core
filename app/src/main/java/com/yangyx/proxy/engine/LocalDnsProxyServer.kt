package com.yangyx.proxy.engine

import android.content.Context
import com.yangyx.proxy.data.model.ConnectionLog
import com.yangyx.proxy.data.model.ProxyRule
import com.yangyx.proxy.data.model.ProxyServer
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Lightweight local UDP DNS proxy for KernelSU / Root Transparent Proxy mode.
 *
 * Intercepts UDP port 53 queries redirected by iptables:
 *  - Domains matching an enabled PROXY rule -> returns Fake-IP (198.18.x.y) for A queries,
 *    and empty NOERROR for AAAA/HTTPS queries (zero local DNS leak!).
 *  - Domains matching an enabled REJECT rule -> returns NXDOMAIN.
 *  - All other domains (including proxy server hostnames) -> forwards directly to the device's
 *    real upstream DNS servers and snoops realIp -> domain mappings into [FakeIpManager].
 */
object LocalDnsProxyServer {

    const val DEFAULT_PORT = 1053
    const val DEFAULT_IPV6_PORT = 1054

    private fun daemonThreadFactory(prefix: String): ThreadFactory {
        val seq = AtomicInteger(1)
        return ThreadFactory { r ->
            Thread(r, "$prefix-${seq.getAndIncrement()}").apply { isDaemon = true }
        }
    }

    private val rxCount = AtomicLong(0)
    private val txCount = AtomicLong(0)
    private val fakeIpCount = AtomicLong(0)
    private val directOkCount = AtomicLong(0)
    private val directTimeoutCount = AtomicLong(0)
    private val poolDroppedCount = AtomicLong(0)
    private val errorCount = AtomicLong(0)

    @Volatile
    private var lastUpstream: String = "none"

    @Volatile
    private var lastErrorMsg: String = "none"

    @Volatile
    private var actualRcvBuf: Int = 0

    @Volatile
    private var actualV6RcvBuf: Int = 0

    private val v4SendLock = Any()
    private val v6SendLock = Any()

    // Isolated from TCP relays and Dispatchers.IO so DNS never starves under heavy TCP load.
    private val listenerScope = CoroutineScope(
        SupervisorJob() + Executors.newFixedThreadPool(4, daemonThreadFactory("px-dns-listen")).asCoroutineDispatcher()
    )
    private val workerExecutor = ThreadPoolExecutor(
        2,
        64,
        30L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(256),
        daemonThreadFactory("px-dns-work")
    ) { r, executor ->
        if (!executor.isShutdown) {
            poolDroppedCount.incrementAndGet()
            executor.queue.poll()
            executor.execute(r)
        }
    }.apply {
        allowCoreThreadTimeOut(true)
    }

    fun runtimeStats(): String =
        "dns_pool=${workerExecutor.activeCount}/${workerExecutor.poolSize}/${workerExecutor.maximumPoolSize} dns_queue=${workerExecutor.queue.size}"

    fun dnsDiagStats(): String =
        "rx=${rxCount.get()} tx=${txCount.get()} fakeip=${fakeIpCount.get()} direct_ok=${directOkCount.get()} direct_to=${directTimeoutCount.get()} pool_drop=${poolDroppedCount.get()} err=${errorCount.get()} rcvbuf=$actualRcvBuf/$actualV6RcvBuf last_up=$lastUpstream last_err=$lastErrorMsg"

    fun getDnsPoolMetrics(): DnsPoolMetrics = DnsPoolMetrics(
        activeThreads = workerExecutor.activeCount,
        poolSize = workerExecutor.poolSize,
        maxThreads = workerExecutor.maximumPoolSize,
        queueSize = workerExecutor.queue.size,
        queueCapacity = 256
    )

    data class DnsPoolMetrics(
        val activeThreads: Int,
        val poolSize: Int,
        val maxThreads: Int,
        val queueSize: Int,
        val queueCapacity: Int
    )

    private var serverSocket: DatagramSocket? = null
    private var serverJob: Job? = null
    private var ipv6Socket: DatagramSocket? = null
    private var ipv6Job: Job? = null

    private val _isRunning = MutableStateFlow(false)
    val isRunning: StateFlow<Boolean> = _isRunning

    private val _isIpv6Running = MutableStateFlow(false)
    val isIpv6Running: StateFlow<Boolean> = _isIpv6Running

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError

    @Volatile
    var appContext: Context? = null

    @Volatile
    var activeProxy: ProxyServer? = null

    @Volatile
    var allProxies: List<ProxyServer> = emptyList()

    @Volatile
    var activeRules: List<ProxyRule> = emptyList()

    @Volatile
    var onLogCallback: ((ConnectionLog) -> Unit)? = null

    @Volatile
    var onErrorCallback: ((String) -> Unit)? = null

    private val directDnsLogCount = AtomicInteger(0)

    fun updateConfig(
        proxy: ProxyServer?,
        proxies: List<ProxyServer>,
        rules: List<ProxyRule>
    ) {
        activeProxy = proxy
        allProxies = proxies
        activeRules = rules
    }

    /**
     * Starts the local IPv4 (127.0.0.1:1053) and companion IPv6 ([::1]:1054) DNS proxies,
     * waiting briefly for bind completion so iptables/ip6tables rules never target an unbound port.
     */
    fun start(
        context: Context?,
        port: Int = DEFAULT_PORT,
        ipv6Port: Int = DEFAULT_IPV6_PORT,
        proxy: ProxyServer?,
        proxies: List<ProxyServer>,
        rules: List<ProxyRule>,
        onLog: ((ConnectionLog) -> Unit)? = null,
        onError: ((String) -> Unit)? = null
    ) {
        appContext = context?.applicationContext
        updateConfig(proxy, proxies, rules)
        onLogCallback = onLog
        onErrorCallback = onError
        _lastError.value = null
        directDnsLogCount.set(0)
        rxCount.set(0)
        txCount.set(0)
        fakeIpCount.set(0)
        directOkCount.set(0)
        directTimeoutCount.set(0)
        poolDroppedCount.set(0)
        errorCount.set(0)
        lastUpstream = "none"
        lastErrorMsg = "none"
        actualRcvBuf = 0
        actualV6RcvBuf = 0

        val oldJob = serverJob
        val oldV6Job = ipv6Job
        _isRunning.value = false
        _isIpv6Running.value = false
        runCatching { serverSocket?.close() }
        runCatching { ipv6Socket?.close() }
        serverSocket = null
        ipv6Socket = null
        oldJob?.cancel()
        oldV6Job?.cancel()

        val readyLatch = CountDownLatch(1)
        val readyV6Latch = CountDownLatch(1)

        serverJob = listenerScope.launch {
            oldJob?.cancelAndJoin()
            try {
                // Bind strictly to 127.0.0.1 (NOT 0.0.0.0) so UDP replies always originate from
                // 127.0.0.1 and match Linux conntrack reverse-NAT for iptables DNAT/REDIRECT.
                val sock = DatagramSocket(null).apply {
                    reuseAddress = true
                    runCatching { receiveBufferSize = 1024 * 1024 }
                    runCatching { sendBufferSize = 512 * 1024 }
                    bind(InetSocketAddress("127.0.0.1", port))
                }
                actualRcvBuf = runCatching { sock.receiveBufferSize }.getOrDefault(0)
                serverSocket = sock
                _isRunning.value = true
                readyLatch.countDown()

                onLogCallback?.invoke(
                    ConnectionLog(
                        appName = "System DNS",
                        packageName = "netd",
                        destHost = "127.0.0.1:$port",
                        destPort = port,
                        actionApplied = "DNS_READY",
                        proxyNameUsed = null,
                        status = "CONNECTED",
                        protocol = "DNS",
                        handshakeDetail = "LocalDnsProxyServer listening on 127.0.0.1:$port (Fake-IP ready)"
                    )
                )

                val buf = ByteArray(4096)
                while (_isRunning.value && !sock.isClosed) {
                    val dp = DatagramPacket(buf, buf.size)
                    try {
                        sock.receive(dp)
                    } catch (e: Exception) {
                        if (!_isRunning.value || e is CancellationException || (e is SocketException && sock.isClosed)) {
                            break
                        }
                        continue
                    }

                    rxCount.incrementAndGet()
                    val clientAddr = dp.address
                    val clientPort = dp.port
                    val queryData = dp.data.copyOfRange(dp.offset, dp.offset + dp.length)

                    workerExecutor.execute {
                        handleQuery(sock, v4SendLock, queryData, clientAddr, clientPort)
                    }
                }
            } catch (e: Exception) {
                readyLatch.countDown()
                if (e !is CancellationException) {
                    val msg = "本地 DNS 代理端口 $port 绑定失败 (${e.javaClass.simpleName}): ${e.localizedMessage ?: e.message}"
                    _lastError.value = msg
                    onErrorCallback?.invoke(msg)
                    onLogCallback?.invoke(
                        ConnectionLog(
                            appName = "System DNS",
                            packageName = "netd",
                            destHost = "127.0.0.1:$port",
                            destPort = port,
                            actionApplied = "DNS_BIND_FAILED",
                            proxyNameUsed = null,
                            status = "FAILED_HANDSHAKE",
                            protocol = "DNS",
                            handshakeDetail = "LocalDnsProxyServer bind error",
                            detailError = msg
                        )
                    )
                }
            } finally {
                _isRunning.value = false
                readyLatch.countDown()
                runCatching { serverSocket?.close() }
                serverSocket = null
            }
        }

        // Companion IPv6 loopback DNS socket ([::1]:1054) for IPv6-primary / IPv6-DNS-only networks
        ipv6Job = listenerScope.launch {
            oldV6Job?.cancelAndJoin()
            try {
                val sock6 = DatagramSocket(null).apply {
                    reuseAddress = true
                    runCatching { receiveBufferSize = 1024 * 1024 }
                    runCatching { sendBufferSize = 512 * 1024 }
                    bind(InetSocketAddress("::1", ipv6Port))
                }
                actualV6RcvBuf = runCatching { sock6.receiveBufferSize }.getOrDefault(0)
                ipv6Socket = sock6
                _isIpv6Running.value = true
                readyV6Latch.countDown()

                onLogCallback?.invoke(
                    ConnectionLog(
                        appName = "System DNS (IPv6)",
                        packageName = "netd",
                        destHost = "[::1]:$ipv6Port",
                        destPort = ipv6Port,
                        actionApplied = "DNS6_READY",
                        proxyNameUsed = null,
                        status = "CONNECTED",
                        protocol = "DNS",
                        handshakeDetail = "LocalDnsProxyServer IPv6 listening on [::1]:$ipv6Port (Fake-IP ready)"
                    )
                )

                val buf = ByteArray(4096)
                while (_isIpv6Running.value && !sock6.isClosed) {
                    val dp = DatagramPacket(buf, buf.size)
                    try {
                        sock6.receive(dp)
                    } catch (e: Exception) {
                        if (!_isIpv6Running.value || e is CancellationException || (e is SocketException && sock6.isClosed)) {
                            break
                        }
                        continue
                    }

                    rxCount.incrementAndGet()
                    val clientAddr = dp.address
                    val clientPort = dp.port
                    val queryData = dp.data.copyOfRange(dp.offset, dp.offset + dp.length)

                    workerExecutor.execute {
                        handleQuery(sock6, v6SendLock, queryData, clientAddr, clientPort)
                    }
                }
            } catch (_: Exception) {
                // Non-fatal if device disables IPv6 loopback
                readyV6Latch.countDown()
            } finally {
                _isIpv6Running.value = false
                readyV6Latch.countDown()
                runCatching { ipv6Socket?.close() }
                ipv6Socket = null
            }
        }

        runCatching { readyLatch.await(1500, TimeUnit.MILLISECONDS) }
        runCatching { readyV6Latch.await(500, TimeUnit.MILLISECONDS) }
    }

    fun stop() {
        _isRunning.value = false
        _isIpv6Running.value = false
        serverJob?.cancel()
        ipv6Job?.cancel()
        runCatching { serverSocket?.close() }
        runCatching { ipv6Socket?.close() }
        serverSocket = null
        ipv6Socket = null
    }

    private fun handleQuery(
        serverSock: DatagramSocket,
        sendLock: Any,
        queryData: ByteArray,
        clientAddr: java.net.InetAddress,
        clientPort: Int
    ) {
        try {
            val question = DnsPacketHandler.parseQuery(queryData, queryData.size)
            val responseBytes: ByteArray? = if (question != null) {
                val decision = RuleMatcher.matchDomainForDns(
                    domain = question.domain,
                    rules = activeRules,
                    allProxies = allProxies,
                    defaultActiveProxy = activeProxy
                )
                when (decision) {
                    RuleMatcher.DnsDecision.FAKE_IP_PROXY -> {
                        when (question.qtype) {
                            DnsPacketHandler.TYPE_A -> {
                                val fakeIp = FakeIpManager.getOrAllocate(question.domain)
                                fakeIpCount.incrementAndGet()
                                onLogCallback?.invoke(
                                    ConnectionLog(
                                        appName = "System DNS",
                                        packageName = "netd",
                                        destHost = question.domain,
                                        destPort = 53,
                                        actionApplied = "FAKE-IP ($fakeIp)",
                                        proxyNameUsed = "待代理远程解析",
                                        status = "DNS_FAKE_IP",
                                        protocol = "DNS",
                                        handshakeDetail = "Transparent Proxy DNS | Fake-IP $fakeIp assigned (no local DNS leak)"
                                    )
                                )
                                DnsPacketHandler.buildFakeIpAResponse(queryData, question, fakeIp)
                            }
                            DnsPacketHandler.TYPE_AAAA, DnsPacketHandler.TYPE_HTTPS -> {
                                DnsPacketHandler.buildEmptyNoErrorResponse(queryData, question)
                            }
                            else -> {
                                DnsPacketHandler.buildEmptyNoErrorResponse(queryData, question)
                            }
                        }
                    }
                    RuleMatcher.DnsDecision.REJECT -> {
                        onLogCallback?.invoke(
                            ConnectionLog(
                                appName = "System DNS",
                                packageName = "netd",
                                destHost = question.domain,
                                destPort = 53,
                                actionApplied = "REJECT (NXDOMAIN)",
                                proxyNameUsed = "拦截",
                                status = "BLOCKED",
                                protocol = "DNS",
                                handshakeDetail = "Transparent Proxy DNS | Blocked by domain REJECT rule"
                            )
                        )
                        DnsPacketHandler.buildNxDomainResponse(queryData, question)
                    }
                    RuleMatcher.DnsDecision.REAL_DNS -> {
                        val fwd = DnsPacketHandler.forwardQuerySmart(
                            context = appContext,
                            queryBytes = queryData,
                            queryLen = queryData.size,
                            timeoutMs = 1100
                        )
                        val resp = fwd.response
                        if (resp != null) {
                            directOkCount.incrementAndGet()
                            fwd.upstreamUsed?.let { lastUpstream = it }
                            DnsPacketHandler.snoopResponse(resp, resp.size, question.domain)
                            if (directDnsLogCount.incrementAndGet() <= 5) {
                                onLogCallback?.invoke(
                                    ConnectionLog(
                                        appName = "System DNS",
                                        packageName = "netd",
                                        destHost = question.domain,
                                        destPort = 53,
                                        actionApplied = "DNS_DIRECT_OK",
                                        proxyNameUsed = "直连DNS",
                                        status = "CONNECTED",
                                        protocol = "DNS",
                                        handshakeDetail = "Direct DNS OK (${resp.size}B) from ${clientAddr.hostAddress}:$clientPort via ${fwd.upstreamUsed ?: fwd.attempted.firstOrNull()}"
                                    )
                                )
                            }
                            resp
                        } else {
                            directTimeoutCount.incrementAndGet()
                            val tried = fwd.attempted.joinToString()
                            onLogCallback?.invoke(
                                ConnectionLog(
                                    appName = "System DNS",
                                    packageName = "netd",
                                    destHost = question.domain,
                                    destPort = 53,
                                    actionApplied = "DIRECT_DNS_TIMEOUT",
                                    proxyNameUsed = "直连DNS",
                                    status = "FAILED_HANDSHAKE",
                                    protocol = "DNS",
                                    handshakeDetail = "Upstream DNS timeout: $tried",
                                    detailError = "All upstream DNS servers timed out (replied SERVFAIL)"
                                )
                            )
                            DnsPacketHandler.buildServFailResponse(queryData, question)
                        }
                    }
                }
            } else {
                DnsPacketHandler.forwardQuerySmart(
                    context = appContext,
                    queryBytes = queryData,
                    queryLen = queryData.size,
                    timeoutMs = 1100
                ).response
            }

            if (responseBytes != null && !serverSock.isClosed) {
                val outPacket = DatagramPacket(responseBytes, responseBytes.size, clientAddr, clientPort)
                synchronized(sendLock) {
                    serverSock.send(outPacket)
                }
                txCount.incrementAndGet()
            }
        } catch (e: Exception) {
            errorCount.incrementAndGet()
            lastErrorMsg = "${e.javaClass.simpleName}:${e.message?.take(60)}"
            onLogCallback?.invoke(
                ConnectionLog(
                    appName = "System DNS",
                    packageName = "netd",
                    destHost = "${clientAddr.hostAddress}:$clientPort",
                    destPort = clientPort,
                    actionApplied = "DNS_ERROR",
                    proxyNameUsed = null,
                    status = "FAILED_HANDSHAKE",
                    protocol = "DNS",
                    handshakeDetail = "handleQuery error (${e.javaClass.simpleName})",
                    detailError = e.localizedMessage ?: e.message ?: e.javaClass.simpleName
                )
            )
        }
    }
}
