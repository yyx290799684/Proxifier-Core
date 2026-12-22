package com.yangyx.proxy.data.repository

import android.content.Context
import android.content.Intent
import com.yangyx.proxy.data.db.AppDatabase
import com.yangyx.proxy.data.model.ConnectionLog
import com.yangyx.proxy.data.model.EngineMode
import com.yangyx.proxy.data.model.PoolSnapshot
import com.yangyx.proxy.data.model.ProxyRule
import com.yangyx.proxy.data.model.ProxyServer
import com.yangyx.proxy.data.model.ProxyType
import com.yangyx.proxy.data.model.RuleAction
import com.yangyx.proxy.engine.KernelSuManager
import com.yangyx.proxy.engine.LocalDnsProxyServer
import com.yangyx.proxy.engine.LocalTransparentProxyServer
import com.yangyx.proxy.engine.RootShellManager
import com.yangyx.proxy.engine.Socks5Tester
import com.yangyx.proxy.engine.VpnProxyService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class ProxyRepository(private val context: Context) {

    private val db = AppDatabase.getInstance(context)
    val proxyDao = db.proxyDao()
    val ruleDao = db.proxyRuleDao()
    val logDao = db.connectionLogDao()

    val allProxies: Flow<List<ProxyServer>> = proxyDao.getAllProxies()
    val allRules: Flow<List<ProxyRule>> = ruleDao.getAllRules()
    val activeProxy: Flow<ProxyServer?> = proxyDao.getActiveProxy()
    val recentLogs: Flow<List<ConnectionLog>> = logDao.getRecentLogs(150)

    private val repositoryScope = CoroutineScope(Dispatchers.IO)

    private val prefs = context.getSharedPreferences("proxifier_prefs", Context.MODE_PRIVATE)

    private val _engineMode = MutableStateFlow(
        runCatching {
            EngineMode.valueOf(prefs.getString("engine_mode", EngineMode.VPN_SERVICE.name) ?: EngineMode.VPN_SERVICE.name)
        }.getOrDefault(EngineMode.VPN_SERVICE)
    )
    val engineMode: StateFlow<EngineMode> = _engineMode

    private val _isBootAutoStart = MutableStateFlow(
        prefs.getBoolean("boot_auto_start", true)
    )
    val isBootAutoStart: StateFlow<Boolean> = _isBootAutoStart

    private val _showHexInLogs = MutableStateFlow(
        prefs.getBoolean("show_hex_in_logs", false)
    )
    val showHexInLogs: StateFlow<Boolean> = _showHexInLogs

    fun setShowHexInLogs(show: Boolean) {
        _showHexInLogs.value = show
        prefs.edit().putBoolean("show_hex_in_logs", show).apply()
    }

    private val _isKernelSuRunning = MutableStateFlow(false)
    val isKernelSuRunning: StateFlow<Boolean> = LocalTransparentProxyServer.isRunning

    private val _lastEngineError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = combine(
        VpnProxyService.lastError,
        LocalTransparentProxyServer.lastError,
        _lastEngineError,
        _engineMode
    ) { vpnErr, ksuErr, engineErr, mode ->
        if (mode == EngineMode.VPN_SERVICE) vpnErr else (ksuErr ?: engineErr)
    }.stateIn(repositoryScope, SharingStarted.Eagerly, null)

    fun clearLastError() {
        VpnProxyService.clearLastError()
        LocalTransparentProxyServer.clearLastError()
        _lastEngineError.value = null
    }

    val isEngineRunning: StateFlow<Boolean> = combine(
        VpnProxyService.isRunning,
        LocalTransparentProxyServer.isRunning,
        _engineMode
    ) { vpnRunning, transparentRunning, mode ->
        if (mode == EngineMode.VPN_SERVICE) vpnRunning else transparentRunning
    }.stateIn(repositoryScope, SharingStarted.Eagerly, false)

    fun isProxyRunning(): Boolean {
        return when (_engineMode.value) {
            EngineMode.VPN_SERVICE -> VpnProxyService.isRunning.value
            EngineMode.KERNELSU_TRANSPARENT -> LocalTransparentProxyServer.isRunning.value
        }
    }

    val bytesUpSec: StateFlow<Long> = combine(
        VpnProxyService.bytesUpSec,
        LocalTransparentProxyServer.bytesUpSec,
        _engineMode
    ) { vpnUp, ksuUp, mode -> if (mode == EngineMode.VPN_SERVICE) vpnUp else ksuUp }
        .stateIn(repositoryScope, SharingStarted.Eagerly, 0L)

    val bytesDownSec: StateFlow<Long> = combine(
        VpnProxyService.bytesDownSec,
        LocalTransparentProxyServer.bytesDownSec,
        _engineMode
    ) { vpnDown, ksuDown, mode -> if (mode == EngineMode.VPN_SERVICE) vpnDown else ksuDown }
        .stateIn(repositoryScope, SharingStarted.Eagerly, 0L)

    val totalBytesUp: StateFlow<Long> = combine(
        VpnProxyService.totalBytesUp,
        LocalTransparentProxyServer.totalBytesUp,
        _engineMode
    ) { vpnUp, ksuUp, mode -> if (mode == EngineMode.VPN_SERVICE) vpnUp else ksuUp }
        .stateIn(repositoryScope, SharingStarted.Eagerly, 0L)

    val totalBytesDown: StateFlow<Long> = combine(
        VpnProxyService.totalBytesDown,
        LocalTransparentProxyServer.totalBytesDown,
        _engineMode
    ) { vpnDown, ksuDown, mode -> if (mode == EngineMode.VPN_SERVICE) vpnDown else ksuDown }
        .stateIn(repositoryScope, SharingStarted.Eagerly, 0L)

    private val _isRootAvailable = MutableStateFlow(false)
    val isRootAvailable: StateFlow<Boolean> = _isRootAvailable

    private val _isKernelSuAvailable = MutableStateFlow(false)
    val isKernelSuAvailable: StateFlow<Boolean> = _isKernelSuAvailable

    private val _rootShellLog = MutableStateFlow("")
    val rootShellLog: StateFlow<String> = _rootShellLog

    private val _currentPoolSnapshot = MutableStateFlow(PoolSnapshot())
    val currentPoolSnapshot: StateFlow<PoolSnapshot> = _currentPoolSnapshot

    private val _poolHistory = MutableStateFlow<List<PoolSnapshot>>(emptyList())
    val poolHistory: StateFlow<List<PoolSnapshot>> = _poolHistory

    fun samplePoolStats(): PoolSnapshot {
        val tcp = LocalTransparentProxyServer.getTcpPoolMetrics()
        val dns = LocalDnsProxyServer.getDnsPoolMetrics()
        val snap = PoolSnapshot(
            timestampMs = System.currentTimeMillis(),
            tcpActiveSockets = tcp.activeSockets,
            tcpActiveRelays = tcp.activeRelays,
            tcpActiveThreads = tcp.activeThreads,
            tcpPoolSize = tcp.poolSize,
            tcpMaxThreads = tcp.maxThreads,
            dnsActiveThreads = dns.activeThreads,
            dnsPoolSize = dns.poolSize,
            dnsMaxThreads = dns.maxThreads,
            dnsQueueSize = dns.queueSize,
            dnsQueueCapacity = dns.queueCapacity
        )
        _currentPoolSnapshot.value = snap
        val current = _poolHistory.value
        val updated = if (current.size >= 30) current.drop(current.size - 29) + snap else current + snap
        _poolHistory.value = updated
        return snap
    }

    suspend fun checkSystemRoot() = withContext(Dispatchers.IO) {
        val root = RootShellManager.checkRootAccess()
        val ksu = RootShellManager.checkKernelSu()
        _isRootAvailable.value = root
        _isKernelSuAvailable.value = ksu

        if (root || ksu) {
            _rootShellLog.value = "Root access verified: ${if (ksu) "KernelSU Detected" else "Standard Root (su) Detected"}"
            // Only flush leftover iptables rules if LocalTransparentProxyServer is genuinely NOT running
            if (!LocalTransparentProxyServer.isRunning.value && _engineMode.value == EngineMode.KERNELSU_TRANSPARENT) {
                KernelSuManager.flushRules()
            }
        } else {
            _rootShellLog.value = "No root access detected. Running in standard VpnService mode."
        }
    }

    suspend fun initializeDefaultData() = withContext(Dispatchers.IO) {
        // App starts with clean empty state: no pre-configured proxies or rules
    }

    fun setEngineMode(mode: EngineMode) {
        _engineMode.value = mode
        prefs.edit().putString("engine_mode", mode.name).apply()
    }

    fun setBootAutoStart(enabled: Boolean) {
        _isBootAutoStart.value = enabled
        prefs.edit().putBoolean("boot_auto_start", enabled).apply()
    }

    suspend fun setActiveProxy(id: Long) = withContext(Dispatchers.IO) {
        proxyDao.setActiveProxy(id)
    }

    suspend fun testProxyLatency(proxy: ProxyServer) = withContext(Dispatchers.IO) {
        val latency = Socks5Tester.testLatency(proxy)
        proxyDao.updateLatency(proxy.id, latency)
        latency
    }

    suspend fun testAllProxiesLatency(): Pair<Int, Int> = withContext(Dispatchers.IO) {
        val list = allProxies.first()
        var successCount = 0
        var timeoutCount = 0
        for (item in list) {
            val latency = Socks5Tester.testLatency(item)
            proxyDao.updateLatency(item.id, latency)
            if (latency > 0) successCount++ else timeoutCount++
        }
        Pair(successCount, timeoutCount)
    }

    suspend fun moveRuleUp(rule: ProxyRule) = withContext(Dispatchers.IO) {
        val list = allRules.first().sortedBy { it.priority }.toMutableList()
        val index = list.indexOfFirst { it.id == rule.id }
        if (index > 0) {
            val item = list.removeAt(index)
            list.add(index - 1, item)
            list.forEachIndexed { i, r ->
                ruleDao.updateRule(r.copy(priority = i + 1))
            }
        }
    }

    suspend fun moveRuleDown(rule: ProxyRule) = withContext(Dispatchers.IO) {
        val list = allRules.first().sortedBy { it.priority }.toMutableList()
        val index = list.indexOfFirst { it.id == rule.id }
        if (index >= 0 && index < list.size - 1) {
            val item = list.removeAt(index)
            list.add(index + 1, item)
            list.forEachIndexed { i, r ->
                ruleDao.updateRule(r.copy(priority = i + 1))
            }
        }
    }

    suspend fun syncRunningConfig() = withContext(Dispatchers.IO) {
        val activeP = proxyDao.getActiveProxySync()
        val allP = proxyDao.getAllProxiesSync()
        val rules = ruleDao.getEnabledRulesSync()
        if (LocalTransparentProxyServer.isRunning.value) {
            LocalTransparentProxyServer.updateConfig(activeP, allP, rules)
        }
    }

    suspend fun applyRootRules() = withContext(Dispatchers.IO) {
        _lastEngineError.value = null
        val activeP = proxyDao.getActiveProxySync()
        val allP = proxyDao.getAllProxiesSync()
        val rules = ruleDao.getEnabledRulesSync()

        try {
            val intent = Intent(context, com.yangyx.proxy.service.KernelSuBootService::class.java).apply {
                putExtra(com.yangyx.proxy.service.KernelSuBootService.EXTRA_SKIP_INITIAL_APPLY, true)
            }
            androidx.core.content.ContextCompat.startForegroundService(context, intent)
        } catch (e: Exception) {
            e.printStackTrace()
        }

        LocalTransparentProxyServer.start(
            context = context,
            port = LocalTransparentProxyServer.DEFAULT_TCP_PORT,
            proxy = activeP,
            proxies = allP,
            rules = rules,
            onLog = { log ->
                repositoryScope.launch {
                    logDao.insertLog(log)
                }
            }
        )

        if (!LocalTransparentProxyServer.isRunning.value) {
            val err = LocalTransparentProxyServer.lastError.value ?: "本地透明代理端口监听未就绪，已取消挂载 iptables 规则以防断网。"
            _lastEngineError.value = err
            _rootShellLog.value = "Aborted applyRules: $err"
            return@withContext com.yangyx.proxy.engine.ShellResult(exitCode = -3, output = "", error = err)
        }

        val result = KernelSuManager.applyRules(
            context = context,
            server = activeP,
            rules = rules,
            localListenPort = LocalTransparentProxyServer.DEFAULT_TCP_PORT,
            allProxies = allP
        )
        _isKernelSuRunning.value = (result.exitCode == 0)
        _rootShellLog.value = "Exit Code ${result.exitCode}\nSTDOUT:\n${result.output}\nSTDERR:\n${result.error}"

        if (result.exitCode != 0) {
            val errDetail = result.error.ifEmpty { result.output }
            _lastEngineError.value = "Root/KernelSU iptables规则应用失败 (Exit Code ${result.exitCode}): $errDetail"
            LocalTransparentProxyServer.stop()
        } else {
            _lastEngineError.value = null
        }
        result
    }

    suspend fun forceResetAll() = withContext(Dispatchers.IO) {
        clearLastError()
        VpnProxyService.stop(context)
        try {
            val intent = Intent(context, com.yangyx.proxy.service.KernelSuBootService::class.java)
            context.stopService(intent)
        } catch (e: Exception) {
            e.printStackTrace()
        }
        LocalTransparentProxyServer.stop()
        _isKernelSuRunning.value = false
        try {
            KernelSuManager.flushRules()
        } catch (e: Exception) {
            e.printStackTrace()
        }
        com.yangyx.proxy.service.ProxyTileService.requestTileUpdate(context)
    }

    suspend fun flushRootRules() = withContext(Dispatchers.IO) {
        try {
            val intent = Intent(context, com.yangyx.proxy.service.KernelSuBootService::class.java)
            context.stopService(intent)
        } catch (e: Exception) {
            e.printStackTrace()
        }
        LocalTransparentProxyServer.stop()
        val result = KernelSuManager.flushRules()
        _isKernelSuRunning.value = false
        _rootShellLog.value = "Flushed Root Rules.\nSTDOUT: ${result.output}\nSTDERR: ${result.error}"
        result
    }

    suspend fun refreshRootDiagnostics() = withContext(Dispatchers.IO) {
        val result = KernelSuManager.collectDiagnostics(
            localListenPort = LocalTransparentProxyServer.DEFAULT_TCP_PORT,
            localDnsPort = LocalDnsProxyServer.DEFAULT_PORT
        )
        val poolStats = "[APP_POOLS] ${LocalTransparentProxyServer.runtimeStats()} | ${LocalDnsProxyServer.runtimeStats()}"
        val dnsStats = "[APP_DNS_STATS] ${LocalDnsProxyServer.dnsDiagStats()}"
        _rootShellLog.value = "Exit Code ${result.exitCode}\n$poolStats\n$dnsStats\nSTDOUT:\n${result.output}\nSTDERR:\n${result.error}"
        result
    }

    suspend fun toggleProxyEngine(enable: Boolean) = withContext(Dispatchers.IO) {
        clearLastError()
        if (enable) {
            when (_engineMode.value) {
                EngineMode.VPN_SERVICE -> {
                    LocalTransparentProxyServer.stop()
                    if (_isRootAvailable.value) {
                        KernelSuManager.flushRules()
                    }
                    _isKernelSuRunning.value = false
                    VpnProxyService.start(context)
                }
                EngineMode.KERNELSU_TRANSPARENT -> {
                    VpnProxyService.stop(context)
                    applyRootRules()
                }
            }
        } else {
            VpnProxyService.stop(context)
            try {
                val intent = Intent(context, com.yangyx.proxy.service.KernelSuBootService::class.java)
                context.stopService(intent)
            } catch (e: Exception) {
                e.printStackTrace()
            }
            LocalTransparentProxyServer.stop()
            _isKernelSuRunning.value = false
            try {
                KernelSuManager.flushRules()
            } catch (e: Exception) {
                e.printStackTrace()
            }
        }
        com.yangyx.proxy.service.ProxyTileService.requestTileUpdate(context)
    }
}
