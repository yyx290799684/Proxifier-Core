package com.yangyx.proxy.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.SocketTimeoutException

/**
 * DNS packet parser, Fake-IP / NXDOMAIN / Empty-NOERROR response synthesizer,
 * DNS response answer snooper, and upstream DNS resolver with guaranteed socket cleanup.
 */
object DnsPacketHandler {

    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    const val TYPE_HTTPS = 65
    const val CLASS_IN = 1

    private const val FAKE_IP_TTL_SECONDS = 15

    // Reliable fallback DNS servers (domestic first for low RTT, then global)
    val FALLBACK_DNS_SERVERS = listOf("223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8")

    data class PhysicalDnsConfig(
        val ipv4Servers: List<String>,
        val activeIpv6Servers: List<Inet6Address>,
        val fetchedAtMs: Long
    )

    data class ForwardResult(
        val response: ByteArray?,
        val upstreamUsed: String?,
        val attempted: List<String>
    )

    @Volatile
    private var cachedDnsConfig: PhysicalDnsConfig? = null
    private const val DNS_CFG_CACHE_TTL_MS = 2000L

    data class DnsQuestion(
        val transactionId: Int,
        val domain: String,
        val qtype: Int,
        val qclass: Int,
        val questionEndOffset: Int
    )

    fun parseQuery(data: ByteArray, length: Int = data.size): DnsQuestion? {
        if (length < 12) return null
        val txId = ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF)
        val flags = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        val isResponse = (flags and 0x8000) != 0
        if (isResponse) return null

        val qdCount = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val nameResult = readDnsName(data, 12, length) ?: return null
        val qEnd = nameResult.second + 4
        if (qEnd > length) return null

        val qtype = ((data[nameResult.second].toInt() and 0xFF) shl 8) or (data[nameResult.second + 1].toInt() and 0xFF)
        val qclass = ((data[nameResult.second + 2].toInt() and 0xFF) shl 8) or (data[nameResult.second + 3].toInt() and 0xFF)

        return DnsQuestion(
            transactionId = txId,
            domain = nameResult.first,
            qtype = qtype,
            qclass = qclass,
            questionEndOffset = qEnd
        )
    }

    /**
     * Builds a DNS A record response containing [fakeIp] with short TTL.
     */
    fun buildFakeIpAResponse(query: ByteArray, question: DnsQuestion, fakeIp: String): ByteArray? {
        val ipBytes = ipv4ToBytes(fakeIp) ?: return null
        val questionSectionLen = question.questionEndOffset - 12
        val totalLen = 12 + questionSectionLen + 16
        val resp = ByteArray(totalLen)

        // Header
        resp[0] = ((question.transactionId ushr 8) and 0xFF).toByte()
        resp[1] = (question.transactionId and 0xFF).toByte()
        resp[2] = 0x81.toByte() // QR=1, RD=1
        resp[3] = 0x80.toByte() // RA=1, RCODE=0 (NOERROR)
        resp[4] = 0x00; resp[5] = 0x01 // QDCOUNT = 1
        resp[6] = 0x00; resp[7] = 0x01 // ANCOUNT = 1
        resp[8] = 0x00; resp[9] = 0x00 // NSCOUNT = 0
        resp[10] = 0x00; resp[11] = 0x00 // ARCOUNT = 0

        // Copy Question
        System.arraycopy(query, 12, resp, 12, questionSectionLen)

        // Answer RR
        var pos = 12 + questionSectionLen
        resp[pos++] = 0xC0.toByte() // Name pointer -> offset 12
        resp[pos++] = 0x0C.toByte()
        resp[pos++] = 0x00; resp[pos++] = 0x01 // TYPE A
        resp[pos++] = 0x00; resp[pos++] = 0x01 // CLASS IN
        resp[pos++] = ((FAKE_IP_TTL_SECONDS ushr 24) and 0xFF).toByte()
        resp[pos++] = ((FAKE_IP_TTL_SECONDS ushr 16) and 0xFF).toByte()
        resp[pos++] = ((FAKE_IP_TTL_SECONDS ushr 8) and 0xFF).toByte()
        resp[pos++] = (FAKE_IP_TTL_SECONDS and 0xFF).toByte()
        resp[pos++] = 0x00; resp[pos++] = 0x04 // RDLENGTH = 4
        System.arraycopy(ipBytes, 0, resp, pos, 4)

        return resp
    }

    /**
     * Builds an empty NOERROR response (used for AAAA / HTTPS queries on Fake-IP domains
     * so clients immediately fall back to the Fake-IP A record instead of bypassing via IPv6/SVCB).
     */
    fun buildEmptyNoErrorResponse(query: ByteArray, question: DnsQuestion): ByteArray {
        return buildHeaderOnlyResponse(query, question, rcode = 0)
    }

    /**
     * Builds an NXDOMAIN response (used for REJECT domain rules).
     */
    fun buildNxDomainResponse(query: ByteArray, question: DnsQuestion): ByteArray {
        return buildHeaderOnlyResponse(query, question, rcode = 3)
    }

    /**
     * Builds a SERVFAIL response so clients/netd fail fast instead of stalling on full timeouts.
     */
    fun buildServFailResponse(query: ByteArray, question: DnsQuestion): ByteArray {
        return buildHeaderOnlyResponse(query, question, rcode = 2)
    }

    private fun buildHeaderOnlyResponse(query: ByteArray, question: DnsQuestion, rcode: Int): ByteArray {
        val questionSectionLen = question.questionEndOffset - 12
        val resp = ByteArray(12 + questionSectionLen)
        resp[0] = ((question.transactionId ushr 8) and 0xFF).toByte()
        resp[1] = (question.transactionId and 0xFF).toByte()
        resp[2] = 0x81.toByte() // QR=1, RD=1
        resp[3] = (0x80 or (rcode and 0x0F)).toByte() // RA=1, RCODE
        resp[4] = 0x00; resp[5] = 0x01 // QDCOUNT = 1
        resp[6] = 0x00; resp[7] = 0x00 // ANCOUNT = 0
        resp[8] = 0x00; resp[9] = 0x00 // NSCOUNT = 0
        resp[10] = 0x00; resp[11] = 0x00 // ARCOUNT = 0
        System.arraycopy(query, 12, resp, 12, questionSectionLen)
        return resp
    }

    /**
     * Parses A/AAAA answer records from a real DNS response and records realIp -> domain
     * mappings into [FakeIpManager] for logging and fallback rule matching.
     */
    fun snoopResponse(response: ByteArray, length: Int, fallbackDomain: String? = null) {
        if (length < 12) return
        val qdCount = ((response[4].toInt() and 0xFF) shl 8) or (response[5].toInt() and 0xFF)
        val anCount = ((response[6].toInt() and 0xFF) shl 8) or (response[7].toInt() and 0xFF)
        if (anCount <= 0) return

        var pos = 12
        var queryDomain = fallbackDomain ?: ""
        for (q in 0 until qdCount) {
            val nameRes = readDnsName(response, pos, length) ?: return
            if (q == 0 && queryDomain.isEmpty()) queryDomain = nameRes.first
            pos = nameRes.second + 4
            if (pos > length) return
        }

        if (queryDomain.isEmpty()) return

        for (a in 0 until anCount) {
            val nameRes = readDnsName(response, pos, length) ?: return
            pos = nameRes.second
            if (pos + 10 > length) return

            val type = ((response[pos].toInt() and 0xFF) shl 8) or (response[pos + 1].toInt() and 0xFF)
            val rdLen = ((response[pos + 8].toInt() and 0xFF) shl 8) or (response[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdLen > length) return

            if (type == TYPE_A && rdLen == 4) {
                val ip = "${response[pos].toInt() and 0xFF}.${response[pos + 1].toInt() and 0xFF}.${response[pos + 2].toInt() and 0xFF}.${response[pos + 3].toInt() and 0xFF}"
                FakeIpManager.recordRealDnsMapping(ip, queryDomain)
            } else if (type == TYPE_AAAA && rdLen == 16) {
                val addr = runCatching {
                    InetAddress.getByAddress(response.copyOfRange(pos, pos + 16)).hostAddress
                }.getOrNull()
                if (!addr.isNullOrBlank()) {
                    FakeIpManager.recordRealDnsMapping(addr, queryDomain)
                }
            }
            pos += rdLen
        }
    }

    /**
     * Reads a DNS domain name supporting label sequences and RFC 1035 compression pointers.
     * Returns Pair(domainName, offsetAfterNameInOriginalStream).
     */
    private fun readDnsName(data: ByteArray, startOffset: Int, length: Int): Pair<String, Int>? {
        val sb = StringBuilder()
        var pos = startOffset
        var endOffset = -1
        var jumped = false
        var jumps = 0

        while (pos < length) {
            val len = data[pos].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endOffset = pos + 1
                break
            } else if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= length) return null
                val ptr = ((len and 0x3F) shl 8) or (data[pos + 1].toInt() and 0xFF)
                if (!jumped) endOffset = pos + 2
                if (ptr >= length || ++jumps > 16) return null
                pos = ptr
                jumped = true
            } else {
                if (len > 63 || pos + 1 + len > length) return null
                if (sb.isNotEmpty()) sb.append('.')
                for (i in 0 until len) {
                    val ch = (data[pos + 1 + i].toInt() and 0xFF).toChar()
                    sb.append(ch)
                }
                pos += 1 + len
            }
        }

        if (endOffset < 0) return null
        return Pair(sb.toString().lowercase(), endOffset)
    }

    /**
     * Collects physical (non-VPN) DNS servers prioritizing the system's active default network
     * FIRST, then fast public resolvers, and secondary/background networks last.
     * Prevents unreachable cellular DNS (e.g. 221.12.x.x) from blocking Wi-Fi DNS resolution.
     */
    fun getPhysicalDnsConfig(context: Context?): PhysicalDnsConfig {
        val now = System.currentTimeMillis()
        val cached = cachedDnsConfig
        if (cached != null && now - cached.fetchedAtMs in 0..DNS_CFG_CACHE_TTL_MS) {
            return cached
        }

        val activeV4 = LinkedHashSet<String>()
        val secondaryV4 = LinkedHashSet<String>()
        val activeV6 = LinkedHashSet<Inet6Address>()

        if (context != null) {
            runCatching {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                if (cm != null) {
                    val activeNet = cm.activeNetwork
                    if (activeNet != null) {
                        val caps = cm.getNetworkCapabilities(activeNet)
                        if (caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                            val lp = cm.getLinkProperties(activeNet)
                            if (lp != null) {
                                for (dns in lp.dnsServers) {
                                    when (dns) {
                                        is Inet4Address -> {
                                            val host = dns.hostAddress
                                            if (!host.isNullOrBlank() && host != "127.0.0.1" && host != "0.0.0.0" && !FakeIpManager.isFakeIp(host)) {
                                                activeV4.add(host)
                                            }
                                        }
                                        is Inet6Address -> {
                                            if (!dns.isLoopbackAddress && !dns.isAnyLocalAddress) {
                                                activeV6.add(dns)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    @Suppress("DEPRECATION")
                    for (network in cm.allNetworks) {
                        if (network == activeNet) continue
                        val caps = cm.getNetworkCapabilities(network) ?: continue
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                        val lp = cm.getLinkProperties(network) ?: continue
                        for (dns in lp.dnsServers) {
                            if (dns is Inet4Address) {
                                val host = dns.hostAddress
                                if (!host.isNullOrBlank() && host != "127.0.0.1" && host != "0.0.0.0" && !FakeIpManager.isFakeIp(host)) {
                                    secondaryV4.add(host)
                                }
                            } else if (activeV6.isEmpty() && dns is Inet6Address && !dns.isLoopbackAddress && !dns.isAnyLocalAddress) {
                                activeV6.add(dns)
                            }
                        }
                    }
                }
            }
        }

        val orderedV4 = LinkedHashSet<String>()
        orderedV4.addAll(activeV4)
        orderedV4.addAll(FALLBACK_DNS_SERVERS)
        orderedV4.addAll(secondaryV4)

        val config = PhysicalDnsConfig(
            ipv4Servers = orderedV4.toList(),
            activeIpv6Servers = activeV6.toList(),
            fetchedAtMs = now
        )
        cachedDnsConfig = config
        return config
    }

    /**
     * Queries the device's real underlying (non-VPN) IPv4 DNS servers, active network first.
     */
    fun getPhysicalDnsServers(context: Context?): List<String> {
        return getPhysicalDnsConfig(context).ipv4Servers
    }

    /**
     * Smart upstream DNS forwarding using single-socket staggered hedging across IPv4 upstreams
     * (active network primary first, then public resolvers like 223.5.5.5 / 119.29.29.29),
     * falling back to the active network's IPv6 DNS (e.g. fe80::1%wlan0 or 2408:8888::8)
     * when IPv4 upstreams all fail.
     */
    fun forwardQuerySmart(
        context: Context?,
        queryBytes: ByteArray,
        queryLen: Int,
        timeoutMs: Int = 1100,
        protectSocket: ((DatagramSocket) -> Boolean)? = null
    ): ForwardResult {
        val cfg = getPhysicalDnsConfig(context)
        val v4Result = forwardQueryHedged(
            queryBytes = queryBytes,
            queryLen = queryLen,
            upstreamServers = cfg.ipv4Servers,
            totalTimeoutMs = timeoutMs,
            protectSocket = protectSocket
        )
        if (v4Result.response != null) return v4Result

        val attempted = v4Result.attempted.toMutableList()
        if (cfg.activeIpv6Servers.isNotEmpty()) {
            val recvBuf = ByteArray(4096)
            val expectedTxId0 = if (queryLen >= 2) queryBytes[0] else 0
            val expectedTxId1 = if (queryLen >= 2) queryBytes[1] else 0
            for (v6Addr in cfg.activeIpv6Servers.take(2)) {
                val label = v6Addr.hostAddress ?: v6Addr.toString()
                attempted.add(label)
                var ds: DatagramSocket? = null
                try {
                    ds = DatagramSocket()
                    protectSocket?.invoke(ds)
                    ds.soTimeout = 450
                    ds.send(DatagramPacket(queryBytes, queryLen, v6Addr, 53))
                    val recvDp = DatagramPacket(recvBuf, recvBuf.size)
                    ds.receive(recvDp)
                    if (recvDp.length >= 12 &&
                        (queryLen < 2 || (recvBuf[0] == expectedTxId0 && recvBuf[1] == expectedTxId1)) &&
                        (recvBuf[2].toInt() and 0x80) != 0
                    ) {
                        return ForwardResult(recvBuf.copyOfRange(0, recvDp.length), label, attempted)
                    }
                } catch (_: Exception) {
                    // Try next IPv6 DNS server
                } finally {
                    runCatching { ds?.close() }
                }
            }
        }
        return ForwardResult(null, null, attempted)
    }

    /**
     * Forwards a raw UDP DNS query using a single DatagramSocket with staggered hedging:
     * Wave 0 (0ms)   -> candidates[0] (active network primary DNS)
     * Wave 1 (180ms) -> candidates[1..2] (fast fallback DNS like 223.5.5.5 / 119.29.29.29)
     * Wave 2 (450ms) -> candidates[3..4] (global fallback DNS like 1.1.1.1 / 8.8.8.8)
     * Returns immediately on the first valid matching DNS response.
     */
    private fun forwardQueryHedged(
        queryBytes: ByteArray,
        queryLen: Int,
        upstreamServers: List<String>,
        totalTimeoutMs: Int = 1100,
        protectSocket: ((DatagramSocket) -> Boolean)? = null
    ): ForwardResult {
        val cleanTargets = ArrayList<Pair<String, InetAddress>>(5)
        val sourceList = if (upstreamServers.isEmpty()) FALLBACK_DNS_SERVERS else upstreamServers
        for (raw in sourceList) {
            if (cleanTargets.size >= 5) break
            val clean = raw.trim()
            if (clean.isEmpty() || FakeIpManager.isFakeIp(clean) || clean == "127.0.0.1" || clean == "0.0.0.0") {
                continue
            }
            val addrBytes = ipv4ToBytes(clean) ?: continue
            val addr = runCatching { InetAddress.getByAddress(addrBytes) }.getOrNull() ?: continue
            cleanTargets.add(clean to addr)
        }
        if (cleanTargets.isEmpty()) return ForwardResult(null, null, emptyList())

        val attempted = ArrayList<String>(cleanTargets.size)
        val recvBuf = ByteArray(4096)
        val expectedTxId0 = if (queryLen >= 2) queryBytes[0] else 0
        val expectedTxId1 = if (queryLen >= 2) queryBytes[1] else 0
        val startNs = System.nanoTime()
        val deadlineMs = totalTimeoutMs.coerceAtLeast(300).toLong()

        var ds: DatagramSocket? = null
        try {
            ds = DatagramSocket()
            protectSocket?.invoke(ds)

            var nextIdx = 0
            fun sendNextWave(count: Int) {
                var sent = 0
                while (sent < count && nextIdx < cleanTargets.size) {
                    val (label, addr) = cleanTargets[nextIdx++]
                    attempted.add(label)
                    runCatching {
                        ds.send(DatagramPacket(queryBytes, queryLen, addr, 53))
                    }
                    sent++
                }
            }

            // Wave 0: primary DNS immediately
            sendNextWave(1)
            var waveStage = 1

            while (true) {
                val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                val remainingMs = deadlineMs - elapsedMs
                if (remainingMs <= 0L) break

                val nextWaveAtMs = when {
                    waveStage == 1 && nextIdx < cleanTargets.size -> 180L
                    waveStage == 2 && nextIdx < cleanTargets.size -> 450L
                    else -> deadlineMs
                }
                val waitMs = (nextWaveAtMs - elapsedMs).coerceIn(20L, remainingMs).toInt()
                ds.soTimeout = waitMs

                try {
                    val recvDp = DatagramPacket(recvBuf, recvBuf.size)
                    ds.receive(recvDp)
                    if (recvDp.length >= 12 &&
                        (queryLen < 2 || (recvBuf[0] == expectedTxId0 && recvBuf[1] == expectedTxId1)) &&
                        (recvBuf[2].toInt() and 0x80) != 0
                    ) {
                        val responder = recvDp.address?.hostAddress
                        return ForwardResult(recvBuf.copyOfRange(0, recvDp.length), responder, attempted)
                    }
                } catch (_: SocketTimeoutException) {
                    val afterElapsed = (System.nanoTime() - startNs) / 1_000_000L
                    if (waveStage == 1 && afterElapsed >= 170L && nextIdx < cleanTargets.size) {
                        sendNextWave(2)
                        waveStage = 2
                    } else if (waveStage == 2 && afterElapsed >= 440L && nextIdx < cleanTargets.size) {
                        sendNextWave(2)
                        waveStage = 3
                    } else if (nextIdx >= cleanTargets.size && afterElapsed >= deadlineMs) {
                        break
                    }
                }
            }
        } catch (_: Exception) {
            // Fall through to null response
        } finally {
            runCatching { ds?.close() }
        }
        return ForwardResult(null, null, attempted)
    }

    /**
     * Forwards a raw UDP DNS query to upstream DNS servers with guaranteed socket cleanup.
     */
    fun forwardQuery(
        queryBytes: ByteArray,
        queryLen: Int,
        upstreamServers: List<String>,
        timeoutMs: Int = 2000,
        protectSocket: ((DatagramSocket) -> Boolean)? = null
    ): ByteArray? {
        return forwardQueryHedged(
            queryBytes = queryBytes,
            queryLen = queryLen,
            upstreamServers = upstreamServers,
            totalTimeoutMs = timeoutMs,
            protectSocket = protectSocket
        ).response
    }

    /**
     * Resolves a domain to a real IPv4 address using upstream DNS (bypasses Fake-IP).
     * Used when a Fake-IP destination hits a higher-priority DIRECT rule (e.g. per-app bypass).
     */
    fun resolveDomainToIpv4(
        domain: String,
        upstreamServers: List<String>,
        protectSocket: ((DatagramSocket) -> Boolean)? = null
    ): String? {
        val clean = RuleMatcher.normalizeDomain(domain)
        if (clean.isEmpty()) return null
        if (ipv4ToBytes(clean) != null) return clean

        val labels = clean.split(".").filter { it.isNotEmpty() }
        if (labels.isEmpty()) return null

        val queryOut = java.io.ByteArrayOutputStream()
        val txId = (Math.random() * 65535).toInt()
        queryOut.write((txId ushr 8) and 0xFF)
        queryOut.write(txId and 0xFF)
        queryOut.write(byteArrayOf(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in labels) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            if (bytes.size > 63) return null
            queryOut.write(bytes.size)
            queryOut.write(bytes)
        }
        queryOut.write(0x00)
        queryOut.write(byteArrayOf(0x00, 0x01, 0x00, 0x01)) // TYPE A, CLASS IN

        val queryBytes = queryOut.toByteArray()
        val resp = forwardQuery(queryBytes, queryBytes.size, upstreamServers, 2500, protectSocket) ?: return null
        return extractFirstARecord(resp, resp.size)
    }

    private fun extractFirstARecord(response: ByteArray, length: Int): String? {
        if (length < 12) return null
        val qdCount = ((response[4].toInt() and 0xFF) shl 8) or (response[5].toInt() and 0xFF)
        val anCount = ((response[6].toInt() and 0xFF) shl 8) or (response[7].toInt() and 0xFF)
        var pos = 12
        for (q in 0 until qdCount) {
            val nameRes = readDnsName(response, pos, length) ?: return null
            pos = nameRes.second + 4
            if (pos > length) return null
        }
        for (a in 0 until anCount) {
            val nameRes = readDnsName(response, pos, length) ?: return null
            pos = nameRes.second
            if (pos + 10 > length) return null
            val type = ((response[pos].toInt() and 0xFF) shl 8) or (response[pos + 1].toInt() and 0xFF)
            val rdLen = ((response[pos + 8].toInt() and 0xFF) shl 8) or (response[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdLen > length) return null
            if (type == TYPE_A && rdLen == 4) {
                return "${response[pos].toInt() and 0xFF}.${response[pos + 1].toInt() and 0xFF}.${response[pos + 2].toInt() and 0xFF}.${response[pos + 3].toInt() and 0xFF}"
            }
            pos += rdLen
        }
        return null
    }

    fun ipv4ToBytes(ip: String): ByteArray? {
        val parts = ip.trim().split(".")
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0..3) {
            val v = parts[i].toIntOrNull() ?: return null
            if (v !in 0..255) return null
            out[i] = v.toByte()
        }
        return out
    }

    fun calculateIpChecksum(buffer: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i < offset + length - 1) {
            val word = ((buffer[i].toInt() and 0xFF) shl 8) or (buffer[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (length % 2 != 0) {
            sum += (buffer[offset + length - 1].toInt() and 0xFF) shl 8
        }
        while (sum ushr 16 > 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv().toInt() and 0xFFFF
    }
}
