package com.yangyx.proxy.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress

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

    // Reliable fallback DNS servers (mix of domestic & global so direct DNS works reliably anywhere)
    val FALLBACK_DNS_SERVERS = listOf("223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8")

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
     * Queries the device's real underlying (non-VPN) IPv4 DNS servers from ConnectivityManager.
     */
    fun getPhysicalDnsServers(context: Context?): List<String> {
        val result = LinkedHashSet<String>()
        if (context != null) {
            runCatching {
                val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                if (cm != null) {
                    @Suppress("DEPRECATION")
                    for (network in cm.allNetworks) {
                        val caps = cm.getNetworkCapabilities(network) ?: continue
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                        val lp = cm.getLinkProperties(network) ?: continue
                        for (dns in lp.dnsServers) {
                            if (dns is Inet4Address) {
                                val host = dns.hostAddress
                                if (!host.isNullOrBlank() && host != "127.0.0.1" && host != "0.0.0.0" && !FakeIpManager.isFakeIp(host)) {
                                    result.add(host)
                                }
                            }
                        }
                    }
                }
            }
        }
        result.addAll(FALLBACK_DNS_SERVERS)
        return result.toList()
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
        val candidates = if (upstreamServers.isEmpty()) FALLBACK_DNS_SERVERS else upstreamServers
        val recvBuf = ByteArray(4096)

        for (serverIp in candidates.take(3)) {
            val clean = serverIp.trim()
            if (clean.isEmpty() || FakeIpManager.isFakeIp(clean) || clean == "127.0.0.1" || clean == "0.0.0.0") {
                continue
            }
            var ds: DatagramSocket? = null
            try {
                ds = DatagramSocket()
                protectSocket?.invoke(ds)
                ds.soTimeout = timeoutMs

                val addrBytes = ipv4ToBytes(clean)
                val targetAddr = if (addrBytes != null) {
                    InetAddress.getByAddress(addrBytes)
                } else {
                    InetAddress.getByName(clean)
                }

                val sendDp = DatagramPacket(queryBytes, queryLen, targetAddr, 53)
                ds.send(sendDp)

                val recvDp = DatagramPacket(recvBuf, recvBuf.size)
                ds.receive(recvDp)
                if (recvDp.length > 0) {
                    return recvBuf.copyOfRange(0, recvDp.length)
                }
            } catch (_: Exception) {
                // Try next upstream DNS server
            } finally {
                runCatching { ds?.close() }
            }
        }
        return null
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
