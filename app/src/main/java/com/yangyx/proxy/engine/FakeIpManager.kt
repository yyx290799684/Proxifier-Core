package com.yangyx.proxy.engine

import java.util.Collections
import java.util.LinkedHashMap
import java.util.concurrent.ConcurrentHashMap

/**
 * Thread-safe Fake-IP allocator (RFC 2544: 198.18.0.0/15).
 *
 * Reserves 198.18.0.1 for the virtual VPN DNS server and allocates
 * 198.18.0.2 .. 198.19.255.254 to domains matched by PROXY rules so that:
 *  1. Matching domains never leak to local DNS (works even for blocked/intranet domains).
 *  2. Connecting to the Fake-IP always hits the VPN/iptables rule and maps back to the exact domain.
 *  3. The original domain name is passed to SOCKS5 (ATYP=0x03) / HTTP CONNECT for remote resolution.
 *
 * Also keeps a bounded reverse DNS snoop cache (realIp -> domain) from non-proxied DNS responses
 * so logs and fallback rules know hostnames for real IP connections too.
 */
object FakeIpManager {

    const val VIRTUAL_DNS_IP = "198.18.0.1"
    const val FAKE_IP_CIDR = "198.18.0.0/15"

    // 198.18.0.2 .. 198.19.255.254
    private const val RANGE_START = 0xC6120002L // 198.18.0.2
    private const val RANGE_END = 0xC613FFFEL   // 198.19.255.254
    private const val MAX_SNOOP_ENTRIES = 4096

    private val lock = Any()
    private var nextIpLong = RANGE_START

    private val domainToIp = ConcurrentHashMap<String, String>()
    private val ipToDomain = ConcurrentHashMap<String, String>()

    // Real IP -> most recently resolved domain (for DNS snooping & accurate logging)
    private val realIpToDomain: MutableMap<String, String> = Collections.synchronizedMap(
        object : LinkedHashMap<String, String>(256, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, String>?): Boolean {
                return size > MAX_SNOOP_ENTRIES
            }
        }
    )

    fun isFakeIp(ip: String?): Boolean {
        if (ip.isNullOrBlank()) return false
        val parts = ip.split(".")
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        return a == 198 && (b == 18 || b == 19)
    }

    fun getOrAllocate(domain: String): String {
        val normalized = RuleMatcher.normalizeDomain(domain)
        if (normalized.isEmpty()) return VIRTUAL_DNS_IP

        domainToIp[normalized]?.let { return it }

        synchronized(lock) {
            domainToIp[normalized]?.let { return it }

            val ipStr = longToIpv4(nextIpLong)
            nextIpLong++
            if (nextIpLong > RANGE_END) {
                nextIpLong = RANGE_START
            }

            // If we wrapped around and are reusing an old IP, remove its previous domain mapping
            ipToDomain.put(ipStr, normalized)?.let { oldDomain ->
                if (oldDomain != normalized && domainToIp[oldDomain] == ipStr) {
                    domainToIp.remove(oldDomain)
                }
            }
            domainToIp[normalized] = ipStr
            return ipStr
        }
    }

    /**
     * Returns the exact domain for a Fake-IP, or null if not mapped.
     */
    fun getDomain(ip: String?): String? {
        if (ip.isNullOrBlank()) return null
        return ipToDomain[ip.trim()]
    }

    /**
     * Records a real IP -> domain mapping learned from a real upstream DNS response.
     */
    fun recordRealDnsMapping(realIp: String, domain: String) {
        val ip = realIp.trim()
        val normalized = RuleMatcher.normalizeDomain(domain)
        if (ip.isEmpty() || normalized.isEmpty() || isFakeIp(ip)) return
        realIpToDomain[ip] = normalized
    }

    /**
     * Returns the domain associated with a Fake-IP first, then falls back to the real DNS snoop cache.
     */
    fun resolveDomainForIp(ip: String?): String? {
        if (ip.isNullOrBlank()) return null
        val trimmed = ip.trim()
        return ipToDomain[trimmed] ?: realIpToDomain[trimmed]
    }

    /**
     * Returns the domain associated with a real IP from the DNS snoop cache only.
     */
    fun getSnoopedDomain(ip: String?): String? {
        if (ip.isNullOrBlank()) return null
        return realIpToDomain[ip.trim()]
    }

    private fun longToIpv4(value: Long): String {
        val a = (value ushr 24) and 0xFF
        val b = (value ushr 16) and 0xFF
        val c = (value ushr 8) and 0xFF
        val d = value and 0xFF
        return "$a.$b.$c.$d"
    }
}
