package com.yangyx.proxy.engine

import com.yangyx.proxy.data.model.ProxyRule
import com.yangyx.proxy.data.model.ProxyServer
import com.yangyx.proxy.data.model.RuleAction
import com.yangyx.proxy.data.model.cleanHost
import java.net.InetAddress

/**
 * Shared rule matching engine used consistently by VPN mode, Root transparent proxy mode,
 * and both DNS proxies.
 */
object RuleMatcher {

    data class MatchResult(
        val action: RuleAction,
        val ruleName: String,
        val targetProxy: ProxyServer?
    )

    enum class DnsDecision {
        FAKE_IP_PROXY,
        REJECT,
        REAL_DNS
    }

    fun normalizeDomain(raw: String): String {
        var d = raw.trim().lowercase()
        if (d.isEmpty()) return ""
        if (d.startsWith("http://")) d = d.substring(7)
        else if (d.startsWith("https://")) d = d.substring(8)
        else if (d.startsWith("socks5://")) d = d.substring(9)
        else if (d.startsWith("socks://")) d = d.substring(8)

        // Remove path or query if user pasted a URL
        val slashIdx = d.indexOf('/')
        if (slashIdx >= 0) d = d.substring(0, slashIdx)
        val queryIdx = d.indexOf('?')
        if (queryIdx >= 0) d = d.substring(0, queryIdx)

        // Remove trailing port (only for non-IPv6 hostnames)
        if (!d.startsWith("[") && d.count { it == ':' } == 1) {
            d = d.substringBefore(':')
        }

        // Strip trailing dot (FQDN form like "example.com.")
        while (d.endsWith(".")) {
            d = d.substring(0, d.length - 1)
        }
        return d.trim()
    }

    fun isIpLiteral(value: String): Boolean {
        val v = value.trim().removePrefix("[").removeSuffix("]")
        if (v.isEmpty()) return false
        if (ipTo4Int(v) != null) return true
        return v.contains(":") && v.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
    }

    fun isDomainMatch(host: String, pattern: String): Boolean {
        val h = normalizeDomain(host)
        val rawP = pattern.trim().lowercase()
        if (h.isEmpty() || rawP.isEmpty()) return false
        if (isIpLiteral(h)) return false

        if (rawP == "*" || rawP == ".*" || rawP == "all") return true

        val p = normalizeDomain(rawP)
        if (p.isEmpty()) return false
        if (h == p) return true

        if (p.startsWith("*.")) {
            val base = p.substring(2).trimStart('.')
            if (base.isEmpty()) return true
            return h == base || h.endsWith(".$base")
        }

        if (p.startsWith(".")) {
            val base = p.substring(1).trimStart('.')
            if (base.isEmpty()) return true
            return h == base || h.endsWith(".$base")
        }

        // Plain domain (e.g. "google.com") matches exact and subdomains ("www.google.com")
        if (!p.contains("*")) {
            return h == p || h.endsWith(".$p")
        }

        // Safe wildcard pattern (e.g. "*google*", "api.*.example.com")
        val regexStr = p.split("*")
            .joinToString(".*") { Regex.escape(it) }
        return runCatching { h.matches(Regex("^$regexStr$")) }.getOrDefault(false)
    }

    fun matchPort(destPort: Int, targetPorts: List<String>): Boolean {
        if (targetPorts.isEmpty()) return true
        return targetPorts.any { raw ->
            val pStr = raw.trim()
            if (pStr.isEmpty()) return@any false
            if (pStr == "*") return@any true
            if (pStr.contains("-")) {
                val range = pStr.split("-")
                val start = range.getOrNull(0)?.trim()?.toIntOrNull() ?: 0
                val end = range.getOrNull(1)?.trim()?.toIntOrNull() ?: 65535
                destPort in start..end
            } else {
                pStr.toIntOrNull() == destPort
            }
        }
    }

    fun matchCidrOrIp(ipStr: String, patternStr: String): Boolean {
        val cleanPattern = patternStr.trim().removePrefix("[").removeSuffix("]").lowercase()
        val cleanIp = ipStr.trim().removePrefix("[").removeSuffix("]").lowercase()
        if (cleanPattern.isEmpty() || cleanIp.isEmpty()) return false
        if (cleanPattern == "*" || cleanPattern == "0.0.0.0/0" || cleanPattern == "::/0") return true

        if (cleanPattern.contains("/")) {
            val parts = cleanPattern.split("/")
            val baseIp = parts[0].trim().removePrefix("[").removeSuffix("]")
            val prefixLen = parts.getOrNull(1)?.trim()?.toIntOrNull() ?: return false

            if (cleanIp.contains(".") && baseIp.contains(".")) {
                val ipInt = ipTo4Int(cleanIp)
                val baseInt = ipTo4Int(baseIp)
                if (ipInt != null && baseInt != null) {
                    if (prefixLen <= 0) return true
                    val clamped = prefixLen.coerceAtMost(32)
                    val mask = if (clamped == 32) -1 else (-1 shl (32 - clamped))
                    return (ipInt and mask) == (baseInt and mask)
                }
            } else if (cleanIp.contains(":") && baseIp.contains(":")) {
                return matchIpv6Cidr(cleanIp, baseIp, prefixLen)
            }
        } else {
            if (cleanIp == cleanPattern) return true
            if (cleanIp.contains(".") && cleanPattern.contains(".")) {
                val ipInt = ipTo4Int(cleanIp)
                val baseInt = ipTo4Int(cleanPattern)
                if (ipInt != null && baseInt != null) return ipInt == baseInt
            } else if (cleanIp.contains(":") && cleanPattern.contains(":")) {
                return matchIpv6Cidr(cleanIp, cleanPattern, 128)
            }
        }
        return false
    }

    private fun matchIpv6Cidr(ipStr: String, baseIpStr: String, prefixLen: Int): Boolean {
        return runCatching {
            val ipBytes = InetAddress.getByName(ipStr).address
            val baseBytes = InetAddress.getByName(baseIpStr).address
            if (ipBytes.size != 16 || baseBytes.size != 16) return false
            val fullBytes = (prefixLen / 8).coerceIn(0, 16)
            for (i in 0 until fullBytes) {
                if (ipBytes[i] != baseBytes[i]) return false
            }
            val remBits = prefixLen % 8
            if (remBits > 0 && fullBytes < 16) {
                val mask = (0xFF shl (8 - remBits)) and 0xFF
                if ((ipBytes[fullBytes].toInt() and mask) != (baseBytes[fullBytes].toInt() and mask)) {
                    return false
                }
            }
            true
        }.getOrDefault(false)
    }

    fun ipTo4Int(ip: String): Int? {
        val parts = ip.split(".")
        if (parts.size != 4) return null
        var result = 0
        for (i in 0..3) {
            val b = parts[i].trim().toIntOrNull() ?: return null
            if (b !in 0..255) return null
            result = (result shl 8) or b
        }
        return result
    }

    /**
     * Evaluates ordered rules for a TCP/IP connection.
     *
     * Note: [destDomain] should be the domain from Fake-IP mapping, SNI/HTTP Host, or DNS snoop cache.
     * [destIp] is the numeric IP address (may be a Fake-IP like 198.18.x.y).
     */
    fun matchRule(
        destDomain: String?,
        destIp: String,
        destPort: Int,
        appPackages: List<String>,
        rules: List<ProxyRule>,
        allProxies: List<ProxyServer>,
        defaultActiveProxy: ProxyServer?,
        fallbackAction: RuleAction = RuleAction.DIRECT
    ): MatchResult {
        val normalizedDomain = destDomain?.let { normalizeDomain(it) }?.takeIf { it.isNotEmpty() && !isIpLiteral(it) }
        val sortedRules = rules.filter { it.isEnabled }.sortedBy { it.priority }

        for (rule in sortedRules) {
            val hasDomains = rule.targetDomains.any { it.isNotBlank() }
            val hasIps = rule.targetIps.any { it.isNotBlank() }
            val hasPorts = rule.targetPorts.any { it.isNotBlank() }
            val hasPackages = rule.targetPackages.any { it.isNotBlank() }

            val portOk = !hasPorts || matchPort(destPort, rule.targetPorts)
            if (!portOk) continue

            val matchedDomain = hasDomains && normalizedDomain != null && rule.targetDomains.any { domain ->
                val d = domain.trim()
                d.isNotBlank() && isDomainMatch(normalizedDomain, d)
            }

            val matchedIp = hasIps && destIp.isNotBlank() && rule.targetIps.any { ip ->
                val i = ip.trim()
                i.isNotBlank() && matchCidrOrIp(destIp, i)
            }

            val matchedPackage = hasPackages && appPackages.isNotEmpty() && appPackages.any { pkg ->
                rule.targetPackages.contains(pkg)
            }

            val targetMatch = if (hasDomains || hasIps || hasPackages) {
                matchedDomain || matchedIp || matchedPackage
            } else {
                // Catch-all (or port-only) rule
                true
            }

            if (targetMatch) {
                val targetProxy = resolveProxyForRule(rule, allProxies, defaultActiveProxy)
                if (rule.action == RuleAction.PROXY && rule.ignoreIfProxyDown) {
                    val isExplicitlyDown = targetProxy == null ||
                        targetProxy.cleanHost.isBlank() ||
                        targetProxy.port <= 0 ||
                        (targetProxy.latencyMs != null && targetProxy.latencyMs < 0)
                    if (isExplicitlyDown) {
                        continue // Proxy explicitly failed / missing, bypass rule
                    }
                }
                return MatchResult(rule.action, rule.name, targetProxy)
            }
        }

        val fallbackProxy = if (fallbackAction == RuleAction.PROXY) defaultActiveProxy else null
        val fallbackName = if (fallbackAction == RuleAction.PROXY) "默认代理 (Default Proxy)" else "默认直连 (DIRECT)"
        return MatchResult(fallbackAction, fallbackName, fallbackProxy)
    }

    /**
     * Decides how a DNS query for [domain] should be handled.
     *
     * Rules are evaluated in priority order:
     *  - Configured proxy server hostnames ALWAYS bypass Fake-IP (use REAL_DNS) to prevent loops.
     *  - The first enabled rule whose `targetDomains` explicitly matches [domain] wins:
     *      - PROXY  -> FAKE_IP_PROXY (if a usable proxy exists)
     *      - REJECT -> REJECT (returns NXDOMAIN)
     *      - DIRECT -> REAL_DNS
     *  - If no domain rule matches, returns REAL_DNS so non-domain traffic isn't polluted with Fake-IPs.
     */
    fun matchDomainForDns(
        domain: String,
        rules: List<ProxyRule>,
        allProxies: List<ProxyServer>,
        defaultActiveProxy: ProxyServer?
    ): DnsDecision {
        val normalized = normalizeDomain(domain)
        if (normalized.isEmpty() || isIpLiteral(normalized)) {
            return DnsDecision.REAL_DNS
        }

        // Never return a Fake-IP for our own proxy server hostnames (would cause self-resolution loop)
        val proxyHosts = buildSet {
            defaultActiveProxy?.cleanHost?.let { add(normalizeDomain(it)) }
            for (p in allProxies) {
                add(normalizeDomain(p.cleanHost))
            }
        }
        if (proxyHosts.contains(normalized)) {
            return DnsDecision.REAL_DNS
        }

        val sortedRules = rules.filter { it.isEnabled }.sortedBy { it.priority }
        for (rule in sortedRules) {
            val nonBlankDomains = rule.targetDomains.filter { it.isNotBlank() }
            if (nonBlankDomains.isEmpty()) continue

            // If this rule is a catch-all wildcard domain ("*" / "all") AND also has package/IP filters,
            // don't hijack every domain on the phone with Fake-IP unless it's strictly a domain rule.
            val matched = nonBlankDomains.any { pattern -> isDomainMatch(normalized, pattern) }
            if (!matched) continue

            return when (rule.action) {
                RuleAction.DIRECT -> DnsDecision.REAL_DNS
                RuleAction.REJECT -> DnsDecision.REJECT
                RuleAction.PROXY -> {
                    val targetProxy = resolveProxyForRule(rule, allProxies, defaultActiveProxy)
                    val isExplicitlyDown = targetProxy == null ||
                        targetProxy.cleanHost.isBlank() ||
                        targetProxy.port <= 0 ||
                        (rule.ignoreIfProxyDown && targetProxy.latencyMs != null && targetProxy.latencyMs < 0)
                    if (isExplicitlyDown) {
                        if (rule.ignoreIfProxyDown) continue else DnsDecision.REAL_DNS
                    } else {
                        DnsDecision.FAKE_IP_PROXY
                    }
                }
            }
        }

        return DnsDecision.REAL_DNS
    }

    fun resolveProxyForRule(
        rule: ProxyRule,
        allProxies: List<ProxyServer>,
        defaultActiveProxy: ProxyServer?
    ): ProxyServer? {
        if (rule.action != RuleAction.PROXY) return null
        if (rule.targetProxyId != null) {
            allProxies.find { it.id == rule.targetProxyId }?.let { return it }
        }
        return defaultActiveProxy
    }
}
