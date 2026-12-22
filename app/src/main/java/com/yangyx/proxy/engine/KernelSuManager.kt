package com.yangyx.proxy.engine

import android.content.Context
import android.media.MediaScannerConnection
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Environment
import com.yangyx.proxy.data.model.ProxyRule
import com.yangyx.proxy.data.model.ProxyServer
import com.yangyx.proxy.data.model.RuleAction
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.Inet4Address
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

object KernelSuManager {

    /**
     * Applies iptables transparent proxy rules on root and syncs dynamic rules script to system storage.
     */
    suspend fun applyRules(
        context: Context,
        server: ProxyServer?,
        rules: List<ProxyRule>,
        localListenPort: Int = LocalTransparentProxyServer.DEFAULT_TCP_PORT,
        allProxies: List<ProxyServer> = emptyList(),
        localDnsPort: Int = LocalDnsProxyServer.DEFAULT_PORT
    ): ShellResult = withContext(Dispatchers.IO) {
        val script = buildIptablesScript(
            context = context,
            server = server,
            rules = rules,
            localListenPort = localListenPort,
            allProxies = allProxies,
            localDnsPort = localDnsPort
        )

        // Write script to local cache file first
        val localScriptFile = File(context.cacheDir, "rules.sh")
        runCatching {
            localScriptFile.writeText(script, Charsets.UTF_8)
        }

        val syncAndExecScript = """
            mkdir -p /data/adb/proxifier >/dev/null 2>&1 || true
            if cp "${localScriptFile.absolutePath}" /data/adb/proxifier/rules.sh 2>/dev/null; then
                chmod 755 /data/adb/proxifier/rules.sh >/dev/null 2>&1 || true
                sh /data/adb/proxifier/rules.sh
            else
                echo "WARN: Copy to /data/adb/proxifier/rules.sh failed, executing cache script directly" >&2
                sh "${localScriptFile.absolutePath}"
            fi
        """.trimIndent()

        RootShellManager.execute(syncAndExecScript, timeoutSeconds = 25L)
    }

    /**
     * Flushes and cleans up Proxifier iptables chains across all available iptables backends.
     */
    suspend fun flushRules(): ShellResult = withContext(Dispatchers.IO) {
        val cleanScript = """
            for IPT in iptables iptables-nft iptables-legacy; do
                command -v "${'$'}IPT" >/dev/null 2>&1 || continue
                while "${'$'}IPT" -w 5 -t nat -D OUTPUT -j PROXIFIER_OUT 2>/dev/null || "${'$'}IPT" -t nat -D OUTPUT -j PROXIFIER_OUT 2>/dev/null; do :; done
                while "${'$'}IPT" -w 5 -t nat -D PREROUTING -j PROXIFIER_OUT 2>/dev/null || "${'$'}IPT" -t nat -D PREROUTING -j PROXIFIER_OUT 2>/dev/null; do :; done
                "${'$'}IPT" -t nat -F PROXIFIER_OUT >/dev/null 2>&1 || true
                "${'$'}IPT" -t nat -X PROXIFIER_OUT >/dev/null 2>&1 || true

                while "${'$'}IPT" -w 5 -t nat -D POSTROUTING -j PROXIFIER_POST 2>/dev/null || "${'$'}IPT" -t nat -D POSTROUTING -j PROXIFIER_POST 2>/dev/null; do :; done
                "${'$'}IPT" -t nat -F PROXIFIER_POST >/dev/null 2>&1 || true
                "${'$'}IPT" -t nat -X PROXIFIER_POST >/dev/null 2>&1 || true

                while "${'$'}IPT" -w 5 -t filter -D OUTPUT -j PROXIFIER_FLT 2>/dev/null || "${'$'}IPT" -t filter -D OUTPUT -j PROXIFIER_FLT 2>/dev/null; do :; done
                "${'$'}IPT" -t filter -F PROXIFIER_FLT >/dev/null 2>&1 || true
                "${'$'}IPT" -t filter -X PROXIFIER_FLT >/dev/null 2>&1 || true

                while "${'$'}IPT" -w 5 -t filter -D INPUT -j PROXIFIER_IN 2>/dev/null || "${'$'}IPT" -t filter -D INPUT -j PROXIFIER_IN 2>/dev/null; do :; done
                "${'$'}IPT" -t filter -F PROXIFIER_IN >/dev/null 2>&1 || true
                "${'$'}IPT" -t filter -X PROXIFIER_IN >/dev/null 2>&1 || true
            done

            for IP6T in ip6tables ip6tables-nft ip6tables-legacy; do
                command -v "${'$'}IP6T" >/dev/null 2>&1 || continue
                while "${'$'}IP6T" -w 5 -t nat -D OUTPUT -j PROXIFIER_OUT 2>/dev/null || "${'$'}IP6T" -t nat -D OUTPUT -j PROXIFIER_OUT 2>/dev/null; do :; done
                while "${'$'}IP6T" -w 5 -t nat -D PREROUTING -j PROXIFIER_OUT 2>/dev/null || "${'$'}IP6T" -t nat -D PREROUTING -j PROXIFIER_OUT 2>/dev/null; do :; done
                "${'$'}IP6T" -t nat -F PROXIFIER_OUT >/dev/null 2>&1 || true
                "${'$'}IP6T" -t nat -X PROXIFIER_OUT >/dev/null 2>&1 || true

                while "${'$'}IP6T" -w 5 -t nat -D OUTPUT -j PROXIFIER_OUT6 2>/dev/null || "${'$'}IP6T" -t nat -D OUTPUT -j PROXIFIER_OUT6 2>/dev/null; do :; done
                "${'$'}IP6T" -t nat -F PROXIFIER_OUT6 >/dev/null 2>&1 || true
                "${'$'}IP6T" -t nat -X PROXIFIER_OUT6 >/dev/null 2>&1 || true

                while "${'$'}IP6T" -w 5 -t nat -D POSTROUTING -j PROXIFIER_POST6 2>/dev/null || "${'$'}IP6T" -t nat -D POSTROUTING -j PROXIFIER_POST6 2>/dev/null; do :; done
                "${'$'}IP6T" -t nat -F PROXIFIER_POST6 >/dev/null 2>&1 || true
                "${'$'}IP6T" -t nat -X PROXIFIER_POST6 >/dev/null 2>&1 || true

                while "${'$'}IP6T" -w 5 -t filter -D INPUT -j PROXIFIER_IN6 2>/dev/null || "${'$'}IP6T" -t filter -D INPUT -j PROXIFIER_IN6 2>/dev/null; do :; done
                "${'$'}IP6T" -t filter -F PROXIFIER_IN6 >/dev/null 2>&1 || true
                "${'$'}IP6T" -t filter -X PROXIFIER_IN6 >/dev/null 2>&1 || true

                while "${'$'}IP6T" -w 5 -t filter -D OUTPUT -j PROXIFIER_FLT6 2>/dev/null || "${'$'}IP6T" -t filter -D OUTPUT -j PROXIFIER_FLT6 2>/dev/null; do :; done
                "${'$'}IP6T" -t filter -F PROXIFIER_FLT6 >/dev/null 2>&1 || true
                "${'$'}IP6T" -t filter -X PROXIFIER_FLT6 >/dev/null 2>&1 || true
            done

            ndc resolver flushdefaultif >/dev/null 2>&1 || true

            mkdir -p /data/adb/proxifier >/dev/null 2>&1 || true
            cat << 'EOF' > /data/adb/proxifier/rules.sh
#!/system/bin/sh
for IPT in iptables iptables-nft iptables-legacy; do
    command -v "${'$'}IPT" >/dev/null 2>&1 || continue
    while "${'$'}IPT" -t nat -D OUTPUT -j PROXIFIER_OUT 2>/dev/null; do :; done
    while "${'$'}IPT" -t nat -D PREROUTING -j PROXIFIER_OUT 2>/dev/null; do :; done
    "${'$'}IPT" -t nat -F PROXIFIER_OUT >/dev/null 2>&1 || true
    "${'$'}IPT" -t nat -X PROXIFIER_OUT >/dev/null 2>&1 || true
    while "${'$'}IPT" -t nat -D POSTROUTING -j PROXIFIER_POST 2>/dev/null; do :; done
    "${'$'}IPT" -t nat -F PROXIFIER_POST >/dev/null 2>&1 || true
    "${'$'}IPT" -t nat -X PROXIFIER_POST >/dev/null 2>&1 || true
    while "${'$'}IPT" -t filter -D OUTPUT -j PROXIFIER_FLT 2>/dev/null; do :; done
    "${'$'}IPT" -t filter -F PROXIFIER_FLT >/dev/null 2>&1 || true
    "${'$'}IPT" -t filter -X PROXIFIER_FLT >/dev/null 2>&1 || true
    while "${'$'}IPT" -t filter -D INPUT -j PROXIFIER_IN 2>/dev/null; do :; done
    "${'$'}IPT" -t filter -F PROXIFIER_IN >/dev/null 2>&1 || true
    "${'$'}IPT" -t filter -X PROXIFIER_IN >/dev/null 2>&1 || true
done
for IP6T in ip6tables ip6tables-nft ip6tables-legacy; do
    command -v "${'$'}IP6T" >/dev/null 2>&1 || continue
    while "${'$'}IP6T" -t nat -D OUTPUT -j PROXIFIER_OUT6 2>/dev/null; do :; done
    "${'$'}IP6T" -t nat -F PROXIFIER_OUT6 >/dev/null 2>&1 || true
    "${'$'}IP6T" -t nat -X PROXIFIER_OUT6 >/dev/null 2>&1 || true
    while "${'$'}IP6T" -t nat -D POSTROUTING -j PROXIFIER_POST6 2>/dev/null; do :; done
    "${'$'}IP6T" -t nat -F PROXIFIER_POST6 >/dev/null 2>&1 || true
    "${'$'}IP6T" -t nat -X PROXIFIER_POST6 >/dev/null 2>&1 || true
    while "${'$'}IP6T" -t filter -D INPUT -j PROXIFIER_IN6 2>/dev/null; do :; done
    "${'$'}IP6T" -t filter -F PROXIFIER_IN6 >/dev/null 2>&1 || true
    "${'$'}IP6T" -t filter -X PROXIFIER_IN6 >/dev/null 2>&1 || true
    while "${'$'}IP6T" -t filter -D OUTPUT -j PROXIFIER_FLT6 2>/dev/null; do :; done
    "${'$'}IP6T" -t filter -F PROXIFIER_FLT6 >/dev/null 2>&1 || true
    "${'$'}IP6T" -t filter -X PROXIFIER_FLT6 >/dev/null 2>&1 || true
done
EOF
            chmod 755 /data/adb/proxifier/rules.sh >/dev/null 2>&1 || true

            echo "Proxifier rules flushed successfully"
        """.trimIndent()
        RootShellManager.execute(cleanScript, timeoutSeconds = 20L)
    }

    private val SAFE_IFACE_REGEX = Regex("^[a-zA-Z0-9._-]+$")

    /**
     * Returns active non-VPN network interface names (e.g. wlan0) that have at least one IPv4 DNS server.
     * Used only when ip6tables NAT is unavailable so we can force netd to fall back to IPv4 DNS
     * without breaking IPv6-DNS-only mobile data networks.
     */
    private fun getIpv4DnsInterfaces(context: Context): List<String> {
        val result = LinkedHashSet<String>()
        runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return@runCatching
            @Suppress("DEPRECATION")
            for (network in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                val lp = cm.getLinkProperties(network) ?: continue
                val iface = lp.interfaceName?.trim() ?: continue
                if (!SAFE_IFACE_REGEX.matches(iface)) continue
                if (lp.dnsServers.any { it is Inet4Address }) {
                    result.add(iface)
                }
            }
        }
        return result.toList()
    }

    /**
     * Generates bash script for iptables transparent proxy routing.
     */
    fun buildIptablesScript(
        context: Context,
        server: ProxyServer?,
        rules: List<ProxyRule>,
        localListenPort: Int = LocalTransparentProxyServer.DEFAULT_TCP_PORT,
        allProxies: List<ProxyServer> = emptyList(),
        localDnsPort: Int = LocalDnsProxyServer.DEFAULT_PORT,
        localDns6Port: Int = LocalDnsProxyServer.DEFAULT_IPV6_PORT
    ): String {
        val pm = context.packageManager
        val tcpPortHex = String.format("%04X", localListenPort)
        val dnsPortHex = String.format("%04X", localDnsPort)
        val dns6PortHex = String.format("%04X", localDns6Port)
        val sb = StringBuilder()

        sb.appendLine("#!/system/bin/sh")
        sb.appendLine("# Proxifier Core - KernelSU / Root Transparent Proxy Rules")
        sb.appendLine("FAIL_COUNT=0")
        sb.appendLine()
        sb.appendLine("# Auto-detect a working iptables binary with nat table support")
        sb.appendLine("IPT=\"\"")
        sb.appendLine("for cand in iptables /system/bin/iptables iptables-nft iptables-legacy; do")
        sb.appendLine("    if command -v \"\$cand\" >/dev/null 2>&1 || [ -x \"\$cand\" ]; then")
        sb.appendLine("        if \"\$cand\" -t nat -L OUTPUT >/dev/null 2>&1; then")
        sb.appendLine("            IPT=\"\$cand\"")
        sb.appendLine("            break")
        sb.appendLine("        fi")
        sb.appendLine("    fi")
        sb.appendLine("done")
        sb.appendLine("if [ -z \"\$IPT\" ]; then")
        sb.appendLine("    echo \"ERROR: No working iptables binary with nat table support found!\" >&2")
        sb.appendLine("    echo \"Kernel: \$(uname -r 2>/dev/null)\" >&2")
        sb.appendLine("    exit 11")
        sb.appendLine("fi")
        sb.appendLine()
        sb.appendLine("IPT_W=\"\"")
        sb.appendLine("if \"\$IPT\" -w 5 -t nat -L OUTPUT >/dev/null 2>&1; then")
        sb.appendLine("    IPT_W=\"-w 5\"")
        sb.appendLine("elif \"\$IPT\" -w -t nat -L OUTPUT >/dev/null 2>&1; then")
        sb.appendLine("    IPT_W=\"-w\"")
        sb.appendLine("fi")
        sb.appendLine()
        sb.appendLine("IP6T=\"\"")
        sb.appendLine("for cand in ip6tables /system/bin/ip6tables ip6tables-nft ip6tables-legacy; do")
        sb.appendLine("    if command -v \"\$cand\" >/dev/null 2>&1 || [ -x \"\$cand\" ]; then")
        sb.appendLine("        if \"\$cand\" -t filter -L OUTPUT >/dev/null 2>&1; then")
        sb.appendLine("            IP6T=\"\$cand\"")
        sb.appendLine("            break")
        sb.appendLine("        fi")
        sb.appendLine("    fi")
        sb.appendLine("done")
        sb.appendLine("IP6T_NAT=\"\"")
        sb.appendLine("for cand in ip6tables /system/bin/ip6tables ip6tables-nft ip6tables-legacy; do")
        sb.appendLine("    if command -v \"\$cand\" >/dev/null 2>&1 || [ -x \"\$cand\" ]; then")
        sb.appendLine("        if \"\$cand\" -t nat -L OUTPUT >/dev/null 2>&1; then")
        sb.appendLine("            IP6T_NAT=\"\$cand\"")
        sb.appendLine("            break")
        sb.appendLine("        fi")
        sb.appendLine("    fi")
        sb.appendLine("done")
        sb.appendLine("IPT6_W=\"\"")
        sb.appendLine("if [ -n \"\$IP6T_NAT\" ]; then")
        sb.appendLine("    if \"\$IP6T_NAT\" -w 5 -t nat -L OUTPUT >/dev/null 2>&1; then")
        sb.appendLine("        IPT6_W=\"-w 5\"")
        sb.appendLine("    elif \"\$IP6T_NAT\" -w -t nat -L OUTPUT >/dev/null 2>&1; then")
        sb.appendLine("        IPT6_W=\"-w\"")
        sb.appendLine("    fi")
        sb.appendLine("fi")
        sb.appendLine()
        sb.appendLine("echo \"[ENV] kernel=\$(uname -r 2>/dev/null) ipt=\$IPT (\$(\$IPT --version 2>/dev/null | head -n 1)) lock=\$IPT_W ip6t=\${IP6T:-none} ip6t_nat=\${IP6T_NAT:-none}\"")
        sb.appendLine()
        sb.appendLine("# Clean previous Proxifier chains")
        sb.appendLine("while \"\$IPT\" \$IPT_W -t nat -D OUTPUT -j PROXIFIER_OUT 2>/dev/null; do :; done")
        sb.appendLine("while \"\$IPT\" \$IPT_W -t nat -D PREROUTING -j PROXIFIER_OUT 2>/dev/null; do :; done")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -N PROXIFIER_OUT >/dev/null 2>&1 || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -F PROXIFIER_OUT || { echo \"ERROR: Failed to flush PROXIFIER_OUT\" >&2; FAIL_COUNT=\$((FAIL_COUNT + 1)); }")
        sb.appendLine("while \"\$IPT\" \$IPT_W -t nat -D POSTROUTING -j PROXIFIER_POST 2>/dev/null; do :; done")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -N PROXIFIER_POST >/dev/null 2>&1 || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -F PROXIFIER_POST >/dev/null 2>&1 || true")
        sb.appendLine("while \"\$IPT\" \$IPT_W -t filter -D OUTPUT -j PROXIFIER_FLT 2>/dev/null; do :; done")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -N PROXIFIER_FLT >/dev/null 2>&1 || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -F PROXIFIER_FLT >/dev/null 2>&1 || true")
        sb.appendLine("while \"\$IPT\" \$IPT_W -t filter -D INPUT -j PROXIFIER_IN 2>/dev/null; do :; done")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -N PROXIFIER_IN >/dev/null 2>&1 || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -F PROXIFIER_IN >/dev/null 2>&1 || true")
        sb.appendLine("if [ -n \"\$IP6T_NAT\" ]; then")
        sb.appendLine("    while \"\$IP6T_NAT\" \$IPT6_W -t nat -D OUTPUT -j PROXIFIER_OUT 2>/dev/null; do :; done")
        sb.appendLine("    while \"\$IP6T_NAT\" \$IPT6_W -t nat -D PREROUTING -j PROXIFIER_OUT 2>/dev/null; do :; done")
        sb.appendLine("    \"\$IP6T_NAT\" \$IPT6_W -t nat -F PROXIFIER_OUT >/dev/null 2>&1 || true")
        sb.appendLine("    \"\$IP6T_NAT\" \$IPT6_W -t nat -X PROXIFIER_OUT >/dev/null 2>&1 || true")
        sb.appendLine("    while \"\$IP6T_NAT\" \$IPT6_W -t nat -D OUTPUT -j PROXIFIER_OUT6 2>/dev/null; do :; done")
        sb.appendLine("    \"\$IP6T_NAT\" \$IPT6_W -t nat -N PROXIFIER_OUT6 >/dev/null 2>&1 || true")
        sb.appendLine("    \"\$IP6T_NAT\" \$IPT6_W -t nat -F PROXIFIER_OUT6 >/dev/null 2>&1 || true")
        sb.appendLine("    while \"\$IP6T_NAT\" \$IPT6_W -t nat -D POSTROUTING -j PROXIFIER_POST6 2>/dev/null; do :; done")
        sb.appendLine("    \"\$IP6T_NAT\" \$IPT6_W -t nat -N PROXIFIER_POST6 >/dev/null 2>&1 || true")
        sb.appendLine("    \"\$IP6T_NAT\" \$IPT6_W -t nat -F PROXIFIER_POST6 >/dev/null 2>&1 || true")
        sb.appendLine("fi")
        sb.appendLine("if [ -n \"\$IP6T\" ]; then")
        sb.appendLine("    while \"\$IP6T\" \$IPT_W -t filter -D INPUT -j PROXIFIER_IN6 2>/dev/null; do :; done")
        sb.appendLine("    \"\$IP6T\" \$IPT_W -t filter -N PROXIFIER_IN6 >/dev/null 2>&1 || true")
        sb.appendLine("    \"\$IP6T\" \$IPT_W -t filter -F PROXIFIER_IN6 >/dev/null 2>&1 || true")
        sb.appendLine("    while \"\$IP6T\" \$IPT_W -t filter -D OUTPUT -j PROXIFIER_FLT6 2>/dev/null; do :; done")
        sb.appendLine("    \"\$IP6T\" \$IPT_W -t filter -N PROXIFIER_FLT6 >/dev/null 2>&1 || true")
        sb.appendLine("    \"\$IP6T\" \$IPT_W -t filter -F PROXIFIER_FLT6 >/dev/null 2>&1 || true")
        sb.appendLine("fi")
        sb.appendLine()
        sb.appendLine("# Enable localnet routing & relax loopback rp_filter for redirected packets")
        sb.appendLine("sysctl -w net.ipv4.conf.all.route_localnet=1 >/dev/null 2>&1 || echo 1 > /proc/sys/net/ipv4/conf/all/route_localnet 2>/dev/null || true")
        sb.appendLine("sysctl -w net.ipv4.conf.lo.route_localnet=1 >/dev/null 2>&1 || echo 1 > /proc/sys/net/ipv4/conf/lo/route_localnet 2>/dev/null || true")
        sb.appendLine("sysctl -w net.ipv4.conf.lo.rp_filter=0 >/dev/null 2>&1 || echo 0 > /proc/sys/net/ipv4/conf/lo/rp_filter 2>/dev/null || true")
        sb.appendLine()
        sb.appendLine("supolicy --live 'allow untrusted_app proc_net file { read open getattr }' >/dev/null 2>&1 || true")
        sb.appendLine("supolicy --live 'allow untrusted_app proc_net dir { read open search getattr }' >/dev/null 2>&1 || true")
        sb.appendLine("supolicy --live 'allow untrusted_app_all proc_net file { read open getattr }' >/dev/null 2>&1 || true")
        sb.appendLine("supolicy --live 'allow untrusted_app_all proc_net dir { read open search getattr }' >/dev/null 2>&1 || true")
        sb.appendLine("magiskpolicy --live 'allow untrusted_app proc_net file { read open getattr }' >/dev/null 2>&1 || true")
        sb.appendLine("magiskpolicy --live 'allow untrusted_app proc_net dir { read open search getattr }' >/dev/null 2>&1 || true")
        sb.appendLine("magiskpolicy --live 'allow untrusted_app_all proc_net file { read open getattr }' >/dev/null 2>&1 || true")
        sb.appendLine("magiskpolicy --live 'allow untrusted_app_all proc_net dir { read open search getattr }' >/dev/null 2>&1 || true")
        sb.appendLine("ksud sepolicy patch 'allow untrusted_app proc_net file { read open getattr }' >/dev/null 2>&1 || true")
        sb.appendLine("ksud sepolicy patch 'allow untrusted_app proc_net dir { read open search getattr }' >/dev/null 2>&1 || true")
        sb.appendLine("ksud sepolicy patch 'allow untrusted_app_all proc_net file { read open getattr }' >/dev/null 2>&1 || true")
        sb.appendLine("ksud sepolicy patch 'allow untrusted_app_all proc_net dir { read open search getattr }' >/dev/null 2>&1 || true")
        sb.appendLine("chmod 777 /proc/net >/dev/null 2>&1 || true")
        sb.appendLine("chmod 666 /proc/net/nf_conntrack /proc/net/ip_conntrack /proc/net/tcp /proc/net/tcp6 /proc/net/udp >/dev/null 2>&1 || true")
        sb.appendLine()

        // Bypass Self Application UID to prevent infinite proxy / DNS loop
        val myUid = android.os.Process.myUid()
        sb.appendLine("# Bypass Proxy App UID ($myUid)")
        sb.appendLine("echo \"[APP] uid=$myUid\"")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -m owner --uid-owner $myUid -j RETURN || { echo \"ERROR: owner match failed for uid $myUid\" >&2; FAIL_COUNT=\$((FAIL_COUNT + 1)); }")
        sb.appendLine()

        // Bypass Local System Special Ranges
        sb.appendLine("# Bypass Local System Ranges")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -d 0.0.0.0/8 -j RETURN")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -d 127.0.0.0/8 -j RETURN")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -d 169.254.0.0/16 -j RETURN")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -d 224.0.0.0/4 -j RETURN")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -d 240.0.0.0/4 -j RETURN")

        // Bypass ALL configured proxy server IPv4 addresses (prevents multi-proxy routing loops)
        val proxyCandidates = buildList {
            if (server != null) add(server)
            addAll(allProxies)
        }.distinctBy { "${it.host}:${it.port}" }

        val bypassedIps = LinkedHashSet<String>()
        for (p in proxyCandidates) {
            val clean = p.host.trim().removePrefix("[").removeSuffix("]")
            if (clean.isEmpty()) continue
            if (DnsPacketHandler.ipv4ToBytes(clean) != null) {
                bypassedIps.add(clean)
            } else if (!clean.contains(":")) {
                runCatching {
                    val addrs = java.net.InetAddress.getAllByName(clean)
                    for (a in addrs) {
                        if (a is java.net.Inet4Address) {
                            a.hostAddress?.let { ip ->
                                if (!FakeIpManager.isFakeIp(ip)) bypassedIps.add(ip)
                            }
                        }
                    }
                }
            }
        }
        if (bypassedIps.isNotEmpty()) {
            sb.appendLine("# Bypass Configured Proxy Servers")
            for (ip in bypassedIps) {
                sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -d $ip -j RETURN")
            }
        }

        // Hijack DNS UDP 53 to LocalDnsProxyServer (127.0.0.1:1053) for Fake-IP domain resolution
        sb.appendLine()
        sb.appendLine("# Redirect UDP DNS queries to LocalDnsProxyServer (127.0.0.1:$localDnsPort) for Fake-IP domain rules")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -p udp --dport 53 -j DNAT --to-destination 127.0.0.1:$localDnsPort 2>/dev/null || \"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -p udp --dport 53 -j REDIRECT --to-ports $localDnsPort || echo \"WARN: UDP 53 redirect failed\" >&2")

        // Always redirect Fake-IP TCP range (198.18.0.0/15) to LocalTransparentProxyServer
        sb.appendLine("# Redirect Fake-IP TCP traffic (198.18.0.0/15) to LocalTransparentProxyServer (port $localListenPort)")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -d ${FakeIpManager.FAKE_IP_CIDR} -p tcp -j REDIRECT --to-ports $localListenPort 2>/dev/null || \"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -d ${FakeIpManager.FAKE_IP_CIDR} -p tcp -j DNAT --to-destination 127.0.0.1:$localListenPort || { echo \"ERROR: Fake-IP TCP redirect failed\" >&2; FAIL_COUNT=\$((FAIL_COUNT + 1)); }")

        // Apply rules in priority order
        val activeRules = rules.filter { it.isEnabled }.sortedBy { it.priority }
        val hasDomainRule = activeRules.any { r -> r.targetDomains.any { it.isNotBlank() } }
        sb.appendLine()
        sb.appendLine("# Active App & IP Routing Rules")

        for (rule in activeRules) {
            sb.appendLine("# Rule: ${rule.name} [Action: ${rule.action}]")

            val uids = mutableListOf<Int>()
            for (pkg in rule.targetPackages) {
                runCatching {
                    val appInfo = pm.getApplicationInfo(pkg, 0)
                    uids.add(appInfo.uid)
                }
            }

            // If there are domain rules, avoid kernel-level DIRECT RETURN for packages so higher-priority
            // domain rules can still be evaluated in userspace (or Fake-IP already caught above).
            for (uid in uids) {
                when (rule.action) {
                    RuleAction.DIRECT -> {
                        if (!hasDomainRule) {
                            sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -m owner --uid-owner $uid -j RETURN")
                        } else {
                            sb.appendLine("# Package UID $uid DIRECT deferred to LocalTransparentProxyServer (domain rules active)")
                            sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -m owner --uid-owner $uid -p tcp -j REDIRECT --to-ports $localListenPort 2>/dev/null || \"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -m owner --uid-owner $uid -p tcp -j DNAT --to-destination 127.0.0.1:$localListenPort")
                        }
                    }
                    RuleAction.REJECT, RuleAction.PROXY -> {
                        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -m owner --uid-owner $uid -p tcp -j REDIRECT --to-ports $localListenPort 2>/dev/null || \"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -m owner --uid-owner $uid -p tcp -j DNAT --to-destination 127.0.0.1:$localListenPort")
                    }
                }
            }

            for (ip in rule.targetIps) {
                val cleanIp = ip.trim()
                if (cleanIp.isNotBlank() && !cleanIp.contains(":")) {
                    when (rule.action) {
                        RuleAction.DIRECT -> sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -d $cleanIp -j RETURN 2>/dev/null || true")
                        RuleAction.REJECT, RuleAction.PROXY -> sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -d $cleanIp -p tcp -j REDIRECT --to-ports $localListenPort 2>/dev/null || \"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -d $cleanIp -p tcp -j DNAT --to-destination 127.0.0.1:$localListenPort 2>/dev/null || true")
                    }
                }
            }

            if (uids.isEmpty() && rule.targetIps.none { it.isNotBlank() }) {
                if (rule.targetDomains.isEmpty() || rule.targetDomains.any { it == "*" || it == ".*" || it == "all" }) {
                    sb.appendLine("# Catch-all / Fallback rule: Traffic redirected to LocalTransparentProxyServer on port $localListenPort for [${rule.action}] matching")
                } else {
                    sb.appendLine("# Domain rule (${rule.targetDomains.joinToString()}): Handled via Fake-IP DNS (port $localDnsPort) + SNI fallback (port $localListenPort)")
                }
            }
        }

        // Default fallback: Redirect remaining TCP traffic to proxy port
        sb.appendLine()
        sb.appendLine("# Default Fallback Redirect")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -p tcp -j REDIRECT --to-ports $localListenPort 2>/dev/null || \"\$IPT\" \$IPT_W -t nat -A PROXIFIER_OUT -p tcp -j DNAT --to-destination 127.0.0.1:$localListenPort || { echo \"ERROR: Default TCP redirect failed\" >&2; FAIL_COUNT=\$((FAIL_COUNT + 1)); }")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -D OUTPUT -j PROXIFIER_OUT 2>/dev/null || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -I OUTPUT 1 -j PROXIFIER_OUT || { echo \"ERROR: Failed to attach PROXIFIER_OUT to nat/OUTPUT\" >&2; FAIL_COUNT=\$((FAIL_COUNT + 1)); }")
        sb.appendLine()

        // Ensure redirected loopback packets reaching our local TCP/UDP ports are not dropped by OEM INPUT firewall
        sb.appendLine("# Allow loopback redirected traffic to LocalTransparentProxyServer ($localListenPort) and LocalDnsProxyServer ($localDnsPort)")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -A PROXIFIER_IN -i lo -p tcp --dport $localListenPort -j ACCEPT >/dev/null 2>&1 || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -A PROXIFIER_IN -i lo -p udp --dport $localDnsPort -j ACCEPT >/dev/null 2>&1 || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -I INPUT 1 -j PROXIFIER_IN >/dev/null 2>&1 || true")
        sb.appendLine()

        // Ensure redirected UDP DNS packets arriving on loopback always appear as 127.0.0.1 -> 127.0.0.1:1053
        // so LocalDnsProxyServer replies strictly over pure loopback and conntrack un-NATs back to netd cleanly.
        sb.appendLine("# Loopback SNAT for redirected UDP DNS (guarantees 127.0.0.1 <-> 127.0.0.1 conntrack match)")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -A PROXIFIER_POST -o lo -p udp --dport $localDnsPort -j SNAT --to-source 127.0.0.1 2>/dev/null || \"\$IPT\" \$IPT_W -t nat -A PROXIFIER_POST -o lo -p udp --dport $localDnsPort -j MASQUERADE 2>/dev/null || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -I POSTROUTING 1 -j PROXIFIER_POST >/dev/null 2>&1 || true")
        sb.appendLine()

        // Filter chain (IPv4): force Private DNS (DoT/DoQ 853) and TCP 53 to fall back to UDP 53 -> LocalDnsProxyServer,
        // and reject UDP (QUIC/HTTP3) to Fake-IP range so browsers immediately fall back to TCP -> LocalTransparentProxyServer.
        sb.appendLine("# Prevent DNS leaks (DoT/DoQ 853, TCP 53) and Fake-IP QUIC bypass (IPv4)")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -A PROXIFIER_FLT -m owner --uid-owner $myUid -j RETURN >/dev/null 2>&1 || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -A PROXIFIER_FLT -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null || \"\$IPT\" \$IPT_W -t filter -A PROXIFIER_FLT -p tcp --dport 853 -j DROP >/dev/null 2>&1 || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -A PROXIFIER_FLT -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || \"\$IPT\" \$IPT_W -t filter -A PROXIFIER_FLT -p udp --dport 853 -j DROP >/dev/null 2>&1 || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -A PROXIFIER_FLT -p tcp --dport 53 -j REJECT --reject-with tcp-reset 2>/dev/null || \"\$IPT\" \$IPT_W -t filter -A PROXIFIER_FLT -p tcp --dport 53 -j DROP >/dev/null 2>&1 || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -A PROXIFIER_FLT -d ${FakeIpManager.FAKE_IP_CIDR} -p udp -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || \"\$IPT\" \$IPT_W -t filter -A PROXIFIER_FLT -d ${FakeIpManager.FAKE_IP_CIDR} -p udp -j DROP >/dev/null 2>&1 || true")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -I OUTPUT 1 -j PROXIFIER_FLT >/dev/null 2>&1 || true")
        sb.appendLine()

        // Filter chain (IPv6): reject IPv6 DNS (53) & Private DNS (853) so Android netd immediately falls back
        // to IPv4 UDP 53 -> LocalDnsProxyServer (DIRECT domains still receive real AAAA records over IPv4 DNS!).
        // IPv6 DNS: redirect UDP 53 to LocalDnsProxyServer ([::1]:1054) when ip6tables nat is supported!
        // NEVER reject IPv6 UDP 53 on IPv6-DNS-only networks (like Redmi K50U Wi-Fi) if nat redirect isn't active.
        sb.appendLine("IP6_DNS_REDIRECTED=0")
        sb.appendLine("if [ -n \"\$IP6T_NAT\" ] && grep -iq \":$dns6PortHex \" /proc/net/udp6 2>/dev/null; then")
        sb.appendLine("    \"\$IP6T_NAT\" \$IPT6_W -t nat -A PROXIFIER_OUT6 -m owner --uid-owner $myUid -j RETURN >/dev/null 2>&1 || true")
        sb.appendLine("    \"\$IP6T_NAT\" \$IPT6_W -t nat -A PROXIFIER_OUT6 -d ::1/128 -j RETURN >/dev/null 2>&1 || true")
        sb.appendLine("    if \"\$IP6T_NAT\" \$IPT6_W -t nat -A PROXIFIER_OUT6 -p udp --dport 53 -j DNAT --to-destination [::1]:$localDns6Port 2>/dev/null || \"\$IP6T_NAT\" \$IPT6_W -t nat -A PROXIFIER_OUT6 -p udp --dport 53 -j REDIRECT --to-ports $localDns6Port 2>/dev/null; then")
        sb.appendLine("        \"\$IP6T_NAT\" \$IPT6_W -t nat -I OUTPUT 1 -j PROXIFIER_OUT6 >/dev/null 2>&1 || true")
        sb.appendLine("        \"\$IP6T_NAT\" \$IPT6_W -t nat -A PROXIFIER_POST6 -o lo -p udp --dport $localDns6Port -j SNAT --to-source ::1 2>/dev/null || \"\$IP6T_NAT\" \$IPT6_W -t nat -A PROXIFIER_POST6 -o lo -p udp --dport $localDns6Port -j MASQUERADE 2>/dev/null || true")
        sb.appendLine("        \"\$IP6T_NAT\" \$IPT6_W -t nat -I POSTROUTING 1 -j PROXIFIER_POST6 >/dev/null 2>&1 || true")
        sb.appendLine("        if [ -n \"\$IP6T\" ]; then")
        sb.appendLine("            \"\$IP6T\" \$IPT_W -t filter -A PROXIFIER_IN6 -i lo -p udp --dport $localDns6Port -j ACCEPT >/dev/null 2>&1 || true")
        sb.appendLine("            \"\$IP6T\" \$IPT_W -t filter -I INPUT 1 -j PROXIFIER_IN6 >/dev/null 2>&1 || true")
        sb.appendLine("        fi")
        sb.appendLine("        IP6_DNS_REDIRECTED=1")
        sb.appendLine("    fi")
        sb.appendLine("fi")
        val ipv4DnsIfaces = getIpv4DnsInterfaces(context)
        val ipv4DnsIfacesStr = ipv4DnsIfaces.joinToString(" ")
        sb.appendLine("if [ -n \"\$IP6T\" ]; then")
        sb.appendLine("    \"\$IP6T\" \$IPT_W -t filter -A PROXIFIER_FLT6 -m owner --uid-owner $myUid -j RETURN >/dev/null 2>&1 || true")
        sb.appendLine("    \"\$IP6T\" \$IPT_W -t filter -A PROXIFIER_FLT6 -p tcp --dport 53 -j REJECT --reject-with tcp-reset 2>/dev/null || \"\$IP6T\" \$IPT_W -t filter -A PROXIFIER_FLT6 -p tcp --dport 53 -j DROP >/dev/null 2>&1 || true")
        sb.appendLine("    \"\$IP6T\" \$IPT_W -t filter -A PROXIFIER_FLT6 -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null || \"\$IP6T\" \$IPT_W -t filter -A PROXIFIER_FLT6 -p tcp --dport 853 -j DROP >/dev/null 2>&1 || true")
        sb.appendLine("    \"\$IP6T\" \$IPT_W -t filter -A PROXIFIER_FLT6 -p udp --dport 853 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || \"\$IP6T\" \$IPT_W -t filter -A PROXIFIER_FLT6 -p udp --dport 853 -j DROP >/dev/null 2>&1 || true")
        sb.appendLine("    if [ \"\$IP6_DNS_REDIRECTED\" -eq 0 ]; then")
        for (iface in ipv4DnsIfaces) {
            sb.appendLine("        \"\$IP6T\" \$IPT_W -t filter -A PROXIFIER_FLT6 -o $iface -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || \"\$IP6T\" \$IPT_W -t filter -A PROXIFIER_FLT6 -o $iface -p udp --dport 53 -j DROP >/dev/null 2>&1 || true")
        }
        sb.appendLine("    fi")
        sb.appendLine("    \"\$IP6T\" \$IPT_W -t filter -I OUTPUT 1 -j PROXIFIER_FLT6 >/dev/null 2>&1 || true")
        sb.appendLine("fi")
        sb.appendLine("echo \"[IP6_DNS] redirected=\$IP6_DNS_REDIRECTED ip6t_nat=\${IP6T_NAT:-none} v4_dns_ifaces=${ipv4DnsIfacesStr.ifBlank { "none" }} port=$localDns6Port\"")
        sb.appendLine()

        // Flush Android system DNS cache so apps immediately re-query through LocalDnsProxyServer and get Fake-IPs
        sb.appendLine("# Flush system DNS cache")
        sb.appendLine("ndc resolver flushdefaultif >/dev/null 2>&1 || true")
        sb.appendLine("for iface in wlan0 rmnet_data0 rmnet_data1 rmnet_data2 $ipv4DnsIfacesStr; do ndc resolver flushif \"\${iface}\" >/dev/null 2>&1 || true; done")
        sb.appendLine()

        // Verification & concise on-device diagnostics
        sb.appendLine("echo \"[SYSCTL] route_localnet_all=\$(cat /proc/sys/net/ipv4/conf/all/route_localnet 2>/dev/null) route_localnet_lo=\$(cat /proc/sys/net/ipv4/conf/lo/route_localnet 2>/dev/null) rp_filter_lo=\$(cat /proc/sys/net/ipv4/conf/lo/rp_filter 2>/dev/null)\"")
        sb.appendLine("TCP_LISTEN=\$(grep -i \":$tcpPortHex \" /proc/net/tcp /proc/net/tcp6 2>/dev/null | head -n 2)")
        sb.appendLine("UDP_LISTEN=\$(grep -i \":$dnsPortHex \" /proc/net/udp /proc/net/udp6 2>/dev/null | head -n 2)")
        sb.appendLine("UDP6_LISTEN=\$(grep -i \":$dns6PortHex \" /proc/net/udp6 2>/dev/null | head -n 2)")
        sb.appendLine("echo \"[PORTS] tcp_$localListenPort=\${TCP_LISTEN:-MISSING} | udp_$localDnsPort=\${UDP_LISTEN:-MISSING} | udp6_$localDns6Port=\${UDP6_LISTEN:-MISSING}\"")
        sb.appendLine("echo \"[NAT/OUTPUT]\"")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -L OUTPUT -n -v 2>/dev/null | head -n 6 || true")
        sb.appendLine("echo \"[NAT/PROXIFIER_OUT]\"")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -L PROXIFIER_OUT -n -v 2>/dev/null | head -n 20 || true")
        sb.appendLine("echo \"[NAT/PROXIFIER_POST]\"")
        sb.appendLine("\"\$IPT\" \$IPT_W -t nat -L PROXIFIER_POST -n -v 2>/dev/null | head -n 6 || true")
        sb.appendLine("echo \"[FILTER/PROXIFIER_IN]\"")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -L PROXIFIER_IN -n -v 2>/dev/null | head -n 6 || true")
        sb.appendLine("echo \"[FILTER/PROXIFIER_FLT]\"")
        sb.appendLine("\"\$IPT\" \$IPT_W -t filter -L PROXIFIER_FLT -n -v 2>/dev/null | head -n 8 || true")
        sb.appendLine("if [ -n \"\$IP6T_NAT\" ]; then")
        sb.appendLine("    echo \"[IP6/PROXIFIER_OUT6]\"")
        sb.appendLine("    \"\$IP6T_NAT\" \$IPT6_W -t nat -L PROXIFIER_OUT6 -n -v 2>/dev/null | head -n 8 || true")
        sb.appendLine("    echo \"[IP6/PROXIFIER_POST6]\"")
        sb.appendLine("    \"\$IP6T_NAT\" \$IPT6_W -t nat -L PROXIFIER_POST6 -n -v 2>/dev/null | head -n 6 || true")
        sb.appendLine("fi")
        sb.appendLine("if [ -n \"\$IP6T\" ]; then")
        sb.appendLine("    echo \"[IP6/PROXIFIER_IN6]\"")
        sb.appendLine("    \"\$IP6T\" \$IPT_W -t filter -L PROXIFIER_IN6 -n -v 2>/dev/null | head -n 6 || true")
        sb.appendLine("    echo \"[IP6/PROXIFIER_FLT6]\"")
        sb.appendLine("    \"\$IP6T\" \$IPT_W -t filter -L PROXIFIER_FLT6 -n -v 2>/dev/null | head -n 8 || true")
        sb.appendLine("fi")
        sb.appendLine()
        sb.appendLine("if ! \"\$IPT\" \$IPT_W -t nat -C OUTPUT -j PROXIFIER_OUT >/dev/null 2>&1; then")
        sb.appendLine("    echo \"ERROR: PROXIFIER_OUT is NOT attached to nat/OUTPUT!\" >&2")
        sb.appendLine("    exit 12")
        sb.appendLine("fi")
        sb.appendLine("if [ \"\$FAIL_COUNT\" -gt 0 ]; then")
        sb.appendLine("    echo \"ERROR: \$FAIL_COUNT critical iptables rule(s) failed!\" >&2")
        sb.appendLine("    exit 13")
        sb.appendLine("fi")
        sb.appendLine("echo \"Proxifier iptables rules applied (TCP:$localListenPort DNS:$localDnsPort FakeIP:${FakeIpManager.FAKE_IP_CIDR})\"")

        return sb.toString()
    }

    /**
     * Collects live read-only packet counters, conntrack status, and DNS settings
     * without modifying or resetting any iptables rules.
     */
    suspend fun collectDiagnostics(
        localListenPort: Int = LocalTransparentProxyServer.DEFAULT_TCP_PORT,
        localDnsPort: Int = LocalDnsProxyServer.DEFAULT_PORT,
        localDns6Port: Int = LocalDnsProxyServer.DEFAULT_IPV6_PORT
    ): ShellResult = withContext(Dispatchers.IO) {
        val tcpPortHex = String.format("%04X", localListenPort)
        val dnsPortHex = String.format("%04X", localDnsPort)
        val dns6PortHex = String.format("%04X", localDns6Port)
        val diagScript = """
            IPT=""
            for cand in iptables /system/bin/iptables iptables-nft iptables-legacy; do
                if command -v "${'$'}cand" >/dev/null 2>&1 || [ -x "${'$'}cand" ]; then
                    if "${'$'}cand" -t nat -L OUTPUT >/dev/null 2>&1; then
                        IPT="${'$'}cand"
                        break
                    fi
                fi
            done
            IP6T=""
            for cand in ip6tables /system/bin/ip6tables ip6tables-nft ip6tables-legacy; do
                if command -v "${'$'}cand" >/dev/null 2>&1 || [ -x "${'$'}cand" ]; then
                    if "${'$'}cand" -t filter -L OUTPUT >/dev/null 2>&1; then
                        IP6T="${'$'}cand"
                        break
                    fi
                fi
            done
            IP6T_NAT=""
            for cand in ip6tables /system/bin/ip6tables ip6tables-nft ip6tables-legacy; do
                if command -v "${'$'}cand" >/dev/null 2>&1 || [ -x "${'$'}cand" ]; then
                    if "${'$'}cand" -t nat -L OUTPUT >/dev/null 2>&1; then
                        IP6T_NAT="${'$'}cand"
                        break
                    fi
                fi
            done
            echo "=== LIVE DIAGNOSTICS ==="
            echo "[ENV] kernel=$(uname -r 2>/dev/null) selinux=$(getenforce 2>/dev/null) ipt=${'$'}{IPT:-none} ip6t=${'$'}{IP6T:-none} ip6t_nat=${'$'}{IP6T_NAT:-none}"
            echo "[NFT] $(command -v nft 2>/dev/null || echo missing)"
            echo "[DNS_CFG]"
            dumpsys connectivity 2>/dev/null | grep -E 'NetworkAgentInfo|InterfaceName:|DnsAddresses:' | head -n 16 || true
            echo "[DNS_RESOLVER]"
            dumpsys dnsresolver 2>/dev/null | head -n 45 || true
            echo "[PRIVATE_DNS] mode=$(settings get global private_dns_mode 2>/dev/null) specifier=$(settings get global private_dns_specifier 2>/dev/null)"
            echo "[CONNTRACK] $(ls -la /proc/net/nf_conntrack /proc/net/ip_conntrack 2>&1 | tr '\n' ' ')"
            echo "[KMOD_CONFIG] $(zgrep -E 'CONFIG_(IP6_NF_NAT|NF_NAT|NF_TABLES|NETFILTER_XT_TARGET_TPROXY|NF_CONNTRACK_PROCFS|IP6_NF_MANGLE)=' /proc/config.gz 2>/dev/null | tr '\n' ' ' || echo unavailable)"
            echo "[SYSCTL] route_localnet_all=$(cat /proc/sys/net/ipv4/conf/all/route_localnet 2>/dev/null) route_localnet_lo=$(cat /proc/sys/net/ipv4/conf/lo/route_localnet 2>/dev/null) rp_filter_lo=$(cat /proc/sys/net/ipv4/conf/lo/rp_filter 2>/dev/null)"
            echo "[UDP_BUFS] rmem_default=$(cat /proc/sys/net/core/rmem_default 2>/dev/null) rmem_max=$(cat /proc/sys/net/core/rmem_max 2>/dev/null)"
            echo "[SNMP_UDP]"
            grep -E '^Udp:' /proc/net/snmp 2>/dev/null || true
            grep -E '^Udp6(InDatagrams|OutDatagrams|NoPorts|InErrors|RcvbufErrors|SndbufErrors|InCsumErrors|IgnoredMulti)' /proc/net/snmp6 2>/dev/null | tr '\n' ' ' || true
            echo ""
            echo "[PORTS] tcp_$localListenPort=$(grep -i ":$tcpPortHex " /proc/net/tcp /proc/net/tcp6 2>/dev/null | head -n 1 || echo MISSING) | udp_$localDnsPort=$(grep -i ":$dnsPortHex " /proc/net/udp /proc/net/udp6 2>/dev/null | head -n 1 || echo MISSING) | udp6_$localDns6Port=$(grep -i ":$dns6PortHex " /proc/net/udp6 2>/dev/null | head -n 1 || echo MISSING)"
            if [ -n "${'$'}IPT" ]; then
                echo "[NAT/OUTPUT]"
                "${'$'}IPT" -w 5 -t nat -L OUTPUT -n -v 2>/dev/null | head -n 8 || true
                echo "[NAT/PROXIFIER_OUT]"
                "${'$'}IPT" -w 5 -t nat -L PROXIFIER_OUT -n -v 2>/dev/null | head -n 15 || true
                echo "[NAT/PROXIFIER_OUT_TAIL]"
                "${'$'}IPT" -w 5 -t nat -L PROXIFIER_OUT -n -v 2>/dev/null | tail -n 8 || true
                echo "[NAT/PROXIFIER_POST]"
                "${'$'}IPT" -w 5 -t nat -L PROXIFIER_POST -n -v 2>/dev/null | head -n 6 || true
                echo "[RAW/OUTPUT]"
                "${'$'}IPT" -w 5 -t raw -L OUTPUT -n -v 2>/dev/null | head -n 15 || true
                echo "[FILTER/OUTPUT]"
                "${'$'}IPT" -w 5 -t filter -L OUTPUT -n -v 2>/dev/null | head -n 15 || true
                echo "[FILTER/PROXIFIER_IN]"
                "${'$'}IPT" -w 5 -t filter -L PROXIFIER_IN -n -v 2>/dev/null | head -n 6 || true
                echo "[FILTER/PROXIFIER_FLT]"
                "${'$'}IPT" -w 5 -t filter -L PROXIFIER_FLT -n -v 2>/dev/null | head -n 8 || true
            fi
            if [ -n "${'$'}IP6T_NAT" ]; then
                echo "[IP6/PROXIFIER_OUT6]"
                "${'$'}IP6T_NAT" -w 5 -t nat -L PROXIFIER_OUT6 -n -v 2>/dev/null | head -n 8 || true
                echo "[IP6/PROXIFIER_POST6]"
                "${'$'}IP6T_NAT" -w 5 -t nat -L PROXIFIER_POST6 -n -v 2>/dev/null | head -n 6 || true
            fi
            if [ -n "${'$'}IP6T" ]; then
                echo "[IP6_RAW/OUTPUT]"
                "${'$'}IP6T" -w 5 -t raw -L OUTPUT -n -v 2>/dev/null | head -n 10 || true
                echo "[IP6_MANGLE/OUTPUT]"
                "${'$'}IP6T" -w 5 -t mangle -L OUTPUT -n -v 2>/dev/null | head -n 10 || true
                echo "[IP6/PROXIFIER_IN6]"
                "${'$'}IP6T" -w 5 -t filter -L PROXIFIER_IN6 -n -v 2>/dev/null | head -n 6 || true
                echo "[IP6/PROXIFIER_FLT6]"
                "${'$'}IP6T" -w 5 -t filter -L PROXIFIER_FLT6 -n -v 2>/dev/null | head -n 10 || true
            fi
            echo "[DNS_UDP_SOCKS]"
            grep -E ':0035 ' /proc/net/udp /proc/net/udp6 2>/dev/null | head -n 6 || true
        """.trimIndent()
        RootShellManager.execute(diagScript, timeoutSeconds = 15L)
    }

    /**
     * Generates a flashable KernelSU / Magisk Dynamic Module ZIP file (一劳永逸版).
     * The module bridges boot initialization to /data/adb/proxifier/rules.sh and the App service,
     * so rule changes in the App take effect instantly without reinstalling the module.
     */
    suspend fun generateModuleZip(
        context: Context,
        server: ProxyServer?,
        rules: List<ProxyRule>
    ): File = withContext(Dispatchers.IO) {
        val moduleProp = """
            id=proxifier_ksu_core
            name=Proxifier Dynamic Proxy Module
            version=v2.0.0
            versionCode=200
            author=Proxifier Team
            description=KernelSU / Magisk 动态透明代理框架 (一劳永逸版：刷入一次即可，后续在App内修改规则自动生效)
        """.trimIndent()

        val serviceSh = """
            #!/system/bin/sh
            MODDIR=${'$'}{0%/*}
            
            # Wait for system boot completion
            until [ "${'$'}(getprop sys.boot_completed)" = "1" ]; do
                sleep 2
            done
            
            mkdir -p /data/adb/proxifier

            # Execute dynamic rules script if initialized
            if [ -f /data/adb/proxifier/rules.sh ]; then
                sh /data/adb/proxifier/rules.sh > /data/adb/proxifier/boot.log 2>&1
            fi

            # Trigger App Background Service
            am start-foreground-service -n com.yangyx.proxy/.service.KernelSuBootService 2>/dev/null || am startservice -n com.yangyx.proxy/.service.KernelSuBootService 2>/dev/null
        """.trimIndent()

        val actionSh = """
            #!/system/bin/sh
            MODDIR=${'$'}{0%/*}
            
            echo "Executing Proxifier Dynamic Rules..."
            mkdir -p /data/adb/proxifier

            if [ -f /data/adb/proxifier/rules.sh ]; then
                sh /data/adb/proxifier/rules.sh
                echo "Rules executed successfully!"
            else
                echo "No dynamic rules saved yet. Launching Proxifier App..."
            fi

            am start-foreground-service -n com.yangyx.proxy/.service.KernelSuBootService 2>/dev/null || am startservice -n com.yangyx.proxy/.service.KernelSuBootService 2>/dev/null
        """.trimIndent()

        val bridgeRulesSh = """
            #!/system/bin/sh
            if [ -f /data/adb/proxifier/rules.sh ]; then
                exec sh /data/adb/proxifier/rules.sh "${'$'}@"
            else
                echo "Proxifier Dynamic Rules Engine - Please open Proxifier App to configure rules."
            fi
        """.trimIndent()

        // Also save current rules into cache/rules.sh and push to /data/adb/proxifier/rules.sh right now if root is available
        val initialScript = buildIptablesScript(context, server, rules)
        val localScriptFile = File(context.cacheDir, "rules.sh")
        runCatching {
            localScriptFile.writeText(initialScript, Charsets.UTF_8)
            RootShellManager.execute("""
                mkdir -p /data/adb/proxifier
                cp "${localScriptFile.absolutePath}" /data/adb/proxifier/rules.sh
                chmod 755 /data/adb/proxifier/rules.sh
            """.trimIndent())
        }

        val outputZip = File(context.cacheDir, "Proxifier_KernelSU_Module.zip")
        if (outputZip.exists()) outputZip.delete()

        ZipOutputStream(BufferedOutputStream(FileOutputStream(outputZip))).use { zipOut ->
            fun addFile(fileName: String, content: String) {
                val entry = ZipEntry(fileName)
                zipOut.putNextEntry(entry)
                zipOut.write(content.toByteArray(Charsets.UTF_8))
                zipOut.closeEntry()
            }

            addFile("module.prop", moduleProp)
            addFile("service.sh", serviceSh)
            addFile("action.sh", actionSh)
            addFile("rules.sh", bridgeRulesSh)
        }

        outputZip
    }

    /**
     * Copies generated ZIP file to the system Downloads directory and notifies MediaScanner.
     */
    fun copyToDownloadsDirectory(context: Context, cacheZipFile: File): File {
        val downloadDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        if (!downloadDir.exists()) {
            downloadDir.mkdirs()
        }
        val targetFile = File(downloadDir, "Proxifier_KernelSU_Module.zip")
        cacheZipFile.inputStream().use { input ->
            FileOutputStream(targetFile).use { output ->
                input.copyTo(output)
            }
        }

        try {
            MediaScannerConnection.scanFile(
                context,
                arrayOf(targetFile.absolutePath),
                arrayOf("application/zip"),
                null
            )
        } catch (e: Exception) {
            e.printStackTrace()
        }

        return targetFile
    }
}
