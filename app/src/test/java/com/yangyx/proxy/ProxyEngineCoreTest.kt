package com.yangyx.proxy

import com.yangyx.proxy.data.model.ProxyRule
import com.yangyx.proxy.data.model.ProxyServer
import com.yangyx.proxy.data.model.ProxyType
import com.yangyx.proxy.data.model.RuleAction
import com.yangyx.proxy.engine.DnsPacketHandler
import com.yangyx.proxy.engine.FakeIpManager
import com.yangyx.proxy.engine.ProxyHandshakeHelper
import com.yangyx.proxy.engine.RuleMatcher
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

class ProxyEngineCoreTest {

    private fun buildDnsQuery(txId: Int, domain: String, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(byteArrayOf(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in domain.split(".")) {
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(0x00)
        out.write(byteArrayOf(((qtype ushr 8) and 0xFF).toByte(), (qtype and 0xFF).toByte()))
        out.write(byteArrayOf(0x00, 0x01)) // CLASS IN
        return out.toByteArray()
    }

    @Test
    fun fakeIpAllocationAndSnooping() {
        val ip1 = FakeIpManager.getOrAllocate("www.google.com")
        val ip1Again = FakeIpManager.getOrAllocate("WWW.GOOGLE.COM.")
        val ip2 = FakeIpManager.getOrAllocate("github.com")

        assertEquals(ip1, ip1Again)
        assertNotEquals(ip1, ip2)
        assertTrue(FakeIpManager.isFakeIp(ip1))
        assertTrue(FakeIpManager.isFakeIp(ip2))
        assertNotEquals(FakeIpManager.VIRTUAL_DNS_IP, ip1)
        assertEquals("www.google.com", FakeIpManager.getDomain(ip1))
        assertEquals("github.com", FakeIpManager.getDomain(ip2))

        FakeIpManager.recordRealDnsMapping("220.181.38.148", "www.baidu.com")
        assertEquals("www.baidu.com", FakeIpManager.getSnoopedDomain("220.181.38.148"))
        assertEquals("www.baidu.com", FakeIpManager.resolveDomainForIp("220.181.38.148"))
    }

    @Test
    fun ruleMatcherDomainsAndDnsDecisions() {
        val proxy = ProxyServer(id = 1, name = "Main", type = ProxyType.SOCKS5, host = "proxy.example.com", port = 1080, isActive = true, latencyMs = null)
        val deadProxy = ProxyServer(id = 2, name = "Dead", type = ProxyType.SOCKS5, host = "dead.example.com", port = 1080, latencyMs = -1)
        val rules = listOf(
            ProxyRule(id = 1, name = "Direct CN", priority = 1, action = RuleAction.DIRECT, targetDomains = listOf("*.cn", "baidu.com")),
            ProxyRule(id = 2, name = "Block Ads", priority = 2, action = RuleAction.REJECT, targetDomains = listOf("*.doubleclick.net")),
            ProxyRule(id = 3, name = "Skip Dead", priority = 3, action = RuleAction.PROXY, targetProxyId = 2, targetDomains = listOf("fallback.org"), ignoreIfProxyDown = true),
            ProxyRule(id = 4, name = "Proxy Google", priority = 4, action = RuleAction.PROXY, targetProxyId = 1, targetDomains = listOf("*.google.com", "https://Example.ORG/path"), ignoreIfProxyDown = true)
        )

        // Domain normalization & matching
        assertTrue(RuleMatcher.isDomainMatch("www.google.com", "*.google.com"))
        assertTrue(RuleMatcher.isDomainMatch("google.com", "*.google.com"))
        assertTrue(RuleMatcher.isDomainMatch("sub.example.org", "https://Example.ORG/path"))
        assertFalse(RuleMatcher.isDomainMatch("142.250.190.78", "*.google.com"))
        assertFalse(RuleMatcher.isDomainMatch("notgoogle.com", "*.google.com"))

        // Proxy server hostname MUST bypass Fake-IP to avoid self-resolution loop
        assertEquals(
            RuleMatcher.DnsDecision.REAL_DNS,
            RuleMatcher.matchDomainForDns("proxy.example.com", rules, listOf(proxy, deadProxy), proxy)
        )
        assertEquals(
            RuleMatcher.DnsDecision.REAL_DNS,
            RuleMatcher.matchDomainForDns("www.baidu.com", rules, listOf(proxy, deadProxy), proxy)
        )
        assertEquals(
            RuleMatcher.DnsDecision.REJECT,
            RuleMatcher.matchDomainForDns("ad.doubleclick.net", rules, listOf(proxy, deadProxy), proxy)
        )
        // Untested proxy (latencyMs = null) must NOT be skipped when ignoreIfProxyDown = true
        assertEquals(
            RuleMatcher.DnsDecision.FAKE_IP_PROXY,
            RuleMatcher.matchDomainForDns("mail.google.com", rules, listOf(proxy, deadProxy), proxy)
        )
        // Explicitly dead proxy (latencyMs = -1) IS skipped when ignoreIfProxyDown = true
        assertEquals(
            RuleMatcher.DnsDecision.REAL_DNS,
            RuleMatcher.matchDomainForDns("fallback.org", rules, listOf(proxy, deadProxy), proxy)
        )

        // Connection rule match with Fake-IP domain
        val match = RuleMatcher.matchRule(
            destDomain = "mail.google.com",
            destIp = "198.18.0.5",
            destPort = 443,
            appPackages = emptyList(),
            rules = rules,
            allProxies = listOf(proxy, deadProxy),
            defaultActiveProxy = proxy
        )
        assertEquals(RuleAction.PROXY, match.action)
        assertEquals("Proxy Google", match.ruleName)
        assertEquals(1L, match.targetProxy?.id)
    }

    @Test
    fun dnsPacketSynthesisAndSnooping() {
        val qA = buildDnsQuery(0x1A2B, "api.openai.com", DnsPacketHandler.TYPE_A)
        val parsedA = DnsPacketHandler.parseQuery(qA)
        assertNotNull(parsedA)
        assertEquals(0x1A2B, parsedA!!.transactionId)
        assertEquals("api.openai.com", parsedA.domain)
        assertEquals(DnsPacketHandler.TYPE_A, parsedA.qtype)

        val respA = DnsPacketHandler.buildFakeIpAResponse(qA, parsedA, "198.18.0.42")
        assertNotNull(respA)
        assertEquals(0x1A, respA!![0].toInt() and 0xFF)
        assertEquals(0x2B, respA[1].toInt() and 0xFF)
        assertEquals(0x81, respA[2].toInt() and 0xFF) // QR=1, RD=1
        assertEquals(0x80, respA[3].toInt() and 0xFF) // RA=1, NOERROR
        assertEquals(1, respA[7].toInt() and 0xFF)    // ANCOUNT=1
        val rdata = respA.copyOfRange(respA.size - 4, respA.size)
        assertArrayEquals(byteArrayOf(198.toByte(), 18, 0, 42), rdata)

        // Snooping real IP answer records into FakeIpManager
        val realResp = DnsPacketHandler.buildFakeIpAResponse(qA, parsedA, "104.18.6.192")!!
        DnsPacketHandler.snoopResponse(realResp, realResp.size, "api.openai.com")
        assertEquals("api.openai.com", FakeIpManager.getSnoopedDomain("104.18.6.192"))

        // Empty NOERROR for AAAA
        val qAAAA = buildDnsQuery(0x2233, "api.openai.com", DnsPacketHandler.TYPE_AAAA)
        val parsedAAAA = DnsPacketHandler.parseQuery(qAAAA)!!
        val respAAAA = DnsPacketHandler.buildEmptyNoErrorResponse(qAAAA, parsedAAAA)
        assertEquals(0x00, respAAAA[3].toInt() and 0x0F) // NOERROR
        assertEquals(0, respAAAA[7].toInt() and 0xFF)    // ANCOUNT=0

        // NXDOMAIN for REJECT
        val respNx = DnsPacketHandler.buildNxDomainResponse(qA, parsedA)
        assertEquals(0x03, respNx[3].toInt() and 0x0F) // NXDOMAIN
    }

    @Test
    fun socks5HandshakeSendsDomainAndHandlesVariableReply() {
        val server = ServerSocket(0)
        val port = server.localPort
        var receivedAtyp = -1
        var receivedDomain = ""
        var receivedPort = -1

        val serverThread = thread {
            server.use { ss ->
                ss.accept().use { s ->
                    val ins = s.getInputStream()
                    val outs = s.getOutputStream()
                    // Greeting
                    val greet = ByteArray(3)
                    ins.read(greet)
                    // Reply NO AUTH (split into 2 writes to test readFully!)
                    outs.write(byteArrayOf(0x05)); outs.flush()
                    Thread.sleep(10)
                    outs.write(byteArrayOf(0x00)); outs.flush()

                    // Read CONNECT request
                    val head = ByteArray(4)
                    ins.read(head)
                    receivedAtyp = head[3].toInt() and 0xFF
                    if (receivedAtyp == 0x03) {
                        val len = ins.read()
                        val domBytes = ByteArray(len)
                        ins.read(domBytes)
                        receivedDomain = String(domBytes, Charsets.US_ASCII)
                    }
                    val portBytes = ByteArray(2)
                    ins.read(portBytes)
                    receivedPort = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)

                    // Reply with ATYP=0x03 domain bind address + immediately follow with target data "HELLO"
                    val bindDom = "proxy.local".toByteArray(Charsets.US_ASCII)
                    val reply = ByteArray(4 + 1 + bindDom.size + 2)
                    reply[0] = 0x05; reply[1] = 0x00; reply[2] = 0x00; reply[3] = 0x03
                    reply[4] = bindDom.size.toByte()
                    System.arraycopy(bindDom, 0, reply, 5, bindDom.size)
                    outs.write(reply)
                    outs.write("HELLO".toByteArray(Charsets.US_ASCII))
                    outs.flush()
                }
            }
        }

        Socket("127.0.0.1", port).use { client ->
            val proxy = ProxyServer(id = 1, name = "Test", type = ProxyType.SOCKS5, host = "127.0.0.1", port = port)
            val res = ProxyHandshakeHelper.performHandshake(client, proxy, "target.example.com", 443, 3000)
            assertTrue(res.errorMessage ?: "", res.success)

            val payload = ByteArray(5)
            val read = client.getInputStream().read(payload)
            assertEquals(5, read)
            assertEquals("HELLO", String(payload, Charsets.US_ASCII))
        }
        serverThread.join(3000)

        assertEquals(0x03, receivedAtyp) // ATYP = Domain
        assertEquals("target.example.com", receivedDomain)
        assertEquals(443, receivedPort)
    }

    @Test
    fun httpConnectHandshakePreservesFollowingBytes() {
        val server = ServerSocket(0)
        val port = server.localPort
        var requestLine = ""

        val serverThread = thread {
            server.use { ss ->
                ss.accept().use { s ->
                    val ins = s.getInputStream()
                    val outs = s.getOutputStream()
                    val buf = ByteArray(1024)
                    val n = ins.read(buf)
                    requestLine = String(buf, 0, n, Charsets.US_ASCII).lines().first()

                    // Send HTTP 200 immediately followed by server bytes "WORLD"
                    outs.write("HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\nWORLD".toByteArray(Charsets.US_ASCII))
                    outs.flush()
                }
            }
        }

        Socket("127.0.0.1", port).use { client ->
            val proxy = ProxyServer(id = 1, name = "TestHTTP", type = ProxyType.HTTP, host = "127.0.0.1", port = port)
            val res = ProxyHandshakeHelper.performHandshake(client, proxy, "secret.internal.org", 8443, 3000)
            assertTrue(res.errorMessage ?: "", res.success)

            val payload = ByteArray(5)
            val read = client.getInputStream().read(payload)
            assertEquals(5, read)
            assertEquals("WORLD", String(payload, Charsets.US_ASCII))
        }
        serverThread.join(3000)

        assertEquals("CONNECT secret.internal.org:8443 HTTP/1.1", requestLine)
    }
}
