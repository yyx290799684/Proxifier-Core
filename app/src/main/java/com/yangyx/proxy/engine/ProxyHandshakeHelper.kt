package com.yangyx.proxy.engine

import android.os.Build
import com.yangyx.proxy.data.model.ProxyServer
import com.yangyx.proxy.data.model.ProxyType
import java.io.InputStream
import java.net.InetAddress
import java.net.Socket

/**
 * Shared, stream-safe SOCKS5 and HTTP CONNECT handshake implementation.
 * Fixes partial-read bugs, over-buffering via BufferedReader, and variable-length ATYP reply parsing.
 */
object ProxyHandshakeHelper {

    data class HandshakeResult(
        val success: Boolean,
        val errorMessage: String? = null
    )

    fun performHandshake(
        socket: Socket,
        proxy: ProxyServer,
        destHost: String,
        destPort: Int,
        timeoutMs: Int = 8000
    ): HandshakeResult {
        return if (proxy.type == ProxyType.HTTP) {
            performHttpProxyHandshake(socket, proxy, destHost, destPort, timeoutMs)
        } else {
            performSocks5Handshake(socket, proxy, destHost, destPort, timeoutMs)
        }
    }

    private fun readFully(inStream: InputStream, buf: ByteArray, offset: Int = 0, len: Int = buf.size): Boolean {
        var total = 0
        while (total < len) {
            val r = inStream.read(buf, offset + total, len - total)
            if (r <= 0) return false
            total += r
        }
        return true
    }

    private fun performSocks5Handshake(
        socket: Socket,
        proxy: ProxyServer,
        destHost: String,
        destPort: Int,
        timeoutMs: Int
    ): HandshakeResult {
        return try {
            socket.soTimeout = timeoutMs
            val out = socket.getOutputStream()
            val inStream = socket.getInputStream()

            val hasAuth = !proxy.username.isNullOrEmpty()
            if (hasAuth) {
                out.write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
            } else {
                out.write(byteArrayOf(0x05, 0x01, 0x00))
            }
            out.flush()

            val methodResp = ByteArray(2)
            if (!readFully(inStream, methodResp)) {
                return HandshakeResult(false, "SOCKS5 greeting EOF")
            }
            if (methodResp[0] != 0x05.toByte()) {
                return HandshakeResult(false, "Invalid SOCKS5 version: ${methodResp[0].toInt() and 0xFF}")
            }

            when (methodResp[1]) {
                0x00.toByte() -> Unit
                0x02.toByte() -> {
                    val user = (proxy.username ?: "").toByteArray(Charsets.UTF_8)
                    val pass = (proxy.password ?: "").toByteArray(Charsets.UTF_8)
                    if (user.size > 255 || pass.size > 255) {
                        return HandshakeResult(false, "SOCKS5 credentials exceed 255 bytes")
                    }
                    val authReq = ByteArray(3 + user.size + pass.size)
                    authReq[0] = 0x01
                    authReq[1] = user.size.toByte()
                    System.arraycopy(user, 0, authReq, 2, user.size)
                    authReq[2 + user.size] = pass.size.toByte()
                    System.arraycopy(pass, 0, authReq, 3 + user.size, pass.size)

                    out.write(authReq)
                    out.flush()

                    val authResp = ByteArray(2)
                    if (!readFully(inStream, authResp) || authResp[1] != 0x00.toByte()) {
                        return HandshakeResult(false, "SOCKS5 authentication failed")
                    }
                }
                else -> {
                    return HandshakeResult(false, "SOCKS5 auth method rejected: ${methodResp[1].toInt() and 0xFF}")
                }
            }

            val host = destHost.trim().removePrefix("[").removeSuffix("]")
            val ipv4Bytes = DnsPacketHandler.ipv4ToBytes(host)

            val connReq = when {
                ipv4Bytes != null -> {
                    ByteArray(10).also { req ->
                        req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x01
                        System.arraycopy(ipv4Bytes, 0, req, 4, 4)
                        req[8] = ((destPort ushr 8) and 0xFF).toByte()
                        req[9] = (destPort and 0xFF).toByte()
                    }
                }
                host.contains(":") -> {
                    val ip6Bytes = InetAddress.getByName(host).address
                    ByteArray(22).also { req ->
                        req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x04
                        System.arraycopy(ip6Bytes, 0, req, 4, 16)
                        req[20] = ((destPort ushr 8) and 0xFF).toByte()
                        req[21] = (destPort and 0xFF).toByte()
                    }
                }
                else -> {
                    val domainBytes = host.toByteArray(Charsets.US_ASCII)
                    if (domainBytes.size > 255) {
                        return HandshakeResult(false, "Domain too long for SOCKS5: ${domainBytes.size}")
                    }
                    ByteArray(7 + domainBytes.size).also { req ->
                        req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03 // ATYP = Domain
                        req[4] = domainBytes.size.toByte()
                        System.arraycopy(domainBytes, 0, req, 5, domainBytes.size)
                        req[5 + domainBytes.size] = ((destPort ushr 8) and 0xFF).toByte()
                        req[6 + domainBytes.size] = (destPort and 0xFF).toByte()
                    }
                }
            }

            out.write(connReq)
            out.flush()

            // Read fixed 4-byte reply header
            val head = ByteArray(4)
            if (!readFully(inStream, head)) {
                return HandshakeResult(false, "SOCKS5 CONNECT reply EOF")
            }
            if (head[0] != 0x05.toByte()) {
                return HandshakeResult(false, "Invalid SOCKS5 reply version")
            }
            if (head[1] != 0x00.toByte()) {
                return HandshakeResult(false, "SOCKS5 CONNECT rejected (REP=${head[1].toInt() and 0xFF}) for $host:$destPort")
            }

            // Consume exact remaining BND.ADDR + BND.PORT bytes to preserve stream alignment
            when (head[3].toInt() and 0xFF) {
                0x01 -> {
                    val rest = ByteArray(6) // 4 IPv4 + 2 port
                    if (!readFully(inStream, rest)) return HandshakeResult(false, "SOCKS5 reply IPv4 EOF")
                }
                0x03 -> {
                    val lenByte = inStream.read()
                    if (lenByte < 0) return HandshakeResult(false, "SOCKS5 reply domain len EOF")
                    val rest = ByteArray(lenByte + 2)
                    if (!readFully(inStream, rest)) return HandshakeResult(false, "SOCKS5 reply domain EOF")
                }
                0x04 -> {
                    val rest = ByteArray(18) // 16 IPv6 + 2 port
                    if (!readFully(inStream, rest)) return HandshakeResult(false, "SOCKS5 reply IPv6 EOF")
                }
                else -> {
                    return HandshakeResult(false, "SOCKS5 unknown ATYP=${head[3].toInt() and 0xFF}")
                }
            }

            HandshakeResult(true)
        } catch (e: Exception) {
            HandshakeResult(false, "SOCKS5 exception: ${e.javaClass.simpleName}: ${e.localizedMessage}")
        }
    }

    private fun performHttpProxyHandshake(
        socket: Socket,
        proxy: ProxyServer,
        destHost: String,
        destPort: Int,
        timeoutMs: Int
    ): HandshakeResult {
        return try {
            socket.soTimeout = timeoutMs
            val out = socket.getOutputStream()
            val inStream = socket.getInputStream()

            val formattedHost = if (destHost.contains(":") && !destHost.startsWith("[")) "[$destHost]" else destHost
            val reqBuilder = StringBuilder()
            reqBuilder.append("CONNECT $formattedHost:$destPort HTTP/1.1\r\n")
            reqBuilder.append("Host: $formattedHost:$destPort\r\n")

            if (!proxy.username.isNullOrEmpty()) {
                val userPass = "${proxy.username}:${proxy.password ?: ""}"
                val encoded = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    java.util.Base64.getEncoder().encodeToString(userPass.toByteArray(Charsets.UTF_8))
                } else {
                    android.util.Base64.encodeToString(userPass.toByteArray(Charsets.UTF_8), android.util.Base64.NO_WRAP)
                }
                reqBuilder.append("Proxy-Authorization: Basic $encoded\r\n")
            }
            reqBuilder.append("User-Agent: ProxifierAndroid/1.0\r\n\r\n")

            out.write(reqBuilder.toString().toByteArray(Charsets.US_ASCII))
            out.flush()

            // Read byte-by-byte until \r\n\r\n so no target bytes are lost in a BufferedReader
            val headerBuf = ByteArray(4096)
            var pos = 0
            while (pos < headerBuf.size) {
                val b = inStream.read()
                if (b == -1) return HandshakeResult(false, "HTTP CONNECT reply EOF")
                headerBuf[pos++] = b.toByte()
                if (pos >= 4 &&
                    headerBuf[pos - 4] == 13.toByte() && headerBuf[pos - 3] == 10.toByte() &&
                    headerBuf[pos - 2] == 13.toByte() && headerBuf[pos - 1] == 10.toByte()
                ) {
                    break
                }
            }

            val headerText = String(headerBuf, 0, pos, Charsets.US_ASCII)
            val statusLine = headerText.lines().firstOrNull()?.trim() ?: ""
            val parts = statusLine.split(" ")
            val statusCode = parts.getOrNull(1)?.toIntOrNull()
            if (statusCode != null && statusCode in 200..299) {
                HandshakeResult(true)
            } else {
                HandshakeResult(false, "HTTP CONNECT rejected: $statusLine")
            }
        } catch (e: Exception) {
            HandshakeResult(false, "HTTP CONNECT exception: ${e.javaClass.simpleName}: ${e.localizedMessage}")
        }
    }
}
