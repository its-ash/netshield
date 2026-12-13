package com.itsash.netshield

import java.util.Locale

/**
 * Inspects TCP/UDP packet payloads for network calling requests: TLS ClientHello
 * SNI hostnames and plain HTTP request lines / Host headers. Pure Kotlin, unit tested.
 */
object PacketInspector {
    data class HttpRequest(val method: String, val host: String?, val path: String)

    private val httpMethods = listOf("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ")

    private val adPathRegex = Regex(
        "(?i)(?:^|/)(?:pagead|gampad|adserver|adservice|adclick|adview|adrequest|adreq|vast|vpaid|doubleclick|googlesyndication|adunit|adslot|preroll|midroll)(?:/|\\?|$|\\.)",
    )

    /** Extracts the lowercase TLS SNI hostname from a TLS ClientHello payload, or null. */
    fun extractTlsSni(buf: ByteArray, off: Int = 0, len: Int = buf.size - off): String? {
        if (len < 43 || off < 0 || off + len > buf.size) return null
        val end = off + len
        if ((buf[off].toInt() and 0xff) != 0x16) return null // TLS Handshake record
        val recLen = Packets.u16(buf, off + 3)
        val recEnd = minOf(end, off + 5 + recLen)
        var i = off + 5
        if (i + 4 > recEnd) return null
        if ((buf[i].toInt() and 0xff) != 0x01) return null // ClientHello
        i += 4 // handshake type (1) + length (3)
        if (i + 34 > recEnd) return null
        i += 2 + 32 // client_version (2) + random (32)
        // Session ID
        if (i + 1 > recEnd) return null
        val sessionLen = buf[i].toInt() and 0xff
        i += 1 + sessionLen
        // Cipher suites
        if (i + 2 > recEnd) return null
        val cipherLen = Packets.u16(buf, i)
        i += 2 + cipherLen
        // Compression methods
        if (i + 1 > recEnd) return null
        val compLen = buf[i].toInt() and 0xff
        i += 1 + compLen
        // Extensions
        if (i + 2 > recEnd) return null
        val extTotal = Packets.u16(buf, i)
        i += 2
        val extEnd = minOf(recEnd, i + extTotal)
        while (i + 4 <= extEnd) {
            val extType = Packets.u16(buf, i)
            val extLen = Packets.u16(buf, i + 2)
            i += 4
            if (i + extLen > extEnd) return null
            if (extType == 0x0000) { // server_name
                if (extLen < 5) return null
                var p = i + 2 // skip server_name_list_length
                val listEnd = i + extLen
                while (p + 3 <= listEnd) {
                    val nameType = buf[p].toInt() and 0xff
                    val nameLen = Packets.u16(buf, p + 1)
                    p += 3
                    if (p + nameLen > listEnd) return null
                    if (nameType == 0 && nameLen in 1..253) {
                        val host = String(buf, p, nameLen, Charsets.US_ASCII).lowercase(Locale.ROOT)
                        return UserRules.normalize(host)
                    }
                    p += nameLen
                }
                return null
            }
            i += extLen
        }
        return null
    }

    /** Extracts method, Host header and request path from a plain HTTP payload, or null. */
    fun extractHttpRequest(buf: ByteArray, off: Int = 0, len: Int = buf.size - off): HttpRequest? {
        if (len < 12 || off < 0 || off + len > buf.size) return null
        val limit = minOf(len, 2048)
        val text = String(buf, off, limit, Charsets.ISO_8859_1)
        val method = httpMethods.firstOrNull { text.startsWith(it) }?.trim() ?: return null
        val firstLineEnd = text.indexOf("\r\n").let { if (it < 0) text.indexOf('\n') else it }
        if (firstLineEnd <= method.length) return null
        val parts = text.substring(0, firstLineEnd).split(' ')
        if (parts.size < 2) return null
        val path = parts[1]
        var host: String? = null
        val lines = text.substring(firstLineEnd).split('\n')
        for (line in lines) {
            val t = line.trim()
            if (t.isEmpty()) continue
            if (t.startsWith("host:", ignoreCase = true)) {
                val rawHost = t.substring(5).trim()
                host = UserRules.normalize(rawHost) ?: Cidr.parse(rawHost)?.hostAddress
                break
            }
        }
        return HttpRequest(method, host, path)
    }

    /** True when an HTTP request path clearly targets an ad endpoint. */
    fun isAdUrlPath(path: String): Boolean = path.isNotEmpty() && adPathRegex.containsMatchIn(path)

    /** Extracts TCP payload offset and length from a parsed IP packet, or null when empty. */
    fun tcpPayloadSlice(pkt: ByteArray, ip: Packets.Ip): Pair<Int, Int>? {
        if (ip.proto != Packets.TCP || ip.end - ip.off < 20) return null
        val dataOff = ((pkt[ip.off + 12].toInt() ushr 4) and 0x0f) * 4
        if (dataOff < 20) return null
        val payloadOff = ip.off + dataOff
        val payloadLen = ip.end - payloadOff
        return if (payloadLen > 0) payloadOff to payloadLen else null
    }
}
