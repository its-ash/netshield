package com.itsash.netshield

import java.net.InetAddress

/**
 * An IPv4 or IPv6 address or CIDR subnet, masked to its canonical network base.
 * Pure Kotlin, unit tested.
 */
data class Cidr(
    val base: ByteArray,
    val prefix: Int,
) {
    val v6: Boolean get() = base.size == 16
    val maxPrefix: Int get() = base.size * 8

    val hostAddress: String get() = formatAddress(base)

    val canonical: String get() = if (prefix == maxPrefix) hostAddress else "$hostAddress/$prefix"

    fun contains(addr: ByteArray): Boolean {
        if (addr.size != base.size) return false
        val full = prefix / 8
        for (i in 0 until full) {
            if (addr[i] != base[i]) return false
        }
        val rem = prefix % 8
        if (rem == 0) return true
        val mask = (0xff shl (8 - rem)) and 0xff
        return (addr[full].toInt() and mask) == (base[full].toInt() and mask)
    }

    /** True when every address inside [other] is also inside this CIDR. */
    fun covers(other: Cidr): Boolean =
        v6 == other.v6 && prefix <= other.prefix && contains(other.base)

    /** True when the two CIDRs share at least one address. */
    fun overlaps(other: Cidr): Boolean = covers(other) || other.covers(this)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Cidr) return false
        return prefix == other.prefix && base.contentEquals(other.base)
    }

    override fun hashCode(): Int = 31 * base.contentHashCode() + prefix

    companion object {
        /** Parses an IPv4/IPv6 address or CIDR (strips scheme, brackets, port). */
        fun parse(raw: String): Cidr? {
            var s = raw.trim()
            if (s.isEmpty()) return null
            if ("://" in s) s = s.substringAfter("://")
            // Keep CIDR slash if present, strip URL paths after a second slash or non-digit suffix.
            val slash = s.indexOf('/')
            val addrPart: String
            val prefixPart: String?
            if (slash >= 0) {
                addrPart = s.substring(0, slash).trim()
                prefixPart = s.substring(slash + 1).substringBefore('/').trim()
            } else {
                addrPart = s
                prefixPart = null
            }
            val cleaned = stripPortAndBrackets(addrPart) ?: return null
            if (!looksLikeIp(cleaned)) return null
            val bytes = try {
                InetAddress.getByName(cleaned).address
            } catch (_: Exception) {
                return null
            }
            val max = bytes.size * 8
            val pfx = if (prefixPart == null) {
                max
            } else {
                val n = prefixPart.toIntOrNull() ?: return null
                if (n < 0 || n > max) return null
                n
            }
            return Cidr(maskBytes(bytes, pfx), pfx)
        }

        private fun stripPortAndBrackets(s: String): String? {
            if (s.isEmpty()) return null
            if (s.startsWith("[")) {
                val close = s.indexOf(']')
                if (close < 0) return null
                return s.substring(1, close)
            }
            val firstColon = s.indexOf(':')
            val lastColon = s.lastIndexOf(':')
            if (firstColon > 0 && firstColon == lastColon) {
                return s.substring(0, firstColon) // IPv4:port
            }
            return s
        }

        fun looksLikeIp(s: String): Boolean {
            if (s.isEmpty()) return false
            if (':' in s) {
                return s.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
            }
            val parts = s.split('.')
            if (parts.size != 4) return false
            return parts.all { p ->
                p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } && (p.toIntOrNull() ?: -1) in 0..255
            }
        }

        private fun maskBytes(bytes: ByteArray, prefix: Int): ByteArray {
            val out = bytes.copyOf()
            val full = prefix / 8
            val rem = prefix % 8
            if (full < out.size) {
                if (rem > 0) {
                    val mask = (0xff shl (8 - rem)) and 0xff
                    out[full] = (out[full].toInt() and mask).toByte()
                    for (i in full + 1 until out.size) out[i] = 0
                } else {
                    for (i in full until out.size) out[i] = 0
                }
            }
            return out
        }

        /** Formats IPv4 or RFC 5952 compressed IPv6 cleanly across JVM and Android. */
        fun formatAddress(b: ByteArray): String {
            if (b.size == 4) {
                return "${b[0].toInt() and 0xff}.${b[1].toInt() and 0xff}.${b[2].toInt() and 0xff}.${b[3].toInt() and 0xff}"
            }
            if (b.size != 16) return InetAddress.getByAddress(b).hostAddress!!
            val groups = IntArray(8) { i -> ((b[i * 2].toInt() and 0xff) shl 8) or (b[i * 2 + 1].toInt() and 0xff) }
            var bestStart = -1
            var bestLen = 0
            var curStart = -1
            var curLen = 0
            for (i in 0 until 8) {
                if (groups[i] == 0) {
                    if (curStart < 0) curStart = i
                    curLen++
                    if (curLen > bestLen) {
                        bestStart = curStart
                        bestLen = curLen
                    }
                } else {
                    curStart = -1
                    curLen = 0
                }
            }
            if (bestLen < 2) bestStart = -1
            val sb = StringBuilder()
            var i = 0
            while (i < 8) {
                if (i == bestStart) {
                    sb.append("::")
                    i += bestLen
                } else {
                    if (sb.isNotEmpty() && sb.last() != ':') sb.append(':')
                    sb.append(groups[i].toString(16))
                    i++
                }
            }
            return sb.toString()
        }
    }
}

/**
 * IP and CIDR filtering rules. Order: app allow > app block > trusted app >
 * global allow > global block > private/LAN guard > list IP block.
 */
class IpRules(
    val allow: List<Cidr> = emptyList(),
    val block: List<Cidr> = emptyList(),
    val appAllow: Map<String, List<Cidr>> = emptyMap(),
    val appBlock: Map<String, List<Cidr>> = emptyMap(),
    val listBlock: List<Cidr> = emptyList(),
) {
    val isEmpty: Boolean
        get() = allow.isEmpty() && block.isEmpty() && appAllow.isEmpty() && appBlock.isEmpty() && listBlock.isEmpty()

    fun decide(ipBytes: ByteArray, pkg: String?, trusted: Boolean): Int {
        if (pkg != null) {
            if (appAllow[pkg]?.any { it.contains(ipBytes) } == true) return Verdict.ALLOWED_RULE
            if (appBlock[pkg]?.any { it.contains(ipBytes) } == true) return Verdict.BLOCKED_APP_RULE
            if (trusted) return Verdict.ALLOWED_TRUSTED
        }
        if (allow.any { it.contains(ipBytes) }) return Verdict.ALLOWED_RULE
        if (block.any { it.contains(ipBytes) }) return Verdict.BLOCKED_IP
        if (isPrivateOrSpecial(ipBytes)) return Verdict.ALLOWED
        if (listBlock.any { it.contains(ipBytes) }) return Verdict.BLOCKED_IP
        return Verdict.ALLOWED
    }

    /**
     * Global blocked CIDRs safe to route into the VPN tunnel for direct IP
     * interception. Skips private/LAN ranges and any CIDR that overlaps an
     * explicit allow rule so allowed IPs are never accidentally intercepted.
     */
    fun routedBlockCidrs(): List<Cidr> {
        if (block.isEmpty() && listBlock.isEmpty()) return emptyList()
        val out = ArrayList<Cidr>()
        for (c in block) {
            if (c.prefix == 0) continue
            if (allow.any { it.overlaps(c) }) continue
            if (PROTECTED_VPN_CIDRS.any { it.overlaps(c) }) continue
            out.add(c)
        }
        for (c in listBlock) {
            if (c.prefix == 0) continue
            if (allow.any { it.overlaps(c) }) continue
            if (SPECIAL_CIDRS.any { it.overlaps(c) }) continue
            out.add(c)
        }
        return out
    }

    companion object {
        val EMPTY = IpRules()

        private val PROTECTED_VPN_CIDRS = listOfNotNull(
            Cidr.parse("10.111.222.0/24"),
            Cidr.parse("fd00:6e73::/64"),
            Cidr.parse("127.0.0.0/8"),
            Cidr.parse("::1/128"),
        )

        private val SPECIAL_CIDRS = listOfNotNull(
            Cidr.parse("0.0.0.0/8"),
            Cidr.parse("10.0.0.0/8"),
            Cidr.parse("100.64.0.0/10"),
            Cidr.parse("127.0.0.0/8"),
            Cidr.parse("169.254.0.0/16"),
            Cidr.parse("172.16.0.0/12"),
            Cidr.parse("192.168.0.0/16"),
            Cidr.parse("224.0.0.0/4"),
            Cidr.parse("240.0.0.0/4"),
            Cidr.parse("::/128"),
            Cidr.parse("::1/128"),
            Cidr.parse("fc00::/7"),
            Cidr.parse("fe80::/10"),
            Cidr.parse("ff00::/8"),
        )

        fun isPrivateOrSpecial(ipBytes: ByteArray): Boolean =
            SPECIAL_CIDRS.any { it.contains(ipBytes) }

        fun parseSet(items: Collection<String>): List<Cidr> =
            items.mapNotNull { Cidr.parse(it) }.distinct()
    }
}
