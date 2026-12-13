package com.itsash.netshield

import java.util.Locale

/** Why a query was answered the way it was. Shared with the Dart side by number. */
object Verdict {
    const val ALLOWED = 0
    const val BLOCKED_LIST = 1
    const val BLOCKED_RULE = 2
    const val BLOCKED_APP_RULE = 3
    const val BLOCKED_CNAME = 4
    const val BLOCKED_UPSTREAM = 5
    const val ALLOWED_RULE = 6
    const val ERROR = 7
    const val ALLOWED_TRUSTED = 8
    const val BLOCKED_AD_ENGINE = 9
    const val BLOCKED_IP = 10
    const val ALLOWED_SAFE = 11

    fun blocked(v: Int) =
        v in BLOCKED_LIST..BLOCKED_UPSTREAM || v == BLOCKED_AD_ENGINE || v == BLOCKED_IP

    fun explicitAllow(v: Int) =
        v == ALLOWED_RULE || v == ALLOWED_TRUSTED || v == ALLOWED_SAFE
}

/**
 * The user's own rules. Every domain also covers its subdomains. App rules
 * are keyed by package name and only apply to queries from that app.
 */
class UserRules(
    val allow: Set<String> = emptySet(),
    val block: Set<String> = emptySet(),
    val appAllow: Map<String, Set<String>> = emptyMap(),
    val appBlock: Map<String, Set<String>> = emptyMap(),
    /** Packages whose requests are never blocked by lists or global rules. */
    val trusted: Set<String> = emptySet(),
    val ipRules: IpRules = IpRules.EMPTY,
    val smartAdDetection: Boolean = true,
    val ipBlocking: Boolean = true,
    val safeDomainsEnabled: Boolean = true,
) {
    companion object {
        /** Lowercase, no scheme, path, port, "*." or trailing dot. Null when it is not a domain. */
        fun normalize(input: String): String? {
            var d = input.trim().lowercase(Locale.ROOT)
            d = d.substringAfter("://").substringBefore('/').substringBefore(':')
            d = d.removePrefix("*.").removePrefix("||").trimEnd('^', '.')
            if (d.isEmpty() || d.length > 253 || !d.contains('.')) return null
            if (d.any { !(it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' || it == '_') }) return null
            if (d.startsWith('.') || d.contains("..")) return null
            return d
        }

        /** True when [d] or one of its parent domains is in [set]. */
        fun suffixIn(set: Set<String>?, d: String): Boolean {
            if (set.isNullOrEmpty()) return false
            var s = d
            while (true) {
                if (s in set) return true
                val dot = s.indexOf('.')
                if (dot < 0) return false
                s = s.substring(dot + 1)
            }
        }
    }
}

/**
 * Apps that blocklists break in ways users cannot fix one domain at a time:
 * WhatsApp calls fail when a list blocks one of Meta's call or relay names.
 */
object TrustedApps {
    /** Trusted until the user turns it off for the app. */
    val DEFAULT = setOf("com.whatsapp", "com.whatsapp.w4b")

    /**
     * WhatsApp's own domains, allowed for every request: Android's shared DNS
     * cache and its resolver (uid 1051) can hide that a lookup came from WhatsApp.
     */
    val DOMAINS = setOf("whatsapp.net", "whatsapp.com", "whatsapp.biz", "wa.me")
}

/**
 * Decides one name. Order: app allow, app block, trusted app, global allow,
 * global block, built-in safe services, list exceptions, built-in ad-SDK
 * signatures, compiled lists, precision ad-only heuristics.
 */
class DnsFilter(
    @Volatile var lists: Blocklist = Blocklist.EMPTY,
    @Volatile var rules: UserRules = UserRules(),
) {
    fun decide(domain: String, pkg: String?): Int {
        val d = domain.trimEnd('.').lowercase(Locale.ROOT)
        val r = rules
        if (pkg != null) {
            if (UserRules.suffixIn(r.appAllow[pkg], d)) return Verdict.ALLOWED_RULE
            if (UserRules.suffixIn(r.appBlock[pkg], d)) return Verdict.BLOCKED_APP_RULE
            if (pkg in r.trusted) return Verdict.ALLOWED_TRUSTED
        }
        if (UserRules.suffixIn(r.allow, d)) return Verdict.ALLOWED_RULE
        if (UserRules.suffixIn(r.block, d)) return Verdict.BLOCKED_RULE
        if (r.safeDomainsEnabled && SafeDomains.matches(d)) return Verdict.ALLOWED_SAFE
        val listMatch = lists.match(d)
        if (listMatch == Blocklist.ALLOW) return Verdict.ALLOWED
        if (r.smartAdDetection && AdEngine.isKnownAdDomain(d)) return Verdict.BLOCKED_AD_ENGINE
        if (listMatch == Blocklist.BLOCK) return Verdict.BLOCKED_LIST
        if (r.smartAdDetection && AdEngine.isHeuristicAdDomain(d)) return Verdict.BLOCKED_AD_ENGINE
        return Verdict.ALLOWED
    }

    /** Evaluates an IP address against the active IP/CIDR rules. */
    fun decideIp(ipBytes: ByteArray, pkg: String?): Int {
        val r = rules
        if (!r.ipBlocking) return Verdict.ALLOWED
        val trusted = pkg != null && pkg in r.trusted
        return r.ipRules.decide(ipBytes, pkg, trusted)
    }
}

class LogEntry(
    val id: Long,
    val time: Long,
    val domain: String,
    val type: Int,
    val uid: Int,
    val pkg: String?,
    val verdict: Int,
    val ms: Int,
    val detail: String?,
)

/** Recent queries (a ring of [capacity]) plus per-app counters since the service started. */
class QueryLog(private val capacity: Int = 5000) {
    private val ring = ArrayDeque<LogEntry>()
    private var nextId = 1L
    private val apps = HashMap<String, LongArray>()

    var total = 0L
        private set
    var blocked = 0L
        private set

    @Synchronized
    fun add(time: Long, domain: String, type: Int, uid: Int, pkg: String?, verdict: Int, ms: Int, detail: String?): LogEntry {
        val e = LogEntry(nextId++, time, domain, type, uid, pkg, verdict, ms, detail)
        ring.addLast(e)
        if (ring.size > capacity) ring.removeFirst()
        total++
        val b = Verdict.blocked(verdict)
        if (b) blocked++
        val c = apps.getOrPut(appKey(uid, pkg)) { LongArray(2) }
        c[0]++
        if (b) c[1]++
        return e
    }

    /** Entries newer than [afterId], newest first, at most [limit]. */
    @Synchronized
    fun since(afterId: Long, limit: Int): List<LogEntry> {
        val out = ArrayList<LogEntry>()
        val it = ring.listIterator(ring.size)
        while (it.hasPrevious() && out.size < limit) {
            val e = it.previous()
            if (e.id <= afterId) break
            out.add(e)
        }
        return out
    }

    /** key → [queries, blocked]. The key is the package, "uid:N", or "unknown". */
    @Synchronized
    fun appCounts(): Map<String, LongArray> = apps.mapValues { it.value.copyOf() }

    @Synchronized
    fun clear() {
        ring.clear()
        apps.clear()
        total = 0
        blocked = 0
    }

    companion object {
        fun appKey(uid: Int, pkg: String?) = pkg ?: if (uid >= 0) "uid:$uid" else "unknown"
    }
}

/** Small LRU cache of upstream answers, honouring their TTL. */
class DnsCache(private val max: Int = 4096) {
    private class Item(val data: ByteArray, val expires: Long)

    private val map = object : LinkedHashMap<String, Item>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Item>?) = size > max
    }

    @Synchronized
    fun get(name: String, type: Int, now: Long): ByteArray? {
        val key = "$type/$name"
        val it = map[key] ?: return null
        if (it.expires <= now) {
            map.remove(key)
            return null
        }
        return it.data
    }

    @Synchronized
    fun put(name: String, type: Int, data: ByteArray, ttlSeconds: Int, now: Long) {
        if (ttlSeconds <= 0) return
        map["$type/$name"] = Item(data, now + ttlSeconds.coerceIn(10, 3600) * 1000L)
    }

    @Synchronized
    fun clear() = map.clear()
}

/** Deduplicates repeated direct-IP block events from TCP SYN retry storms. */
class FlowThrottle(private val windowMs: Long = 10_000L, private val max: Int = 512) {
    private val seen = object : LinkedHashMap<String, Long>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?) = size > max
    }

    @Synchronized
    fun allow(key: String, now: Long): Boolean {
        val prev = seen[key]
        if (prev != null && now - prev < windowMs) return false
        seen[key] = now
        return true
    }

    @Synchronized
    fun clear() = seen.clear()
}
