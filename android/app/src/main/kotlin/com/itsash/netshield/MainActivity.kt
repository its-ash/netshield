package com.itsash.netshield

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

/** The settings UI's bridge to the VPN service (MethodChannel com.itsash.netshield/shield). */
class MainActivity : FlutterActivity() {
    private val bg = Executors.newCachedThreadPool()
    private val main = Handler(Looper.getMainLooper())
    private var pendingStart: MethodChannel.Result? = null

    private val prefs by lazy { ShieldPrefs(this).also { it.migrateIfNeeded(this) } }
    private val apps by lazy { AppNames(this) }
    private val lists by lazy { ListManager.get(this) }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "com.itsash.netshield/shield")
            .setMethodCallHandler { call, result ->
                try {
                    handle(call, result)
                } catch (e: Exception) {
                    result.error("failed", e.message, null)
                }
            }
    }

    override fun onDestroy() {
        bg.shutdown()
        super.onDestroy()
    }

    /** Runs [task] off the main thread and answers on it. */
    private fun async(result: MethodChannel.Result, task: () -> Any?) {
        bg.execute {
            try {
                val v = task()
                main.post { result.success(v) }
            } catch (e: Exception) {
                main.post { result.error("failed", e.message ?: e.javaClass.simpleName, null) }
            }
        }
    }

    private fun handle(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "status" -> result.success(status())
            "start" -> {
                ShieldVpnService.lastError = null
                val ask = VpnService.prepare(this)
                if (ask == null) {
                    ShieldVpnService.start(this)
                    result.success(true)
                } else {
                    pendingStart?.success(false)
                    pendingStart = result
                    @Suppress("DEPRECATION")
                    startActivityForResult(ask, REQ_VPN)
                }
            }
            "stop" -> {
                ShieldVpnService.stop(this)
                result.success(null)
            }
            "setOption" -> {
                val value = call.argument<Any>("value")
                when (call.argument<String>("key")) {
                    "upstream" -> {
                        prefs.upstream = UpstreamProvider.of(value as String).key
                        ShieldVpnService.instance?.reloadRules()
                    }
                    "interceptDns" -> {
                        prefs.interceptDns = value as Boolean
                        ShieldVpnService.instance?.restart()
                    }
                    "smartAdDetection" -> {
                        prefs.smartAdDetection = value as Boolean
                        applyRules()
                    }
                    "ipBlocking" -> {
                        prefs.ipBlocking = value as Boolean
                        applyRules()
                    }
                    "autoExcludeSafeApps" -> {
                        prefs.autoExcludeSafeApps = value as Boolean
                        ShieldVpnService.instance?.restart()
                    }
                }
                result.success(null)
            }
            "lists" -> result.success(
                ListCatalog.all.map { s ->
                    mapOf(
                        "id" to s.id,
                        "name" to s.name,
                        "description" to s.description,
                        "group" to s.group,
                        "recommended" to ListCatalog.defaultOn(s, Build.MANUFACTURER),
                        "enabled" to (s.id in prefs.enabledLists()),
                        "count" to prefs.listCount(s.id),
                    )
                },
            )
            "setListEnabled" -> {
                prefs.setListEnabled(call.argument<String>("id")!!, call.argument<Boolean>("on")!!)
                result.success(null)
            }
            "updateLists" -> async(result) {
                val r = lists.update(call.argument<Boolean>("force") ?: false)
                ShieldVpnService.instance?.reloadLists() ?: run { ShieldVpnService.filter.lists = lists.load() }
                mapOf("domains" to r.domains, "failed" to r.failed)
            }
            "log" -> {
                val after = (call.argument<Number>("after") ?: 0).toLong()
                val limit = call.argument<Int>("limit") ?: 500
                result.success(
                    ShieldVpnService.log.since(after, limit).map { e ->
                        mapOf(
                            "id" to e.id,
                            "time" to e.time,
                            "domain" to e.domain,
                            "type" to e.type,
                            "app" to QueryLog.appKey(e.uid, e.pkg),
                            "label" to label(QueryLog.appKey(e.uid, e.pkg)),
                            "verdict" to e.verdict,
                            "ms" to e.ms,
                            "detail" to e.detail,
                        )
                    },
                )
            }
            "clearLog" -> {
                ShieldVpnService.log.clear()
                result.success(null)
            }
            "appStats" -> async(result) {
                val bypass = apps.effectiveExcludedApps(prefs)
                val trusted = prefs.trusted
                ShieldVpnService.log.appCounts().map { (key, c) ->
                    mapOf(
                        "app" to key,
                        "label" to label(key),
                        "queries" to c[0],
                        "blocked" to c[1],
                        "bypass" to (key in bypass),
                        "trusted" to (key in trusted),
                    )
                }
            }
            "rules" -> {
                val r = prefs.rules()
                val (appIpAllow, appIpBlock) = prefs.rawAppIpRules()
                val appKeys = r.appAllow.keys + r.appBlock.keys + appIpAllow.keys + appIpBlock.keys
                result.success(
                    mapOf(
                        "allow" to r.allow.sorted(),
                        "block" to r.block.sorted(),
                        "ipAllow" to prefs.rawIpAllow().sorted(),
                        "ipBlock" to prefs.rawIpBlock().sorted(),
                        "safeDomainsCount" to SafeDomains.ALL.size,
                        "apps" to appKeys.associateWith { k ->
                            mapOf(
                                "label" to label(k),
                                "allow" to (r.appAllow[k] ?: emptySet()).sorted(),
                                "block" to (r.appBlock[k] ?: emptySet()).sorted(),
                                "ipAllow" to (appIpAllow[k] ?: emptySet()).sorted(),
                                "ipBlock" to (appIpBlock[k] ?: emptySet()).sorted(),
                            )
                        },
                    ),
                )
            }
            "addRule" -> {
                val raw = call.argument<String>("domain") ?: ""
                val allow = call.argument<Boolean>("allow")!!
                val app = call.argument<String>("app")
                val cidr = Cidr.parse(raw)
                if (cidr != null) {
                    prefs.addIpRule(cidr.canonical, allow, app)
                    applyRules()
                    result.success(cidr.canonical)
                    return
                }
                val d = UserRules.normalize(raw)
                if (d == null) {
                    result.error("domain", "Enter a domain (ads.example.com) or IP/CIDR (203.0.113.5).", null)
                    return
                }
                prefs.addRule(d, allow, app)
                applyRules()
                result.success(d)
            }
            "removeRule" -> {
                val value = call.argument<String>("domain")!!
                val allow = call.argument<Boolean>("allow")!!
                val app = call.argument<String>("app")
                if (Cidr.parse(value) != null) {
                    prefs.removeIpRule(value, allow, app)
                } else {
                    prefs.removeRule(value, allow, app)
                }
                applyRules()
                result.success(null)
            }
            "addIpRule" -> {
                val cidr = Cidr.parse(call.argument<String>("ip") ?: "")
                if (cidr == null) {
                    result.error("ip", "Enter an IPv4/IPv6 address or CIDR such as 203.0.113.5 or 198.51.100.0/24.", null)
                    return
                }
                prefs.addIpRule(cidr.canonical, call.argument<Boolean>("allow")!!, call.argument<String>("app"))
                applyRules()
                result.success(cidr.canonical)
            }
            "removeIpRule" -> {
                prefs.removeIpRule(call.argument<String>("ip")!!, call.argument<Boolean>("allow")!!, call.argument<String>("app"))
                applyRules()
                result.success(null)
            }
            "check" -> async(result) {
                val raw = call.argument<String>("domain") ?: ""
                val app = call.argument<String>("app")
                if (!ShieldVpnService.running && lists.ready) ShieldVpnService.filter.lists = lists.load()
                ShieldVpnService.filter.rules = prefs.rules()
                val cidr = Cidr.parse(raw)
                if (cidr != null) {
                    return@async ShieldVpnService.filter.decideIp(cidr.base, app)
                }
                val d = UserRules.normalize(raw) ?: return@async -1
                ShieldVpnService.filter.decide(d, app)
            }
            "installedApps" -> async(result) {
                val trusted = prefs.trusted
                apps.installedInternetApps()
                    .map { a ->
                        val excluded = prefs.isAppExcluded(a.pkg, a.category.autoExclude)
                        mapOf(
                            "app" to a.pkg,
                            "label" to a.label,
                            "system" to a.system,
                            "bypass" to excluded,
                            "autoExcluded" to (prefs.autoExcludeSafeApps && a.category.autoExclude && a.pkg !in prefs.bypassRemoved),
                            "category" to a.category.key,
                            "categoryLabel" to a.category.label,
                            "game" to a.isGame,
                            "browser" to a.isBrowser,
                            "trusted" to (a.pkg in trusted),
                        )
                    }
                    .sortedBy { (it["label"] as String).lowercase() }
            }
            "setBypass" -> async(result) {
                val pkg = call.argument<String>("app")!!
                val on = call.argument<Boolean>("on")!!
                val autoSafe = apps.classifyPackage(pkg).autoExclude
                prefs.setAppExcluded(pkg, on, autoSafe)
                ShieldVpnService.instance?.restart()
                null
            }
            "resetBypassDefaults" -> {
                prefs.resetBypassDefaults()
                ShieldVpnService.instance?.restart()
                result.success(null)
            }
            "setTrusted" -> {
                val pkg = call.argument<String>("app")!!
                val on = call.argument<Boolean>("on")!!
                prefs.trusted = if (on) prefs.trusted + pkg else prefs.trusted - pkg
                applyRules()
                result.success(null)
            }
            "appIcon" -> async(result) { apps.iconPng(call.argument<String>("app")!!, 96) }
            "openVpnSettings" -> {
                startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                result.success(null)
            }
            "openNetworkSettings" -> {
                startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
                result.success(null)
            }
            "requestNotifications" -> {
                if (Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
                result.success(null)
            }
            else -> result.notImplemented()
        }
    }

    private fun applyRules() {
        ShieldVpnService.instance?.reloadRules() ?: run { ShieldVpnService.filter.rules = prefs.rules() }
    }

    /** Display name for a log app key: an app label, or what a system uid is. */
    private fun label(key: String): String = when {
        key == "unknown" -> "Unknown app"
        key.startsWith("uid:") -> when (val uid = key.removePrefix("uid:").toIntOrNull()) {
            0 -> "System (root)"
            1000 -> "Android system"
            1051 -> "Android DNS resolver"
            else -> "System process ($uid)"
        }
        else -> apps.label(key)
    }

    private fun status(): Map<String, Any?> {
        val (today, todayBlocked) = TodayStats.read(prefs)
        return mapOf(
            "running" to ShieldVpnService.running,
            "enabled" to prefs.enabled,
            "error" to ShieldVpnService.lastError,
            "listsReady" to lists.ready,
            "domains" to prefs.domainCount,
            "listsUpdatedAt" to prefs.listsUpdatedAt,
            "updating" to lists.progress,
            "upstream" to prefs.upstream,
            "interceptDns" to prefs.interceptDns,
            "smartAdDetection" to prefs.smartAdDetection,
            "ipBlocking" to prefs.ipBlocking,
            "autoExcludeSafeApps" to prefs.autoExcludeSafeApps,
            "safeDomainsCount" to SafeDomains.ALL.size,
            "ipRulesCount" to (prefs.rawIpAllow().size + prefs.rawIpBlock().size),
            "privateDnsMode" to Settings.Global.getString(contentResolver, "private_dns_mode"),
            "privateDnsHost" to Settings.Global.getString(contentResolver, "private_dns_specifier"),
            "perApp" to (Build.VERSION.SDK_INT >= 29),
            "notifications" to (Build.VERSION.SDK_INT < 33 ||
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED),
            "today" to today,
            "todayBlocked" to todayBlocked,
        )
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQ_VPN) return
        val r = pendingStart ?: return
        pendingStart = null
        if (resultCode == RESULT_OK) {
            ShieldVpnService.start(this)
            r.success(true)
        } else {
            r.success(false)
        }
    }

    companion object {
        private const val REQ_VPN = 1
    }
}
