package com.itsash.netshield

import java.util.Locale

/**
 * Built-in safe-service shield: core domains that blocklists or heuristics must
 * never break even inside filtered apps such as Chrome. User block rules still
 * win over this set.
 */
object SafeDomains {
    val ALL: Set<String> = setOf(
        // WhatsApp and Meta calling / messaging transport
        "whatsapp.net", "whatsapp.com", "whatsapp.biz", "wa.me",
        "fbcdn.net", "fbsbx.com",
        "edge-chat.facebook.com", "edge-mqtt.facebook.com", "mqtt-mini.facebook.com",
        "star-mini.c10r.facebook.com", "graph.whatsapp.com",

        // Amazon storefront, checkout, media, search and short links
        // (amazon-adsystem.com stays outside this set so third-party Amazon ads are blocked)
        "amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.fr",
        "amazon.ca", "amazon.co.jp", "amazon.com.au", "amazon.ae", "amazon.sg",
        "amazon.es", "amazon.it", "amazon.nl", "amazon.com.br", "amazon.com.mx",
        "amazon.sa", "amazon.pl", "amazon.se", "amazon.com.tr",
        "amzn.to", "amzn.in", "amzn.eu", "a.co",
        "media-amazon.com", "ssl-images-amazon.com", "images-amazon.com",
        "amazonpay.in", "pay.amazon.com", "primevideo.com",

        // Video calls, VoIP, STUN/TURN and messaging
        "zoom.us", "zoomgov.com", "zoom.com",
        "teams.microsoft.com", "teams.live.com", "skype.com",
        "meet.google.com", "stun.l.google.com", "stun1.l.google.com",
        "stun2.l.google.com", "stun3.l.google.com", "stun4.l.google.com",
        "signal.org", "whispersystems.org",
        "telegram.org", "t.me", "tdesktop.com",
        "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
        "slack.com", "viber.com",

        // Shopping, delivery and mobility
        "flipkart.com", "flixcart.com", "myntra.com", "meesho.com", "ajio.com",
        "nykaa.com", "jiomart.com", "tataneu.com",
        "swiggy.com", "zomato.com", "blinkit.com", "zeptonow.com", "bigbasket.com",
        "uber.com", "olacabs.com", "rapido.bike",
        "ebay.com", "walmart.com", "etsy.com", "target.com", "bestbuy.com",
        "booking.com", "airbnb.com", "irctc.co.in", "makemytrip.com",

        // Payments, UPI, authentication and OS connectivity checks
        "npci.org.in", "upi.org.in", "razorpay.com", "stripe.com",
        "paypal.com", "paypalobjects.com", "paytm.com", "phonepe.com",
        "billdesk.com", "juspay.in", "cashfree.com",
        "accounts.google.com", "oauth2.googleapis.com",
        "play.googleapis.com", "android.clients.google.com",
        "fcm.googleapis.com", "mtalk.google.com",
        "connectivitycheck.gstatic.com", "clients3.google.com",
        "captive.apple.com", "appleid.apple.com",
        "login.microsoftonline.com", "login.live.com",
    )

    fun matches(domain: String): Boolean = UserRules.suffixIn(ALL, domain)
}

/**
 * High-precision ad-only detector: curated mobile/web ad SDK domains plus
 * strict label-boundary subdomain heuristics. Never matches root domains or
 * everyday words such as "download", "upload", "lead", "adobe", or "shadow".
 */
object AdEngine {
    /** Dedicated ad-serving networks (active immediately, even before lists download). */
    val AD_SIGNATURES: Set<String> = setOf(
        // Google Ads, AdMob, DoubleClick
        "doubleclick.net", "googlesyndication.com", "googleadservices.com",
        "adservice.google.com", "adservice.google.co.in", "adservice.google.co.uk",
        "admob.com", "2mdn.net", "googleadsserving.cn", "fundingchoicesmessages.google.com",

        // Mobile game ad networks & mediation SDKs
        "unityads.unity3d.com", "ads.unity3d.com",
        "applovin.com", "applvn.com",
        "ironsrc.com", "supersonicads.com", "isprog.com",
        "vungle.com", "liftoff.io",
        "mintegral.com", "rayjump.com", "mobvista.com",
        "pangleglobal.com", "pangle-global.com", "pglstatp-toutiao.com",
        "inmobi.com", "inmobicdn.net",
        "chartboost.com",
        "adcolony.com",
        "tapjoy.com", "tapjoyads.com",
        "fyber.com", "inner-active.mobi", "sponsorpay.com",
        "startappservice.com", "startappexchange.com", "start.io",
        "an.facebook.com",
        "moloco.com", "molocoads.com",
        "smaato.net", "ogury.com", "ogury.io",
        "bidmachine.io", "pubnative.net", "hyprmx.com",
        "kidoz.net", "superawesome.tv", "admost.com",
        "appodeal.com", "appodealx.com", "wortise.com",
        "ad.bigo.sg", "api.ad.bigo.sg",
        "ads.yandex.ru", "an.yandex.ru", "ad.mail.ru", "ads.vk.com",

        // OEM in-app ad SDKs
        "ad.xiaomi.com", "api.ad.xiaomi.com", "sdkconfig.ad.xiaomi.com",
        "sdkconfig.ad.intl.xiaomi.com", "adx.ads.oppomobile.com",
        "adsfs.oppomobile.com", "adreq.vivo.com.cn", "ads.heytapmobile.com",
        "adx.hicloud.com", "ads.samsung.com",

        // Web & Chrome programmatic ad exchanges, native ads, popups
        "amazon-adsystem.com", "adnxs.com", "criteo.com", "criteo.net",
        "taboola.com", "outbrain.com", "mgid.com", "revcontent.com",
        "pubmatic.com", "rubiconproject.com", "openx.net", "casalemedia.com",
        "adsrvr.org", "adform.net", "adroll.com", "advertising.com",
        "smartadserver.com", "indexww.com", "sharethrough.com", "triplelift.com",
        "33across.com", "yieldmo.com", "teads.tv", "spotxchange.com",
        "bidswitch.net", "flashtalking.com", "serving-sys.com",
        "mediavine.com", "adthrive.com", "cafemedia.com", "ezoic.net",
        "moatads.com", "adsafeprotected.com", "doubleverify.com",
        "propellerads.com", "popads.net", "popcash.net", "exoclick.com",
        "trafficjunky.net", "juicyads.com", "adsterra.com", "adcash.com",
        "hilltopads.net", "media.net", "zemanta.com", "buysellads.com",
        "carbonads.com", "carbonads.net", "ads.yahoo.com", "advertising.yahoo.com",
        "ads.reddit.com", "ads-api.twitter.com", "ads.x.com", "ads.tiktok.com",
        "ads-api.tiktok.com", "ads.linkedin.com", "ads.pinterest.com", "ads.snapchat.com",
    )

    private val exactAdLabels = setOf(
        "ads", "adserver", "adservice", "adservices",
        "adclick", "adclicks", "adtrack", "adtracker", "adtracking",
        "adsystem", "adserving", "adserve", "adnetwork", "adexchange",
        "adslot", "adslots", "adunit", "adunits", "adtag", "adtags",
        "adbanner", "adbanners", "adframe", "adframes", "adpixel", "adpixels",
        "adscript", "adscripts", "adreq", "adrequest", "adbid", "adbidder",
        "adengine", "admanager", "admob", "adwords", "adsense", "adx",
        "pagead", "doubleclick", "popads", "popunder", "preroll", "prebid",
    )

    private val numberedAdLabel = Regex(
        "^(?:ads|adserver|adservice|adservices|adclick|adtrack|adsystem|adserve|adslot|adunit|adtag|adbanner|adframe|adpixel|adreq|adbid|pagead|popads|preroll|prebid)[0-9]{1,3}$",
    )

    private val adPrefixes = listOf(
        "ads-", "adserver-", "adservice-", "adtrack-", "adclick-", "adsystem-", "pagead-", "prebid-",
    )

    private val adSuffixes = listOf(
        "-ads", "-adserver", "-adservice", "-adtrack", "-adclick", "-adsystem",
    )

    /** Common multi-part public suffixes so we do not inspect registrable names. */
    private val twoPartTlds = setOf(
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "co.in", "org.in", "net.in", "gov.in", "nic.in", "ac.in",
        "com.au", "net.au", "org.au", "com.br", "com.mx", "co.jp",
        "co.kr", "com.cn", "com.sg", "com.tr", "com.tw", "com.hk",
        "co.za", "co.nz", "co.id", "com.my", "com.ph", "com.vn",
    )

    fun isKnownAdDomain(domain: String): Boolean {
        val d = domain.trimEnd('.').lowercase(Locale.ROOT)
        return d.isNotEmpty() && UserRules.suffixIn(AD_SIGNATURES, d)
    }

    /**
     * Checks subdomain labels only (never the registrable root domain) for
     * unambiguous ad-serving hostname patterns.
     */
    fun isHeuristicAdDomain(domain: String): Boolean {
        val d = domain.trimEnd('.').lowercase(Locale.ROOT)
        val labels = d.split('.')
        if (labels.size < 3) return false
        val lastTwo = "${labels[labels.size - 2]}.${labels[labels.size - 1]}"
        val rootLabels = if (lastTwo in twoPartTlds) 3 else 2
        if (labels.size <= rootLabels) return false
        for (i in 0 until labels.size - rootLabels) {
            if (isAdLabel(labels[i])) return true
        }
        return false
    }

    private fun isAdLabel(label: String): Boolean {
        if (label.isEmpty()) return false
        if (label in exactAdLabels) return true
        if (numberedAdLabel.matches(label)) return true
        if (adPrefixes.any { label.startsWith(it) }) return true
        if (adSuffixes.any { label.endsWith(it) }) return true
        return false
    }
}
