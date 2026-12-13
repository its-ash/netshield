package com.itsash.netshield

import java.util.Locale

/** Category assigned to an installed app for automatic exclusion decisions and UI labels. */
enum class AppCategory(val key: String, val label: String, val autoExclude: Boolean) {
    MESSAGING_CALLS("messaging", "Messaging & calls", true),
    SHOPPING("shopping", "Shopping", true),
    BANKING_PAYMENTS("banking", "Banking & payments", true),
    DELIVERY_TRAVEL("delivery", "Delivery & travel", true),
    AUTH_ESSENTIAL("essential", "Auth & essential", true),
    BROWSER("browser", "Browser", false),
    GAME("game", "Game", false),
    OTHER("other", "App", false),
    ;
}

/**
 * Classifies Android packages so apps that break or must not be filtered
 * (WhatsApp, Amazon, banking/UPI, calls, shopping, authenticators) are
 * automatically placed in the "Not blocking" list, while browsers (Chrome,
 * Firefox, etc.), games, and all other apps stay filtered.
 * Pure Kotlin, unit tested.
 */
object SafeApps {
    private val BROWSERS = setOf(
        "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary",
        "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus",
        "com.brave.browser", "com.brave.browser_beta", "com.brave.browser_nightly",
        "com.microsoft.emmx", "com.microsoft.emmx.beta",
        "com.opera.browser", "com.opera.mini.native", "com.opera.gx", "com.opera.touch",
        "com.sec.android.app.sbrowser", "com.sec.android.app.sbrowser.beta",
        "com.duckduckgo.mobile.android", "com.vivaldi.browser", "com.kiwibrowser.browser",
        "com.UCMobile.intl", "com.mi.globalbrowser", "com.android.browser",
        "com.yandex.browser", "com.heytap.browser", "com.vivo.browser",
        "com.huawei.browser", "mark.via.gp", "com.ecosia.android",
        "com.naver.whale", "com.alohamobile.browser", "com.cloudmosa.puffinFree",
    )

    private val MESSAGING_CALLS = setOf(
        "com.whatsapp", "com.whatsapp.w4b",
        "org.telegram.messenger", "org.telegram.messenger.web", "org.telegram.plus",
        "org.thunderdog.challegram", "org.thoughtcrime.securesms",
        "com.discord", "us.zoom.videomeetings", "com.microsoft.teams",
        "com.google.android.apps.tachyon", "com.google.android.apps.meetings",
        "com.skype.raider", "com.viber.voip", "com.Slack",
        "jp.naver.line.android", "com.kakao.talk", "com.tencent.mm",
        "com.facebook.orca", "com.facebook.mlite",
        "com.imo.android.imoim", "im.thebot.messenger",
        "com.google.android.dialer", "com.android.dialer", "com.samsung.android.dialer",
        "com.oneplus.dialer", "com.miui.dialer",
        "com.google.android.apps.messaging", "com.samsung.android.messaging",
        "com.android.mms", "com.google.android.ims", "com.android.phone",
        "com.android.server.telecom",
    )

    private val MESSAGING_PREFIXES = listOf("com.whatsapp", "org.telegram.", "us.zoom.")

    private val SHOPPING = setOf(
        "in.amazon.mShop.android.shopping", "com.amazon.mShop.android.shopping",
        "com.amazon.windowshop", "com.amazon.sellermobile.android",
        "com.amazon.dee.app", "com.amazon.mp3", "com.amazon.kindle",
        "com.amazon.avod.thirdpartyclient",
        "com.flipkart.android", "com.flipkart.shopsy",
        "com.myntra.android", "com.meesho.supply", "com.ril.ajio",
        "com.fsn.nds", "com.fsn.nykaa.man", "com.tatadigital.tcp",
        "com.jpl.jiomart", "com.snapdeal.main", "com.lenskart.app",
        "com.firstcry.shopping", "com.croma.app", "com.decathlon.app",
        "com.ebay.mobile", "com.walmart.android", "com.target.ui",
        "com.bestbuy.android", "com.etsy.android", "com.alibaba.aliexpresshd",
        "com.lazada.android", "com.shein.android", "com.temu.app",
        "com.nike.omega", "com.adidas.app", "com.hm.goe", "com.inditex.zara",
    )

    private val SHOPPING_PREFIXES = listOf(
        "com.amazon.", "in.amazon.", "com.flipkart.", "com.shopee.",
    )

    private val BANKING_PAYMENTS = setOf(
        "com.google.android.apps.nbu.paisa.user", "com.google.android.apps.walletnfcrel",
        "com.phonepe.app", "com.phonepe.app.business",
        "net.one97.paytm", "com.paytm.business", "com.paytmmoney",
        "in.org.npci.upiapp", "com.dreamplug.androidapp",
        "com.mobikwik_new", "com.freecharge.android",
        "com.paypal.android.p2pmobile", "com.paypal.merchant.client",
        "com.squareup.cash", "com.venmo", "com.revolut.revolut", "com.transferwise.android",
        "com.sbi.lotusintouch", "com.sbi.SBIFreedomPlus", "com.snapwork.hdfc",
        "com.csam.icici.bank.imobile", "com.axis.mobile", "com.msf.kbank.mobile",
        "com.infrasofttech.CentralBank", "com.bob.mconnect", "com.pnb.mBanking",
        "com.idfcfirstbank.optimus", "com.rblbank.mobank", "com.indusind.indie",
        "com.federal.fedmobile", "com.canarabank.mobility",
        "com.unionbank.ecommerce.mobile.android", "com.yesbank.iris",
        "com.scb.breezemobile", "com.citi.citimobile", "com.chase.sig.android",
        "com.infonow.bofa", "com.wf.wellsfargomobile", "com.konylabs.capitalone",
        "com.usaa.mobile.android.usaa", "com.barclays.android.barclaysmobilebanking",
        "com.hsbc.hsbcukmobilebanking", "com.monzo.android",
        "com.starlingbank.android", "de.number26.android",
        "com.zerodha.kite3", "com.nextbillion.groww", "in.upstox.app", "com.msf.angelmobile",
    )

    private val BANKING_PREFIXES = listOf(
        "com.phonepe.", "net.one97.paytm", "in.org.npci.", "com.sbi.",
        "com.hdfc", "com.icici", "com.axis.", "com.kotak", "com.chase.",
        "com.paypal.", "com.razorpay.", "com.stripe.", "com.canarabank.",
    )

    private val DELIVERY_TRAVEL = setOf(
        "in.swiggy.android", "com.application.zomato", "com.grofers.customerapp",
        "com.zeptoconsumerapp", "com.bigbasket.mobileapp", "com.dunzo.user",
        "com.ubercab", "com.ubercab.eats", "com.olacabs.customer",
        "com.rapido.passenger", "com.nammayatri.rider",
        "com.dd.doordash", "com.instacart.client", "com.grubhub.android",
        "com.booking", "com.airbnb.android", "cris.org.in.prs.ima",
        "com.makemytrip", "com.goibibo", "com.ixigo.train.ixitrain",
        "com.cleartrip.android", "com.redbus.android", "com.agoda.mobile.consumer",
        "com.expedia.bookings",
    )

    private val AUTH_ESSENTIAL = setOf(
        "com.google.android.apps.authenticator2", "com.azure.authenticator",
        "com.authy.authy", "com.x8bit.bitwarden", "com.agilebits.onepassword",
        "com.lastpass.lpandroid", "com.dashlane", "keepass2android.keepass2android",
        "com.kunzisoft.keepass.free", "com.okta.android.auth", "com.duosecurity.duomobile",
        "com.android.captiveportallogin", "com.google.android.captiveportallogin",
        "com.android.vending", "com.android.providers.downloads",
        "com.google.android.gm", "com.microsoft.office.outlook", "ch.protonmail.android",
        "com.digilocker.android", "in.gov.uidai.mAadhaarPlus",
        "com.google.android.apps.maps", "com.waze",
    )

    private val bankingTokens = setOf(
        "banking", "netbanking", "mobilebanking", "mbanking", "ibanking",
        "imobile", "upi", "bank", "wallet", "pay",
    )

    private val authTokens = setOf("authenticator", "passkey", "2fa")

    /**
     * Classifies [pkg]. Browsers and games are ALWAYS kept filtered (never
     * auto-excluded), regardless of package name heuristics.
     */
    fun classify(pkg: String, isGame: Boolean = false, isBrowser: Boolean = false): AppCategory {
        if (isBrowser || pkg in BROWSERS) return AppCategory.BROWSER
        if (isGame) return AppCategory.GAME
        if (pkg in MESSAGING_CALLS || MESSAGING_PREFIXES.any { pkg.startsWith(it) }) return AppCategory.MESSAGING_CALLS
        if (pkg in SHOPPING || SHOPPING_PREFIXES.any { pkg.startsWith(it) }) return AppCategory.SHOPPING
        if (pkg in BANKING_PAYMENTS || BANKING_PREFIXES.any { pkg.startsWith(it) }) return AppCategory.BANKING_PAYMENTS
        if (pkg in DELIVERY_TRAVEL) return AppCategory.DELIVERY_TRAVEL
        if (pkg in AUTH_ESSENTIAL) return AppCategory.AUTH_ESSENTIAL

        val segments = pkg.lowercase(Locale.ROOT).split('.', '_', '-')
        if (segments.any { it in authTokens }) return AppCategory.AUTH_ESSENTIAL
        if (segments.any { it in bankingTokens }) {
            // Avoid matching generic words like "pay" in unrelated packages unless paired with finance terms.
            val strong = segments.any { it != "pay" && it != "wallet" && it in bankingTokens }
            if (strong) return AppCategory.BANKING_PAYMENTS
        }
        return AppCategory.OTHER
    }

    /**
     * Effective "Not blocking" decision for an app, combining automatic
     * detection with explicit user additions and removals.
     */
    fun isExcluded(
        pkg: String,
        autoSafe: Boolean,
        autoEnabled: Boolean,
        userAdded: Set<String>,
        userRemoved: Set<String>,
    ): Boolean {
        if (pkg in userAdded) return true
        if (pkg in userRemoved) return false
        return autoEnabled && autoSafe
    }
}
