package com.walter.claudewilson.model;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

/**
 * Pure domain-matching and verification rules for scoped Identity Rebirth &amp; Data Clean
 * (Chromium IndexedDB origin directories, QuotaManager storage keys, telemetry spool + IP
 * baseline reset verification). Zero Android imports, zero CJK.
 */
public final class DataCleanPolicy {
    /**
     * Comprehensive overseas/mainstream Android browser package catalog spanning Chromium
     * (Chrome, Brave, Edge, Vivaldi, Kiwi, Cromite, Vanadium, Yandex, Mi Global), Samsung
     * Internet, Opera, WebView browsers (DuckDuckGo, Jelly, Via, Ecosia), and Gecko/Firefox
     * (Firefox, Beta, Nightly/Fenix, Focus, Iceraven, Fennec, Tor, Waterfox).
     */
    public static final String[] KNOWN_BROWSER_PACKAGES = {
            "com.android.chrome",
            "com.chrome.beta",
            "com.chrome.dev",
            "com.chrome.canary",
            "org.chromium.chrome",
            "com.sec.android.app.sbrowser",
            "com.sec.android.app.sbrowser.beta",
            "com.brave.browser",
            "com.brave.browser_beta",
            "com.microsoft.emmx",
            "com.microsoft.emmx.beta",
            "com.opera.browser",
            "com.opera.browser.beta",
            "com.opera.gx",
            "com.vivaldi.browser",
            "com.kiwibrowser.browser",
            "org.cromite.cromite",
            "app.vanadium.browser",
            "com.yandex.browser",
            "com.mi.globalbrowser",
            "com.duckduckgo.mobile.android",
            "org.lineageos.jelly",
            "mark.via.gp",
            "com.ecosia.android",
            "org.mozilla.firefox",
            "org.mozilla.firefox_beta",
            "org.mozilla.fenix",
            "org.mozilla.focus",
            "io.github.forkmaintainers.iceraven",
            "org.mozilla.fennec_fdroid",
            "org.torproject.torbrowser",
            "net.waterfox.android.release"
    };

    /** Relative Chromium/WebView/Samsung/Opera profile directories checked inside {@code /data/user/$U/$PKG/}. */
    public static final String[] CHROMIUM_PROFILE_REL_DIRS = {
            "app_chrome/Default",
            "app_sbrowser/Default",
            "app_opera/Default",
            "app_webview/Default",
            "app_chromium/Default"
    };

    private DataCleanPolicy() {}

    /**
     * Merges dynamically discovered device browsers (default browser + Custom Tabs + ACTION_VIEW
     * providers) with {@link #KNOWN_BROWSER_PACKAGES}, preserving priority order and rejecting
     * unsafe package names.
     */
    public static List<String> mergeBrowserPackages(Collection<String> discovered) {
        List<String> out = new ArrayList<String>();
        if (discovered != null) {
            for (String raw : discovered) {
                if (raw == null) continue;
                String pkg = raw.trim();
                if (ShellQuote.packageName(pkg) && !out.contains(pkg)) {
                    out.add(pkg);
                }
            }
        }
        for (String pkg : KNOWN_BROWSER_PACKAGES) {
            if (!out.contains(pkg)) {
                out.add(pkg);
            }
        }
        return out;
    }

    /** True when {@code packageName} is in {@link #KNOWN_BROWSER_PACKAGES}. */
    public static boolean isKnownBrowserPackage(String packageName) {
        if (packageName == null || packageName.isEmpty()) {
            return false;
        }
        for (String pkg : KNOWN_BROWSER_PACKAGES) {
            if (pkg.equals(packageName)) {
                return true;
            }
        }
        return false;
    }

    /** Normalizes a CSV of target cookie/web-storage domains into validated lowercase entries. */
    public static List<String> parseDomainsCsv(String csv) {
        List<String> out = new ArrayList<String>();
        if (csv == null || csv.trim().isEmpty()) {
            return out;
        }
        for (String raw : csv.split(",")) {
            String d = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
            if (d.matches("[a-z0-9-]+(\\.[a-z0-9-]+)+") && !out.contains(d)) {
                out.add(d);
            }
        }
        return out;
    }

    /** True when {@code host} equals a domain in {@code domains} or is a strict subdomain of one. */
    public static boolean hostMatchesAny(String rawHost, Collection<String> domains) {
        if (rawHost == null || domains == null || domains.isEmpty()) {
            return false;
        }
        String host = rawHost.trim().toLowerCase(Locale.ROOT);
        while (host.startsWith(".")) {
            host = host.substring(1);
        }
        int colon = host.indexOf(':');
        if (colon > 0) {
            host = host.substring(0, colon);
        }
        if (host.isEmpty()) {
            return false;
        }
        for (String raw : domains) {
            if (raw == null) continue;
            String d = raw.trim().toLowerCase(Locale.ROOT);
            if (d.isEmpty()) continue;
            if (host.equals(d) || host.endsWith("." + d)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Matches Chromium IndexedDB directory names such as:
     * {@code https_claude.ai_0.indexeddb.leveldb}, {@code https_auth.openai.com_0.indexeddb.blob}.
     * Rejects suffix spoofs like {@code https_evilclaude.ai_0.indexeddb.leveldb}.
     */
    public static boolean matchesIndexedDbDir(String dirName, Collection<String> domains) {
        if (dirName == null || domains == null || domains.isEmpty()) {
            return false;
        }
        String low = dirName.trim().toLowerCase(Locale.ROOT);
        int idx = low.indexOf(".indexeddb.");
        if (idx <= 0) {
            return false;
        }
        String prefix = low.substring(0, idx);
        String rest;
        if (prefix.startsWith("https_")) {
            rest = prefix.substring(6);
        } else if (prefix.startsWith("http_")) {
            rest = prefix.substring(5);
        } else {
            return false;
        }
        int lastUnder = rest.lastIndexOf('_');
        if (lastUnder <= 0) {
            return false;
        }
        String host = rest.substring(0, lastUnder);
        return hostMatchesAny(host, domains);
    }

    /**
     * Matches Chromium QuotaManager {@code buckets.storage_key} values such as
     * {@code https://claude.ai/}, {@code https://chatgpt.com/^0https://chatgpt.com}.
     */
    public static boolean matchesStorageKey(String storageKey, Collection<String> domains) {
        if (storageKey == null || domains == null || domains.isEmpty()) {
            return false;
        }
        String raw = storageKey.trim().toLowerCase(Locale.ROOT);
        // Check both primary origin and any partitioned top-level site after '^0' / '^'
        int pos = 0;
        while (pos < raw.length()) {
            int scheme = raw.indexOf("://", pos);
            if (scheme < 0) {
                break;
            }
            int hostStart = scheme + 3;
            int hostEnd = hostStart;
            while (hostEnd < raw.length()) {
                char c = raw.charAt(hostEnd);
                if (c == '/' || c == ':' || c == '^' || c == '?' || c == '#' || c <= ' ') {
                    break;
                }
                hostEnd++;
            }
            if (hostEnd > hostStart) {
                String host = raw.substring(hostStart, hostEnd);
                if (hostMatchesAny(host, domains)) {
                    return true;
                }
            }
            pos = Math.max(hostEnd, hostStart + 1);
        }
        return false;
    }

    /**
     * Matches Firefox/Gecko {@code storage/default/} origin directory names, including Total
     * Cookie Protection partitioned storage buckets such as:
     * <ul>
     *   <li>{@code https+++claude.ai}</li>
     *   <li>{@code https+++auth.anthropic.com+443}</li>
     *   <li>{@code https+++challenges.cloudflare.com^partitionKey=%28https%2Cclaude.ai%29}</li>
     * </ul>
     * Rejects suffix spoofs like {@code https+++evilclaude.ai}.
     */
    public static boolean matchesGeckoStorageDir(String dirName, Collection<String> domains) {
        if (dirName == null || domains == null || domains.isEmpty()) {
            return false;
        }
        String raw = dirName.trim().toLowerCase(Locale.ROOT);
        String originPart = raw;
        String attrPart = "";
        int caret = raw.indexOf('^');
        if (caret >= 0) {
            originPart = raw.substring(0, caret);
            attrPart = raw.substring(caret + 1);
        }
        String rest = "";
        if (originPart.startsWith("https+++")) {
            rest = originPart.substring(8);
        } else if (originPart.startsWith("http+++")) {
            rest = originPart.substring(7);
        } else {
            return false;
        }
        int plusPort = rest.indexOf('+');
        String host = plusPort > 0 ? rest.substring(0, plusPort) : rest;
        if (hostMatchesAny(host, domains)) {
            return true;
        }
        if (!attrPart.isEmpty()) {
            String partHost = extractGeckoPartitionHost(attrPart);
            if (!partHost.isEmpty() && hostMatchesAny(partHost, domains)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Matches a Firefox/Gecko {@code moz_cookies} row by either its direct {@code host} column
     * or its Total Cookie Protection {@code originAttributes} {@code partitionKey=(https,<host>)}.
     */
    public static boolean matchesGeckoCookieRow(String host, String originAttributes,
                                                Collection<String> domains) {
        if (domains == null || domains.isEmpty()) {
            return false;
        }
        if (hostMatchesAny(host, domains)) {
            return true;
        }
        if (originAttributes != null && !originAttributes.isEmpty()) {
            String partHost = extractGeckoPartitionHost(originAttributes.toLowerCase(Locale.ROOT));
            if (!partHost.isEmpty() && hostMatchesAny(partHost, domains)) {
                return true;
            }
        }
        return false;
    }

    /** Extracts top-level site host from Gecko {@code partitionKey=(https,host)} or URL-encoded form. */
    static String extractGeckoPartitionHost(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String s = raw.replace("%28", "(").replace("%29", ")")
                .replace("%2c", ",").replace("%3a", ":");
        int pk = s.indexOf("partitionkey=(");
        if (pk < 0) {
            return "";
        }
        int start = pk + "partitionkey=(".length();
        int end = s.indexOf(')', start);
        String inner = end > start ? s.substring(start, end) : s.substring(start);
        String[] parts = inner.split(",");
        if (parts.length >= 2) {
            String host = parts[1].trim();
            int colon = host.indexOf(':');
            if (colon > 0) {
                host = host.substring(0, colon);
            }
            return host;
        }
        return "";
    }

    /**
     * Strict zero-placeholder output verifier for {@code DataClean.cleanCommand}:
     * requires {@code DONE}, at least one {@code CLEAR ... rc=0}, zero residual sandbox/external
     * files, zero residual cookies, zero residual domain web-storage entries, and zero residual
     * rebirth state (telemetry spool / lastip / lock).
     */
    public static boolean verifyCleanOutput(String out) {
        if (out == null || !out.contains("DONE")) {
            return false;
        }
        boolean sawClear = false;
        for (String raw : out.split("\\n")) {
            String line = raw.trim();
            if (line.startsWith("CLEAR ")) {
                sawClear = true;
                if (!line.contains("rc=0")) {
                    return false;
                }
            } else if (line.startsWith("INTERNAL ")) {
                if (!line.contains("ce=0 ") || !line.contains(" de=0 ")
                        || !line.endsWith("ext=0")) {
                    return false;
                }
            } else if (line.startsWith("BROWSER_CLEAN ")) {
                if (!line.contains("COOKIES_REMAIN=0")) {
                    return false;
                }
            } else if (line.startsWith("WEBSTORAGE_CLEAN ")) {
                if (!line.contains("WEB_STORAGE_REMAIN=0")) {
                    return false;
                }
            } else if (line.startsWith("REBIRTH_STATE ")) {
                if (!line.contains("REBIRTH_STATE_REMAIN=0")) {
                    return false;
                }
            }
        }
        return sawClear;
    }

    /**
     * Verifies standalone surgical browser-only cleanup (used on snapshot restore to prevent
     * cross-account OAuth cookie contamination while preserving all non-target websites).
     * Requires {@code DONE} and zero residual target cookies / web-storage across all touched DBs.
     */
    public static boolean verifyBrowserCleanOutput(String out) {
        if (out == null || !out.contains("DONE")) {
            return false;
        }
        for (String raw : out.split("\\n")) {
            String line = raw.trim();
            if (line.startsWith("BROWSER_CLEAN ")) {
                if (!line.contains("COOKIES_REMAIN=0")) {
                    return false;
                }
            } else if (line.startsWith("WEBSTORAGE_CLEAN ")) {
                if (!line.contains("WEB_STORAGE_REMAIN=0")) {
                    return false;
                }
            }
        }
        return true;
    }
}
