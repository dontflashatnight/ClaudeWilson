package com.walter.claudewilson.model;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Classifies a target {@link RiskModel} into the 6 orthogonal Diagnostic dimensions:
 * <ol>
 *   <li>{@link #DIM_STEALTH}: Stealth &amp; Footprint (target residue, su/packages/mounts/debug).</li>
 *   <li>{@link #DIM_INTEGRITY}: Integrity &amp; Hardware (Verified Boot, SELinux, StrongBox, TLS, server boundaries).</li>
 *   <li>{@link #DIM_NETLOC}: Network &amp; Location (dual-layer location, mock/GNSS, VPN/proxy, IPv6).</li>
 *   <li>{@link #DIM_IDENTITY}: Local Identity Chain (device IDs, Segment, Sift, Statsig, Sentry, Datadog, Firebase FID).</li>
 *   <li>{@link #DIM_ACCOUNT}: Account &amp; Session Artifacts (Play country, cookies, trusted device, country_code_hint).</li>
 *   <li>{@link #DIM_PERMS}: Permissions &amp; Sensors (runtime permissions, target process state, version audit).</li>
 * </ol>
 *
 * <p>Deliberately excludes region-control fields owned by PersonaPanel and historical Firelog
 * upload rows owned by the Persona-Match Ledger so nothing is duplicated across surfaces.
 */
public final class DiagnosticClassifier {

    public static final String DIM_STEALTH = "stealth";
    public static final String DIM_INTEGRITY = "integrity";
    public static final String DIM_NETLOC = "netloc";
    public static final String DIM_IDENTITY = "identity";
    public static final String DIM_ACCOUNT = "account";
    public static final String DIM_PERMS = "perms";

    public static final String ST_OK = "OK";
    public static final String ST_WARN = "WARN";
    public static final String ST_RISK = "RISK";
    public static final String ST_BOUNDARY = "BOUNDARY";
    public static final String ST_SILENT = "SILENT";

    public static final List<String> ALL_DIMS = Collections.unmodifiableList(Arrays.asList(
            DIM_STEALTH, DIM_INTEGRITY, DIM_NETLOC, DIM_IDENTITY, DIM_ACCOUNT, DIM_PERMS));

    private static final Set<String> EXCLUDED_IDS = Collections.unmodifiableSet(
            new LinkedHashSet<String>(Arrays.asList(
                    "system.sim_operator", "system.sim_iso", "system.network_iso",
                    "system.carrier", "system.timezone", "system.tz_offset",
                    "system.sales_code", "system.locale", "system.product_locale",
                    "system.build", "system.sim_carrier_id",
                    "target.payload.cc_hint",
                    "target.locale", "target.tz", "target.simop", "target.simiso",
                    "target.carrier", "target.build", "target.build_parts", "target.sdk",
                    "transport.datatransport.country", "transport.datatransport.locale",
                    "transport.datatransport.mcc", "transport.datatransport.tz",
                    "transport.datatransport.fingerprint", "transport.datatransport.build_parts",
                    "transport.datatransport.net_type", "transport.datatransport.mobile_subtype",
                    "transport.datatransport.os_build",
                    "sdk.firebase.country", "sdk.firebase.locale", "sdk.firebase.mcc",
                    "sdk.firebase.tz", "sdk.firebase.fingerprint")));

    private DiagnosticClassifier() {
    }

    public static final class Entry {
        public final CheckItem item;
        public final String dimension;
        public final String status;
        public final boolean isIdentity;

        public Entry(CheckItem item, String dimension, String status, boolean isIdentity) {
            this.item = item;
            this.dimension = dimension;
            this.status = status;
            this.isIdentity = isIdentity;
        }
    }

    public static final class DimensionGroup {
        public final String id;
        public final List<Entry> entries;
        public final int riskCount;
        public final int warnCount;
        public final int boundaryCount;
        public final int okCount;

        public DimensionGroup(String id, List<Entry> entries,
                              int riskCount, int warnCount, int boundaryCount, int okCount) {
            this.id = id;
            this.entries = Collections.unmodifiableList(entries);
            this.riskCount = riskCount;
            this.warnCount = warnCount;
            this.boundaryCount = boundaryCount;
            this.okCount = okCount;
        }
    }

    public static Map<String, DimensionGroup> classify(RiskModel model) {
        Map<String, List<Entry>> buckets = new LinkedHashMap<String, List<Entry>>();
        for (String dim : ALL_DIMS) {
            buckets.put(dim, new ArrayList<Entry>());
        }
        if (model != null) {
            CheckItem keystoreModule = model.item("integrity.keystore_module");
            for (String channel : model.channels()) {
                for (CheckItem item : model.items(channel)) {
                    if (item == null || EXCLUDED_IDS.contains(item.id())) {
                        continue;
                    }
                    String dim = dimensionFor(item);
                    String st = statusFor(item, dim, keystoreModule);
                    boolean isId = isIdentityItem(item);
                    buckets.get(dim).add(new Entry(item, dim, st, isId));
                }
            }
        }
        Map<String, DimensionGroup> out = new LinkedHashMap<String, DimensionGroup>();
        for (String dim : ALL_DIMS) {
            List<Entry> list = buckets.get(dim);
            int risk = 0;
            int warn = 0;
            int boundary = 0;
            int ok = 0;
            for (Entry e : list) {
                if (ST_RISK.equals(e.status)) {
                    risk++;
                } else if (ST_WARN.equals(e.status)) {
                    warn++;
                } else if (ST_BOUNDARY.equals(e.status)) {
                    boundary++;
                } else {
                    ok++;
                }
            }
            out.put(dim, new DimensionGroup(dim, list, risk, warn, boundary, ok));
        }
        return out;
    }

    public static String dimensionFor(CheckItem item) {
        String id = item.id();
        String ch = item.channel();
        if (id.startsWith("target.su.") || "system.build_tags".equals(id)) {
            return DIM_STEALTH;
        }
        if ("integrity".equals(ch)) {
            return DIM_INTEGRITY;
        }
        if ("location".equals(ch) || "target.network_view".equals(id)
                || "target.network_addresses".equals(id) || "target.ipv6_spoof".equals(id)
                || "target.wifi_caps".equals(id)) {
            return DIM_NETLOC;
        }
        if ("identity".equals(ch) || "system.android_id".equals(id) || "target.aid".equals(id)
                || "target.widevine".equals(id)) {
            return DIM_IDENTITY;
        }
        if ("account".equals(ch) || "transport".equals(ch)
                || "target.data.country_hint".equals(id)) {
            return DIM_ACCOUNT;
        }
        if ("permission".equals(ch) || "target.state".equals(id) || "target.version".equals(id)
                || "target.companion_duet".equals(id)) {
            return DIM_PERMS;
        }
        return DIM_STEALTH;
    }

    public static boolean isIdentityItem(CheckItem item) {
        String id = item.id();
        if ("sdk.datadog.play_country".equals(id) || "sdk.statsig.locale".equals(id)
                || "sdk.revenuecat.storefront".equals(id) || "sdk.datadog.rum_switch".equals(id)) {
            return false;
        }
        return "identity".equals(item.channel())
                || "system.android_id".equals(id)
                || "target.aid".equals(id)
                || "account.local_handle".equals(id);
    }

    private static boolean isT2KeystoreReady(CheckItem km) {
        if (km == null || !km.isRead()) {
            return false;
        }
        String v = km.value() == null ? "" : km.value().toLowerCase(Locale.ROOT);
        if (v.contains("module=none") || v.contains("daemon=dead")
                || v.contains("daemon-stopped") || !v.contains("keybox=present")) {
            return false;
        }
        if (!(v.contains("claude=gen") || v.contains("teesim_cfg=present"))) {
            return false;
        }
        return !isT2KeyboxInvalid(km);
    }

    private static boolean isT2KeyboxInvalid(CheckItem km) {
        if (km == null || !km.isRead()) {
            return false;
        }
        String v = km.value() == null ? "" : km.value().toLowerCase(Locale.ROOT);
        if (v.contains("native-tee-direct")) {
            return false;
        }
        return v.contains("keybox-expired") || v.contains("kb_state=expired")
                || v.contains("keybox-aosp-sw") || v.contains("kb_state=aosp-sw");
    }

    private static boolean isT2MismatchRisk(CheckItem km) {
        if (km == null || !km.isRead()) {
            return false;
        }
        String v = km.value() == null ? "" : km.value().toLowerCase(Locale.ROOT);
        return v.contains("tier2-mismatch-risk");
    }

    private static String statusFor(CheckItem item, String dim, CheckItem keystoreModule) {
        String id = item.id();
        CheckItem.Verdict v = item.verdict();
        if (v == CheckItem.Verdict.CONFLICT) {
            return ST_RISK;
        }
        // Play Integrity token/verdict is dynamically resolved by intact native TEE or v1.0.32
        // TEE Level 2 self-issued/imported valid keybox; only remains a boundary when uncovered.
        if ("integrity.play_token".equals(id) || "integrity.verdict".equals(id)) {
            if (keystoreModule != null && keystoreModule.isRead()) {
                String kmv = keystoreModule.value() == null ? ""
                        : keystoreModule.value().toLowerCase(Locale.ROOT);
                if (kmv.contains("native-tee-direct") || isT2KeystoreReady(keystoreModule)) {
                    return ST_OK;
                }
                if (isT2KeyboxInvalid(keystoreModule)) {
                    return ST_RISK;
                }
            }
            return ST_BOUNDARY;
        }
        if (v == CheckItem.Verdict.BOUNDARY
                || item.writable() == CheckItem.Writable.BOUNDARY
                || item.coverage() == CheckItem.Coverage.SERVER_ONLY) {
            return ST_BOUNDARY;
        }
        // In zero-residue mode, target self-check files (hookcheck.txt) are deliberately disabled.
        // An unread self-check item is silent by design, not a warning requiring user action.
        if (!item.isRead()) {
            return ST_SILENT;
        }
        String val = item.value() == null ? "" : item.value().toLowerCase(Locale.ROOT);
        // Evaluate real risk/warning conditions even on stopped-process snapshots so genuine root
        // leaks are never masked when the target stops.
        if (DIM_STEALTH.equals(dim)) {
            if ((id.startsWith("target.su.") && !val.startsWith("0/") && !"clean".equals(val))
                    || ("system.build_tags".equals(id) && !val.contains("release-keys"))) {
                return ST_RISK;
            }
        }
        if (DIM_INTEGRITY.equals(dim)) {
            if ("integrity.keystore_module".equals(id)) {
                if (val.contains("native-tee-direct")) {
                    return ST_OK;
                }
                if (val.contains("daemon-stopped") || val.contains("daemon=dead")) {
                    return ST_WARN;
                }
                if (val.contains("keybox-expired") || val.contains("kb_state=expired")
                        || val.contains("keybox-aosp-sw") || val.contains("kb_state=aosp-sw")) {
                    return ST_RISK;
                }
                if (val.contains("tier2-mismatch-risk") || val.contains("keybox-expiring-soon")
                        || val.contains("kb_state=expiring") || val.contains("keybox=absent")
                        || val.contains("keybox=missing")) {
                    return ST_WARN;
                }
                return ST_OK;
            }
            if ("integrity.boot".equals(id)) {
                boolean nativeGreen = val.contains("vbstate=green")
                        && !val.contains("flash.locked=0")
                        && !val.contains("device_state=unlocked");
                if (nativeGreen || isT2KeystoreReady(keystoreModule)) {
                    return ST_OK;
                }
                if (isT2KeyboxInvalid(keystoreModule)) {
                    return ST_RISK;
                }
                return ST_WARN;
            }
            if ("integrity.attestation".equals(id)) {
                if ("unavailable".equals(val)) {
                    return isT2KeystoreReady(keystoreModule) ? ST_OK : ST_BOUNDARY;
                }
                if (isT2KeyboxInvalid(keystoreModule)) {
                    return ST_RISK;
                }
                if (isT2KeystoreReady(keystoreModule)) {
                    return ST_OK;
                }
                if (isT2MismatchRisk(keystoreModule)) {
                    return ST_WARN;
                }
                boolean nativeVerified = (val.contains("boot=0") || val.contains("boot=verified"))
                        && val.contains("locked=true");
                return nativeVerified ? ST_OK : ST_WARN;
            }
            if ("integrity.selinux".equals(id)) {
                if (val.contains("permissive") || "0".equals(val.trim())) {
                    return ST_RISK;
                }
                if (val.contains("enforcing") || "1".equals(val.trim())) {
                    return ST_OK;
                }
                return ST_WARN;
            }
            if ("integrity.strongbox".equals(id)) {
                return "absent".equals(val.trim()) ? ST_BOUNDARY : ST_OK;
            }
            if ("integrity.play_store".equals(id) || "integrity.gms".equals(id)) {
                return "present".equals(val.trim()) ? ST_OK : ST_WARN;
            }
            if ("integrity.tls".equals(id)) {
                return "exposed".equals(val.trim()) ? ST_BOUNDARY : ST_OK;
            }
            if ("integrity.installer".equals(id)) {
                return ST_OK;
            }
        }
        if (DIM_NETLOC.equals(dim)) {
            if ("location.mock".equals(id) && "mock".equals(val.trim())) {
                return ST_RISK;
            }
            if ("location.appops".equals(id)
                    && (val.contains("=allow") || val.contains("=foreground"))) {
                return ST_WARN;
            }
        }
        if (DIM_IDENTITY.equals(dim)) {
            if ("sdk.revenuecat.storefront".equals(id)) {
                String c = val.trim();
                if ("cn".equals(c) || "hk".equals(c) || "mo".equals(c) || "ru".equals(c)
                        || "by".equals(c) || "kp".equals(c) || "ir".equals(c) || "cu".equals(c)) {
                    return ST_WARN;
                }
            }
        }
        if (DIM_PERMS.equals(dim) && id.startsWith("permission.")) {
            // DETECT_SCREEN_CAPTURE is an Android 14+ install-time normal permission
            // automatically granted to every declaring app; it does not record the screen.
            if (!"permission.screen_capture".equals(id)
                    && (val.contains("granted") || val.contains("allow")
                            || val.contains("approximate"))) {
                return ST_WARN;
            }
        }
        // Clean snapshots captured before the target stopped are stale-silent (muted), not warnings.
        if (item.isStale()) {
            return ST_SILENT;
        }
        return ST_OK;
    }
}
