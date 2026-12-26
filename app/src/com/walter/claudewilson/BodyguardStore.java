package com.walter.claudewilson;

import android.content.Context;
import android.content.SharedPreferences;

import com.walter.claudewilson.model.BodyguardPolicy;
import com.walter.claudewilson.model.IpGuardPolicy;
import com.walter.claudewilson.platform.Diag;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Loads the static audited Bodyguard allowlist asset ({@code catalog/bodyguard-allowlist.json})
 * and persists per-space Bodyguard mode (default {@link BodyguardPolicy#MODE_OBSERVE}),
 * reversible user whitelist additions, and process lock state.
 */
final class BodyguardStore {
    private static final String ASSET = "catalog/bodyguard-allowlist.json";
    private static final String PREFS = "bodyguard";
    private static final String MODE_PREFIX = "mode.";
    private static final String WHITELIST_PREFIX = "whitelist.";
    private static final String LOCKED_PREFIX = "locked.";
    private static final String LOCK_REASON_PREFIX = "lock_reason.";
    private static final String IP_DROP_PREFIX = "ip_drop.";
    private static final String IP_REST_PREFIX = "ip_rest.";
    private static final String IP_DRIFT_PREFIX = "ip_drift.";
    private static final String IP_SAME_CC_PREFIX = "ip_same_cc.";
    private static final String IP_POLL_PREFIX = "ip_poll.";

    private static volatile Map<String, BodyguardPolicy.TargetBaseline> cachedBaselines;
    private static final java.util.concurrent.ConcurrentHashMap<String, String> PAYLOAD_CACHE =
            new java.util.concurrent.ConcurrentHashMap<String, String>();

    private BodyguardStore() {
    }

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getApplicationContext().getSharedPreferences(PREFS, 0);
    }

    /** Mode defaults to OBSERVE on first upgrade (per user decision). */
    static String mode(Context ctx, String userId) {
        String u = userId == null || userId.isEmpty() ? "0" : userId;
        return BodyguardPolicy.normalizeMode(
                prefs(ctx).getString(MODE_PREFIX + u, BodyguardPolicy.MODE_OBSERVE));
    }

    static void setMode(Context ctx, String userId, String mode) {
        String u = userId == null || userId.isEmpty() ? "0" : userId;
        prefs(ctx).edit().putString(MODE_PREFIX + u, BodyguardPolicy.normalizeMode(mode)).apply();
        PAYLOAD_CACHE.clear();
    }

    static boolean isLocked(Context ctx, String targetId) {
        if (targetId == null || targetId.isEmpty()) {
            return false;
        }
        return prefs(ctx).getBoolean(LOCKED_PREFIX + targetId, false);
    }

    /** True when {@code target} or any companion target in its vendor group is locked. */
    static boolean isLockedGroup(Context ctx, com.walter.claudewilson.model.TargetSpec target) {
        if (target == null) return false;
        if (isLocked(ctx, target.id())) return true;
        for (com.walter.claudewilson.model.TargetSpec comp
                : com.walter.claudewilson.model.TargetRegistry.companions(target)) {
            if (isLocked(ctx, comp.id())) return true;
        }
        return false;
    }

    /** Returns the primary lock reason, falling back to the first locked companion's reason. */
    static String lockReasonGroup(Context ctx, com.walter.claudewilson.model.TargetSpec target) {
        if (target == null) return "";
        if (isLocked(ctx, target.id())) {
            String r = lockReason(ctx, target.id());
            if (!r.isEmpty()) return r;
        }
        for (com.walter.claudewilson.model.TargetSpec comp
                : com.walter.claudewilson.model.TargetRegistry.companions(target)) {
            if (isLocked(ctx, comp.id())) {
                String r = lockReason(ctx, comp.id());
                if (!r.isEmpty()) return r;
            }
        }
        return lockReason(ctx, target.id());
    }

    /** Updates lock state on {@code target} and all its companions together. */
    static void setLockedGroup(Context ctx, com.walter.claudewilson.model.TargetSpec target,
                               boolean locked) {
        if (target == null) return;
        setLocked(ctx, target.id(), locked);
        for (com.walter.claudewilson.model.TargetSpec comp
                : com.walter.claudewilson.model.TargetRegistry.companions(target)) {
            setLocked(ctx, comp.id(), locked);
        }
    }

    /** Adds a user-whitelisted signal to {@code target} and all its companions. */
    static void addWhitelistGroup(Context ctx, com.walter.claudewilson.model.TargetSpec target,
                                  String gate, String signalKey) {
        if (target == null) return;
        addWhitelist(ctx, target.id(), gate, signalKey);
        for (com.walter.claudewilson.model.TargetSpec comp
                : com.walter.claudewilson.model.TargetRegistry.companions(target)) {
            addWhitelist(ctx, comp.id(), gate, signalKey);
        }
    }

    /** Removes a user-whitelisted signal from {@code target} and all its companions. */
    static void removeWhitelistGroup(Context ctx, com.walter.claudewilson.model.TargetSpec target,
                                     String signalKey) {
        if (target == null) return;
        removeWhitelist(ctx, target.id(), signalKey);
        for (com.walter.claudewilson.model.TargetSpec comp
                : com.walter.claudewilson.model.TargetRegistry.companions(target)) {
            removeWhitelist(ctx, comp.id(), signalKey);
        }
    }

    static void setLocked(Context ctx, String targetId, boolean locked) {
        if (targetId == null || targetId.isEmpty()) {
            return;
        }
        SharedPreferences.Editor ed = prefs(ctx).edit().putBoolean(LOCKED_PREFIX + targetId, locked);
        if (!locked) {
            ed.remove(LOCK_REASON_PREFIX + targetId);
        }
        ed.apply();
    }

    static String lockReason(Context ctx, String targetId) {
        if (targetId == null || targetId.isEmpty()) {
            return "";
        }
        return prefs(ctx).getString(LOCK_REASON_PREFIX + targetId, "");
    }

    static void setLockReason(Context ctx, String targetId, String signalKey) {
        if (targetId == null || targetId.isEmpty()) {
            return;
        }
        String clean = signalKey == null ? "" : signalKey.trim();
        prefs(ctx).edit().putString(LOCK_REASON_PREFIX + targetId, clean).apply();
    }

    /** Returns per-space IP Protection settings, defaulting to user-approved defaults. */
    static IpGuardPolicy.Config ipGuardConfig(Context ctx, String userId) {
        String u = userId == null || userId.isEmpty() ? "0" : userId;
        SharedPreferences p = prefs(ctx);
        boolean killOnDrop = p.getBoolean(IP_DROP_PREFIX + u, IpGuardPolicy.DEFAULT_KILL_ON_DROP);
        boolean killOnRest = p.getBoolean(IP_REST_PREFIX + u, IpGuardPolicy.DEFAULT_KILL_ON_RESTRICTED);
        String drift = IpGuardPolicy.normalizeDriftPolicy(
                p.getString(IP_DRIFT_PREFIX + u, IpGuardPolicy.DEFAULT_DRIFT_POLICY));
        String sameCc = IpGuardPolicy.normalizeSameCountryPolicy(
                p.getString(IP_SAME_CC_PREFIX + u, IpGuardPolicy.DEFAULT_SAME_COUNTRY_POLICY));
        boolean pollMin = p.getBoolean(IP_POLL_PREFIX + u, IpGuardPolicy.DEFAULT_POLL_EVERY_MIN);
        return new IpGuardPolicy.Config(killOnDrop, killOnRest, drift, sameCc, pollMin);
    }

    static void setIpGuardConfig(Context ctx, String userId, IpGuardPolicy.Config cfg) {
        String u = userId == null || userId.isEmpty() ? "0" : userId;
        IpGuardPolicy.Config c = cfg == null ? IpGuardPolicy.Config.defaults() : cfg;
        prefs(ctx).edit()
                .putBoolean(IP_DROP_PREFIX + u, c.killOnDrop)
                .putBoolean(IP_REST_PREFIX + u, c.killOnRestricted)
                .putString(IP_DRIFT_PREFIX + u, c.driftPolicy)
                .putString(IP_SAME_CC_PREFIX + u, c.sameCountryPolicy)
                .putBoolean(IP_POLL_PREFIX + u, c.pollEveryMin)
                .apply();
        PAYLOAD_CACHE.clear();
    }

    /** Adds a user-whitelisted signal for {@code targetId} (reversible via {@link #removeWhitelist}). */
    static void addWhitelist(Context ctx, String targetId, String gate, String signalKey) {
        if (targetId == null || signalKey == null || signalKey.trim().isEmpty()) {
            return;
        }
        String g = (gate == null || gate.trim().isEmpty())
                ? BodyguardPolicy.GATE_TRIPWIRE_API : gate.trim();
        String k = signalKey.trim();
        SharedPreferences p = prefs(ctx);
        Set<String> cur = new LinkedHashSet<String>(
                p.getStringSet(WHITELIST_PREFIX + targetId, Collections.<String>emptySet()));
        cur.add(g + "|" + k);
        p.edit().putStringSet(WHITELIST_PREFIX + targetId, cur).apply();
        PAYLOAD_CACHE.clear();
    }

    /** Removes a previously user-whitelisted signal. */
    static void removeWhitelist(Context ctx, String targetId, String signalKey) {
        if (targetId == null || signalKey == null) {
            return;
        }
        String k = signalKey.trim();
        SharedPreferences p = prefs(ctx);
        Set<String> cur = new LinkedHashSet<String>(
                p.getStringSet(WHITELIST_PREFIX + targetId, Collections.<String>emptySet()));
        Set<String> next = new LinkedHashSet<String>();
        for (String row : cur) {
            int bar = row.indexOf('|');
            String rowKey = bar >= 0 ? row.substring(bar + 1) : row;
            if (!k.equals(rowKey)) {
                next.add(row);
            }
        }
        p.edit().putStringSet(WHITELIST_PREFIX + targetId, next).apply();
        PAYLOAD_CACHE.clear();
    }

    /** Returns custom user-whitelisted entries for {@code targetId}. */
    static List<BodyguardPolicy.SignalEntry> customWhitelist(Context ctx, String targetId,
                                                             String versionLabel) {
        List<BodyguardPolicy.SignalEntry> out = new ArrayList<BodyguardPolicy.SignalEntry>();
        if (targetId == null || targetId.isEmpty()) {
            return out;
        }
        Set<String> raw = prefs(ctx).getStringSet(
                WHITELIST_PREFIX + targetId, Collections.<String>emptySet());
        for (String row : raw) {
            int bar = row.indexOf('|');
            String gate = bar > 0 ? row.substring(0, bar) : BodyguardPolicy.GATE_TRIPWIRE_API;
            String key = bar >= 0 ? row.substring(bar + 1) : row;
            if (!key.isEmpty()) {
                out.add(new BodyguardPolicy.SignalEntry(
                        key, gate, BodyguardPolicy.STATUS_CUSTOM, "user",
                        versionLabel == null ? "" : versionLabel, true));
            }
        }
        return out;
    }

    /** Returns combined custom whitelist (first) + static audited baseline for {@code targetId}. */
    static BodyguardPolicy.TargetBaseline baselineWithCustom(Context ctx, String targetId) {
        BodyguardPolicy.TargetBaseline base = staticBaseline(ctx, targetId);
        String ver = base.versionCode > 0 ? String.valueOf(base.versionCode) : base.versionName;
        List<BodyguardPolicy.SignalEntry> custom = customWhitelist(ctx, targetId, ver);
        if (custom.isEmpty()) {
            return base;
        }
        List<BodyguardPolicy.SignalEntry> merged =
                new ArrayList<BodyguardPolicy.SignalEntry>(custom.size() + base.entries.size());
        merged.addAll(custom);
        merged.addAll(base.entries);
        return new BodyguardPolicy.TargetBaseline(
                base.targetId, base.versionCode, base.versionName, merged);
    }

    /**
     * Serializes the active Bodyguard mode + static baseline + reversible user whitelist into a
     * compact JSON object embedded in the per-target {@code HookConfig} file.
     */
    static String payloadJson(Context ctx, String targetId, String userId) {
        String key = (targetId == null ? "" : targetId) + "|" + (userId == null ? "0" : userId);
        String cached = PAYLOAD_CACHE.get(key);
        if (cached != null) {
            return cached;
        }
        try {
            String activeMode = mode(ctx, userId);
            BodyguardPolicy.TargetBaseline base = baselineWithCustom(ctx, targetId);
            JSONObject obj = new JSONObject();
            obj.put("mode", activeMode);
            obj.put("version", base.versionCode > 0 ? String.valueOf(base.versionCode) : base.versionName);

            JSONArray telemetry = new JSONArray();
            JSONArray props = new JSONArray();
            JSONArray settings = new JSONArray();
            JSONArray apis = new JSONArray();
            JSONArray paths = new JSONArray();
            JSONArray hosts = new JSONArray();
            JSONArray custom = new JSONArray();

            for (BodyguardPolicy.SignalEntry e : base.entries) {
                if (BodyguardPolicy.STATUS_TRIPWIRE.equals(e.status) && !e.custom) {
                    continue;
                }
                if (e.custom) {
                    custom.put(e.key);
                }
                String k = e.key;
                if (BodyguardPolicy.GATE_TELEMETRY_KEY.equals(e.gate)) {
                    telemetry.put(k.startsWith("meta:") ? k.substring(5) : k);
                } else if (BodyguardPolicy.GATE_SYS_PROP.equals(e.gate)) {
                    props.put(k.startsWith("prop:") ? k.substring(5) : k);
                } else if (BodyguardPolicy.GATE_SETTINGS_KEY.equals(e.gate)) {
                    settings.put(k.startsWith("settings:") ? k.substring(9) : k);
                } else if (BodyguardPolicy.GATE_SENSITIVE_PATH.equals(e.gate)) {
                    paths.put(k.startsWith("path:") ? k.substring(5) : k);
                } else if (BodyguardPolicy.GATE_EGRESS_HOST.equals(e.gate)) {
                    hosts.put(k.startsWith("host:") ? k.substring(5) : k);
                } else {
                    apis.put(k.startsWith("api:") ? k.substring(4) : k);
                }
            }
            obj.put("allowTelemetry", telemetry);
            obj.put("allowProps", props);
            obj.put("allowSettings", settings);
            obj.put("allowApis", apis);
            obj.put("allowPaths", paths);
            obj.put("allowHosts", hosts);
            obj.put("allowCustom", custom);
            obj.put("ipKillOnDrop", ipGuardConfig(ctx, userId).killOnDrop);
            String json = obj.toString();
            PAYLOAD_CACHE.put(key, json);
            return json;
        } catch (Throwable t) {
            Diag.warn("bodyguard", "payloadJson failed", t);
            return "{\"mode\":\"OFF\"}";
        }
    }

    static BodyguardPolicy.TargetBaseline staticBaseline(Context ctx, String targetId) {
        Map<String, BodyguardPolicy.TargetBaseline> map = loadAll(ctx);
        BodyguardPolicy.TargetBaseline found = targetId == null ? null : map.get(targetId);
        if (found != null) {
            return found;
        }
        return new BodyguardPolicy.TargetBaseline(
                targetId == null ? "" : targetId, 0L, "",
                Collections.<BodyguardPolicy.SignalEntry>emptyList());
    }

    private static Map<String, BodyguardPolicy.TargetBaseline> loadAll(Context ctx) {
        Map<String, BodyguardPolicy.TargetBaseline> snap = cachedBaselines;
        if (snap != null) {
            return snap;
        }
        synchronized (BodyguardStore.class) {
            if (cachedBaselines != null) {
                return cachedBaselines;
            }
            Map<String, BodyguardPolicy.TargetBaseline> parsed =
                    new LinkedHashMap<String, BodyguardPolicy.TargetBaseline>();
            try (InputStream in = ctx.getApplicationContext().getAssets().open(ASSET)) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream(8192);
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) >= 0) {
                    bos.write(buf, 0, n);
                }
                JSONObject root = new JSONObject(new String(bos.toByteArray(), StandardCharsets.UTF_8));
                JSONObject targets = root.optJSONObject("targets");
                if (targets != null) {
                    java.util.Iterator<String> keys = targets.keys();
                    while (keys.hasNext()) {
                        String tid = keys.next();
                        JSONObject t = targets.optJSONObject(tid);
                        if (t == null) {
                            continue;
                        }
                        long vc = t.optLong("version_code", 0L);
                        String vn = t.optString("version_name", "");
                        String verLabel = vc > 0 ? String.valueOf(vc) : vn;
                        JSONArray arr = t.optJSONArray("signals");
                        List<BodyguardPolicy.SignalEntry> entries =
                                new ArrayList<BodyguardPolicy.SignalEntry>();
                        if (arr != null) {
                            for (int i = 0; i < arr.length(); i++) {
                                JSONArray row = arr.optJSONArray(i);
                                if (row == null || row.length() < 4) {
                                    continue;
                                }
                                entries.add(new BodyguardPolicy.SignalEntry(
                                        row.optString(0, ""),
                                        row.optString(1, BodyguardPolicy.GATE_TRIPWIRE_API),
                                        row.optString(2, BodyguardPolicy.STATUS_EXEMPT),
                                        row.optString(3, ""),
                                        verLabel,
                                        false));
                            }
                        }
                        parsed.put(tid, new BodyguardPolicy.TargetBaseline(tid, vc, vn, entries));
                    }
                }
            } catch (Throwable t) {
                Diag.warn("bodyguard", "cannot load " + ASSET, t);
            }
            cachedBaselines = Collections.unmodifiableMap(parsed);
            return cachedBaselines;
        }
    }
}
