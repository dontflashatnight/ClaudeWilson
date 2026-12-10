package com.walter.claudewilson.model;

import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Decides whether a physical SIM belongs to a non-restricted country and may keep its genuine
 * SIM operator trio ({@code MCC/MNC}, {@code ISO}, carrier name) instead of being spoofed.
 *
 * <p>Fail-closed by design: an unreadable catalog, a missing or malformed operator code, a
 * restricted country/MCC on the active card, or a restricted peer slot on a dual-SIM device all
 * return {@code preserveRealSim = false} so the persona spoofing path runs unchanged.
 */
public final class SimPolicy {

    public static final String REASON_PRESERVED = "preserved";
    public static final String REASON_DISABLED = "disabled";
    public static final String REASON_MISSING_CATALOG = "missing-catalog";
    public static final String REASON_NO_SIM = "no-sim";
    public static final String REASON_INVALID_OPERATOR = "invalid-operator";
    public static final String REASON_RESTRICTED_SIM = "restricted-sim";
    public static final String REASON_RESTRICTED_PEER = "restricted-peer-slot";

    private SimPolicy() {
    }

    public static final class Decision {
        public final boolean preserveRealSim;
        public final boolean simEligible;
        public final String reason;
        public final String resolvedOp;
        public final String resolvedIso;
        public final String resolvedCarrier;

        private Decision(boolean preserveRealSim, boolean simEligible, String reason,
                         String resolvedOp, String resolvedIso, String resolvedCarrier) {
            this.preserveRealSim = preserveRealSim;
            this.simEligible = simEligible;
            this.reason = reason;
            this.resolvedOp = resolvedOp;
            this.resolvedIso = resolvedIso;
            this.resolvedCarrier = resolvedCarrier;
        }
    }

    /**
     * True when {@code iso} appears in {@code catalog/restricted-regions.txt} for the given
     * target (or for {@code all} / {@code conservative} scopes).
     */
    public static boolean isRestrictedIso(Tables tables, String iso, String targetId) {
        if (tables == null || iso == null) {
            return false;
        }
        String norm = iso.trim().toLowerCase(Locale.ROOT);
        if (norm.length() != 2) {
            return false;
        }
        String entry = tables.restrictedRegions().get(norm);
        return entry != null && scopeApplies(entry, targetId);
    }

    /**
     * True when the 3-digit MCC of {@code operatorNumeric} is listed in
     * {@code catalog/restricted-regions.txt} or maps via {@code catalog/mcc.txt} to a restricted
     * ISO country.
     */
    public static boolean isRestrictedOperator(Tables tables, String operatorNumeric,
                                               String targetId) {
        if (tables == null || operatorNumeric == null) {
            return false;
        }
        String op = operatorNumeric.trim();
        if (op.length() < 3) {
            return false;
        }
        String mcc = op.substring(0, 3);
        if (!isDigits(mcc)) {
            return false;
        }
        String mappedIso = tables.mccToIso().get(mcc);
        if (mappedIso != null && isRestrictedIso(tables, mappedIso, targetId)) {
            return true;
        }
        for (Map.Entry<String, String> e : tables.restrictedRegions().entrySet()) {
            String value = e.getValue();
            if (value == null || !scopeApplies(value, targetId)) {
                continue;
            }
            String[] parts = value.split("\\|", -1);
            if (parts.length < 2 || parts[1].isEmpty()) {
                continue;
            }
            for (String listed : parts[1].split(",")) {
                if (mcc.equals(listed.trim())) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Evaluates whether the real physical SIM trio can be preserved untouched.
     *
     * <p>{@code allActiveOps} and {@code allActiveIsos} cover every active SIM slot on dual-SIM
     * devices; if any active slot is restricted, preservation is denied so the restricted slot
     * cannot leak through per-slot properties or {@code SubscriptionInfo}.
     */
    public static Decision evaluate(Tables tables, String targetId, boolean preserveEnabled,
                                    String activeOp, String activeIso,
                                    String activeCarrier, String activeDisplay,
                                    List<String> allActiveOps, List<String> allActiveIsos) {
        if (tables == null || tables.restrictedRegions().isEmpty()) {
            return new Decision(false, false, REASON_MISSING_CATALOG, "", "", "");
        }
        String op = clean(activeOp);
        String rawIso = clean(activeIso).toLowerCase(Locale.ROOT);
        if (op.isEmpty() && rawIso.isEmpty()) {
            return new Decision(false, false, REASON_NO_SIM, "", "", "");
        }
        if (!isValidOperator(op)) {
            return new Decision(false, false, REASON_INVALID_OPERATOR, op, rawIso, "");
        }
        String mccIso = tables.mccToIso().get(op.substring(0, 3));
        String resolvedIso = mccIso != null && !mccIso.isEmpty()
                ? mccIso.trim().toLowerCase(Locale.ROOT)
                : rawIso;
        if (resolvedIso.length() != 2) {
            return new Decision(false, false, REASON_INVALID_OPERATOR, op, "", "");
        }
        // Check both the authoritative MCC country and the reported ISO country so a stale
        // CarrierConfig ISO on a restricted card can never bypass the ban list.
        if (isRestrictedOperator(tables, op, targetId)
                || isRestrictedIso(tables, resolvedIso, targetId)
                || isRestrictedIso(tables, rawIso, targetId)) {
            return new Decision(false, false, REASON_RESTRICTED_SIM, op, resolvedIso, "");
        }
        if (allActiveOps != null) {
            for (String peerOp : allActiveOps) {
                String trimmed = clean(peerOp);
                if (!trimmed.isEmpty() && isRestrictedOperator(tables, trimmed, targetId)) {
                    return new Decision(false, false, REASON_RESTRICTED_PEER, op, resolvedIso, "");
                }
            }
        }
        if (allActiveIsos != null) {
            for (String peerIso : allActiveIsos) {
                String trimmed = clean(peerIso).toLowerCase(Locale.ROOT);
                if (!trimmed.isEmpty() && isRestrictedIso(tables, trimmed, targetId)) {
                    return new Decision(false, false, REASON_RESTRICTED_PEER, op, resolvedIso, "");
                }
            }
        }
        String carrier = resolveCarrier(activeCarrier, activeDisplay, op, tables);
        if (!preserveEnabled) {
            return new Decision(false, true, REASON_DISABLED, op, resolvedIso, carrier);
        }
        return new Decision(true, true, REASON_PRESERVED, op, resolvedIso, carrier);
    }

    private static boolean scopeApplies(String entry, String targetId) {
        String scope = entry.split("\\|", -1)[0].trim().toLowerCase(Locale.ROOT);
        if (scope.isEmpty() || "all".equals(scope) || "conservative".equals(scope)) {
            return true;
        }
        if (targetId == null || targetId.trim().isEmpty()) {
            return true;
        }
        return scope.equals(targetId.trim().toLowerCase(Locale.ROOT));
    }

    /**
     * Detects internal contradictions across live SIM properties ({@code activeOp},
     * {@code rawIso}, {@code rawCarrier}) — e.g. a UK O2 SIM numeric {@code 23410} paired with
     * stale {@code kr} ISO or {@code SKT} carrier name left behind by an earlier spoof.
     *
     * @return concise ASCII reason (e.g. {@code "iso:GB!=KR"} or {@code "carrier:SKT!=23410(GB)"}),
     *         or {@code ""} when coherent or insufficient data.
     */
    public static String detectSimContradiction(Tables tables, String activeOp,
                                                String rawIso, String rawCarrier) {
        if (tables == null) {
            return "";
        }
        String op = clean(activeOp);
        if (!isValidOperator(op)) {
            return "";
        }
        String mccIso = tables.mccToIso().get(op.substring(0, 3));
        if (mccIso == null || mccIso.trim().length() != 2) {
            return "";
        }
        String expIso = mccIso.trim().toLowerCase(Locale.ROOT);
        String iso = clean(rawIso).toLowerCase(Locale.ROOT);
        if (iso.length() == 2 && !expIso.equals(iso)) {
            return "iso:" + expIso.toUpperCase(Locale.ROOT) + "!=" + iso.toUpperCase(Locale.ROOT);
        }
        String car = sanitizeCarrier(rawCarrier);
        if (!car.isEmpty() && isCarrierContradictingOp(tables, op, expIso, car)) {
            return "carrier:" + car + "!=" + op + "(" + expIso.toUpperCase(Locale.ROOT) + ")";
        }
        return "";
    }

    /**
     * Checks whether a native (unspoofed) device timezone or locale maps to a restricted region
     * for {@code targetId} (e.g. {@code Asia/Shanghai} or {@code zh-CN}).
     *
     * @return concise ASCII detail (e.g. {@code "tz:Asia/Shanghai"} or {@code "locale:zh-CN"}),
     *         or {@code ""} when clean.
     */
    public static String isRestrictedTimezoneOrLocale(Tables tables, String targetId,
                                                      String tzId, String localeTag) {
        if (tables == null) {
            return "";
        }
        String tz = clean(tzId);
        if (!tz.isEmpty()) {
            String tzIso = timezoneToIso(tz);
            if (!tzIso.isEmpty() && isRestrictedIso(tables, tzIso, targetId)) {
                return "tz:" + tz;
            }
        }
        String loc = clean(localeTag);
        if (!loc.isEmpty()) {
            String norm = loc.replace('_', '-');
            String[] parts = norm.split("-");
            for (int i = parts.length - 1; i >= 1; i--) {
                String p = parts[i].trim();
                if (p.length() == 2 && p.matches("[A-Za-z]{2}")) {
                    if (isRestrictedIso(tables, p.toLowerCase(Locale.ROOT), targetId)) {
                        return "locale:" + norm;
                    }
                    break;
                }
            }
        }
        return "";
    }

    private static String timezoneToIso(String tz) {
        String low = tz.toLowerCase(Locale.ROOT);
        if ("asia/shanghai".equals(low) || "asia/chongqing".equals(low)
                || "asia/harbin".equals(low) || "asia/urumqi".equals(low)
                || "asia/kashgar".equals(low) || "prc".equals(low)) {
            return "cn";
        }
        if ("asia/hong_kong".equals(low) || "hongkong".equals(low)) {
            return "hk";
        }
        if ("asia/macau".equals(low) || "asia/macao".equals(low)) {
            return "mo";
        }
        if ("europe/moscow".equals(low) || "europe/kaliningrad".equals(low)
                || "europe/samara".equals(low) || "asia/yekaterinburg".equals(low)
                || "asia/novosibirsk".equals(low) || "asia/vladivostok".equals(low)) {
            return "ru";
        }
        if ("europe/minsk".equals(low)) return "by";
        if ("asia/tehran".equals(low)) return "ir";
        if ("asia/pyongyang".equals(low)) return "kp";
        if ("asia/damascus".equals(low)) return "sy";
        if ("america/havana".equals(low)) return "cu";
        return "";
    }

    private static boolean isCarrierContradictingOp(Tables tables, String op, String expIso,
                                                    String carrier) {
        if (tables == null || carrier == null || carrier.isEmpty()
                || tables.carrierKeywords().isEmpty()) {
            return false;
        }
        String lowCar = carrier.trim().toLowerCase(Locale.ROOT);
        boolean matchedOwnCountry = false;
        boolean matchedOtherCountry = false;
        for (Map.Entry<String, String> e : tables.carrierKeywords().entrySet()) {
            String key = e.getKey();
            String val = e.getValue();
            if (key == null || key.length() < 3 || val == null || val.isEmpty()) {
                continue;
            }
            if (!carrierMatchesPipeList(lowCar, val)) {
                continue;
            }
            String entryIso = tables.mccToIso().get(key.substring(0, 3));
            if (entryIso == null || entryIso.isEmpty()) {
                continue;
            }
            if (expIso.equalsIgnoreCase(entryIso.trim())) {
                matchedOwnCountry = true;
                break;
            } else {
                matchedOtherCountry = true;
            }
        }
        return !matchedOwnCountry && matchedOtherCountry;
    }

    private static boolean carrierMatchesPipeList(String lowCar, String pipeList) {
        for (String raw : pipeList.split("\\|")) {
            String tok = raw.trim().toLowerCase(Locale.ROOT);
            if (tok.isEmpty()) {
                continue;
            }
            if (lowCar.equals(tok)) {
                return true;
            }
            if (tok.length() >= 3 && lowCar.contains(tok)) {
                return true;
            }
        }
        return false;
    }

    private static String resolveCarrier(String activeCarrier, String activeDisplay,
                                         String op, Tables tables) {
        String mccIso = (tables != null && op.length() >= 3)
                ? tables.mccToIso().get(op.substring(0, 3)) : null;
        String expIso = mccIso == null ? "" : mccIso.trim().toLowerCase(Locale.ROOT);
        String primary = sanitizeCarrier(activeCarrier);
        if (!primary.isEmpty()
                && (expIso.isEmpty() || !isCarrierContradictingOp(tables, op, expIso, primary))) {
            return primary;
        }
        String fallback = sanitizeCarrier(activeDisplay);
        if (!fallback.isEmpty()
                && (expIso.isEmpty() || !isCarrierContradictingOp(tables, op, expIso, fallback))) {
            return fallback;
        }
        String exact = tables.carrierKeywords().get(op);
        if (exact != null && !exact.isEmpty()) {
            return firstToken(exact);
        }
        String byMcc = tables.carrierKeywords().get(op.substring(0, 3));
        if (byMcc != null && !byMcc.isEmpty()) {
            return firstToken(byMcc);
        }
        return op;
    }

    private static String firstToken(String pipeList) {
        for (String part : pipeList.split("\\|")) {
            String t = part.trim();
            if (!t.isEmpty()) {
                return t;
            }
        }
        return "";
    }

    private static String sanitizeCarrier(String raw) {
        String s = clean(raw);
        if (s.isEmpty()) {
            return "";
        }
        int bar = s.indexOf(" | ");
        if (bar > 0) {
            s = s.substring(0, bar).trim();
        }
        String lower = s.toLowerCase(Locale.ROOT);
        if ("no service".equals(lower)
                || "emergency calls only".equals(lower)
                || "searching for service".equals(lower)
                || "limited service".equals(lower)
                || "unknown".equals(lower)
                || "null".equals(lower)) {
            return "";
        }
        return s;
    }

    private static boolean isValidOperator(String value) {
        int len = value.length();
        return (len == 5 || len == 6) && isDigits(value);
    }

    private static boolean isDigits(String value) {
        if (value.isEmpty()) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    /**
     * Parses {@code dumpsys carrier_config} text to detect whether any phone slot still holds a
     * non-empty {@code mOverrideConfigs} or {@code mPersistentOverrideConfigs} entry containing
     * SIM country or carrier-name override keys (ignoring {@code Default Values} sections).
     */
    public static boolean hasCarrierConfigOverride(String dumpsysText) {
        if (dumpsysText == null || dumpsysText.isEmpty()) {
            return false;
        }
        boolean inOverride = false;
        String[] lines = dumpsysText.split("\\r?\\n");
        for (String raw : lines) {
            String t = raw.trim();
            if (t.isEmpty()) {
                continue;
            }
            if (t.startsWith("mOverrideConfigs") || t.startsWith("mPersistentOverrideConfigs")) {
                inOverride = !t.contains(": null") && !t.endsWith("null");
                continue;
            }
            if (t.startsWith("Phone Id =") || t.startsWith("Default Values")
                    || t.startsWith("mNoSimConfig") || t.startsWith("mDefaultConfig")
                    || t.startsWith("mCarrierConfig") || t.startsWith("mNumPhones")
                    || (t.length() > 10 && Character.isDigit(t.charAt(0)) && t.contains(" - "))) {
                inOverride = false;
                continue;
            }
            if (!inOverride) {
                continue;
            }
            if (t.startsWith("carrier_name_override_bool")) {
                String v = afterEquals(t);
                if ("true".equalsIgnoreCase(v)) {
                    return true;
                }
            } else if (t.startsWith("sim_country_iso_override_string")
                    || t.startsWith("carrier_name_string")) {
                String v = afterEquals(t);
                if (!v.isEmpty() && !"null".equalsIgnoreCase(v)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static String afterEquals(String line) {
        int eq = line.indexOf('=');
        return eq < 0 ? "" : line.substring(eq + 1).trim();
    }

    /**
     * Formats a per-slot comma-separated telephony property value (e.g. {@code ",23410"} when
     * slot 0 is absent and slot 1 holds {@code 23410}).
     */
    public static String formatSlotList(int slotCount, int[] slotIndices, String[] slotValues) {
        int max = Math.max(1, slotCount);
        if (slotIndices != null) {
            for (int idx : slotIndices) {
                if (idx + 1 > max) {
                    max = idx + 1;
                }
            }
        }
        String[] arr = new String[max];
        for (int i = 0; i < max; i++) {
            arr[i] = "";
        }
        if (slotIndices != null && slotValues != null) {
            int n = Math.min(slotIndices.length, slotValues.length);
            for (int i = 0; i < n; i++) {
                int idx = slotIndices[i];
                if (idx >= 0 && idx < max && slotValues[i] != null) {
                    arr[idx] = slotValues[i].trim();
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < max; i++) {
            if (i > 0) sb.append(',');
            sb.append(arr[i]);
        }
        return sb.toString();
    }

    /**
     * Resolves a non-contradicting carrier display name for restoring a subscription whose
     * {@code displayName} was previously overwritten by a spoofed persona.
     */
    public static String cleanRestoreCarrierName(Tables tables, String numeric,
                                                 String savedDisplay, String liveCarrierName) {
        String op = clean(numeric);
        String expIso = (tables != null && op.length() >= 3)
                ? clean(tables.mccToIso().get(op.substring(0, 3))).toLowerCase(Locale.ROOT)
                : "";
        String saved = sanitizeCarrier(savedDisplay);
        if (!saved.isEmpty()
                && (expIso.isEmpty() || !isCarrierContradictingOp(tables, op, expIso, saved))) {
            return saved;
        }
        String live = sanitizeCarrier(liveCarrierName);
        if (!live.isEmpty()
                && (expIso.isEmpty() || !isCarrierContradictingOp(tables, op, expIso, live))) {
            return live;
        }
        if (tables != null && isValidOperator(op)) {
            String exact = tables.carrierKeywords().get(op);
            if (exact != null && !exact.isEmpty()) {
                return firstToken(exact);
            }
            String byMcc = tables.carrierKeywords().get(op.substring(0, 3));
            if (byMcc != null && !byMcc.isEmpty()) {
                return firstToken(byMcc);
            }
        }
        return "";
    }

    private static String clean(String value) {
        return value == null ? "" : value.trim();
    }
}
