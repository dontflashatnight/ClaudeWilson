package com.walter.claudewilson.model;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Pure allowlist codec for per-snapshot account identity binding ({@code persona_identity.txt}).
 *
 * <p>Backs up and restores ONLY the account-bound identity layer for one Android user space:
 * <ul>
 *   <li>Identity salts &amp; derived IDs: {@code root_aid}, {@code ovr_aid},
 *       {@code root_space_seed}, {@code root_seed}, {@code root_salt_ver}, Wi-Fi/BLE/sensor
 *       salts &amp; pins, and {@code root_psalt.<user>.*}.</li>
 *   <li>Device spoof binding: {@code root_dev}, {@code ovr_dev}, {@code ovr_dev_hook},
 *       {@code root_custom}, and {@code root_build_pin.<user>.*}.</li>
 *   <li>Region &amp; carrier anchor: {@code space_iso}, {@code space_zone}, {@code space_locale},
 *       carrier/op/CSC/location overrides, plus the active {@code RegionPersona} record.</li>
 * </ul>
 *
 * <p>Strictly EXCLUDES live network state (egress IP, {@code last_reset_egress_ip}, IPv6 global
 * toggle/prefixes), global security/bodyguard modes, {@code root_appvis_*} visibility rules, and
 * physical hardware keybox files so restoring an older snapshot can never downgrade security or
 * trigger false {@code IP_FLIP} kills.
 */
public final class PersonaSnapshotCodec {

    public static final String HEADER = "CW_PERSONA_ID_V1";
    public static final String FILE_NAME = "persona_identity.txt";

    private static final Set<String> EXACT_PREFIXES = Collections.unmodifiableSet(
            new HashSet<String>(Arrays.asList(
                    "root_aid.",
                    "ovr_aid.",
                    "root_space_seed.",
                    "root_seed.",
                    "root_salt_ver.",
                    "root_unlisted.",
                    "root_dev.",
                    "ovr_dev.",
                    "ovr_dev_hook.",
                    "root_custom.",
                    "space_iso.",
                    "space_zone.",
                    "space_locale.",
                    "root_carrier.",
                    "root_op.",
                    "root_keep_sim.",
                    "root_csc.",
                    "root_cc_hint.",
                    "root_loc.",
                    "root_loc_lat.",
                    "root_loc_lng.",
                    "root_loc_city.",
                    "root_loc_acc.",
                    "root_loc_alt.",
                    "root_wifi_on.",
                    "root_wifi_salt.",
                    "root_wifi_ssid.",
                    "root_wifi_bssid.",
                    "root_ble_on.",
                    "root_ble_empty.",
                    "root_ble_salt.",
                    "root_ble_bonded.",
                    "root_sens_on.",
                    "root_sens_preset.",
                    "root_ipv6pfx.",
                    "root_ipv6mobpfx.",
                    "root_ipv6iso.",
                    "root_ipv6car."
            )));

    private static final Set<String> REGION_FIELDS = Collections.unmodifiableSet(
            new HashSet<String>(Arrays.asList(
                    "zone", "locale", "op", "carrier",
                    "netOp", "netIso", "netName",
                    "lat", "lng", "city", "csc"
            )));

    public static final class Parsed {
        public final boolean valid;
        public final String user;
        public final String iso;
        public final Map<String, String> stateEntries;
        public final Map<String, String> regionFields;

        Parsed(boolean valid, String user, String iso,
               Map<String, String> stateEntries, Map<String, String> regionFields) {
            this.valid = valid;
            this.user = user == null ? "0" : user;
            this.iso = iso == null ? "" : iso;
            this.stateEntries = Collections.unmodifiableMap(stateEntries);
            this.regionFields = Collections.unmodifiableMap(regionFields);
        }
    }

    private PersonaSnapshotCodec() {
    }

    /** True iff {@code key} belongs to {@code user}'s allowlisted account-identity layer. */
    public static boolean isIdentityKeyForUser(String key, String user) {
        if (key == null || key.isEmpty()) {
            return false;
        }
        String u = normalizeUser(user);
        for (String pfx : EXACT_PREFIXES) {
            if (key.equals(pfx + u)) {
                return true;
            }
        }
        return key.startsWith("root_psalt." + u + ".")
                || key.startsWith("root_build_pin." + u + ".")
                || key.startsWith("root_install_ts." + u + ".");
    }

    /** Formats allowlisted identity entries and active region fields into a plain text payload. */
    public static String format(String user, String iso,
                                Map<String, String> stateAll,
                                Map<String, String> regionFields) {
        String u = normalizeUser(user);
        String cleanIso = sanitizeIso(iso);
        StringBuilder sb = new StringBuilder(512);
        sb.append(HEADER).append('\n');
        sb.append("user=").append(u).append('\n');
        sb.append("iso=").append(cleanIso).append('\n');
        if (stateAll != null) {
            for (Map.Entry<String, String> e : stateAll.entrySet()) {
                String k = e.getKey();
                String v = e.getValue();
                if (v == null || !isIdentityKeyForUser(k, u)) {
                    continue;
                }
                sb.append("p:").append(escape(k)).append('=').append(escape(v)).append('\n');
            }
        }
        if (regionFields != null) {
            for (Map.Entry<String, String> e : regionFields.entrySet()) {
                String k = e.getKey();
                String v = e.getValue();
                if (v == null || !REGION_FIELDS.contains(k)) {
                    continue;
                }
                sb.append("r:").append(k).append('=').append(escape(v)).append('\n');
            }
        }
        return sb.toString();
    }

    /** Parses a {@code persona_identity.txt} payload, rejecting malformed or unknown headers. */
    public static Parsed parse(String text) {
        Map<String, String> emptyState = new LinkedHashMap<String, String>();
        Map<String, String> emptyRegion = new LinkedHashMap<String, String>();
        if (text == null || text.trim().isEmpty()) {
            return new Parsed(false, "0", "", emptyState, emptyRegion);
        }
        String[] lines = text.split("\\r?\\n");
        if (lines.length == 0 || !HEADER.equals(lines[0].trim())) {
            return new Parsed(false, "0", "", emptyState, emptyRegion);
        }
        String user = "0";
        String iso = "";
        Map<String, String> rawState = new LinkedHashMap<String, String>();
        Map<String, String> region = new LinkedHashMap<String, String>();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line == null || line.isEmpty()) {
                continue;
            }
            int eq = line.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String k = line.substring(0, eq);
            String v = line.substring(eq + 1);
            if ("user".equals(k)) {
                user = normalizeUser(v);
            } else if ("iso".equals(k)) {
                iso = sanitizeIso(v);
            } else if (k.startsWith("p:")) {
                String dk = unescape(k.substring(2));
                String dv = unescape(v);
                rawState.put(dk, dv);
            } else if (k.startsWith("r:")) {
                String rk = k.substring(2);
                if (REGION_FIELDS.contains(rk)) {
                    region.put(rk, unescape(v));
                }
            }
        }
        Map<String, String> state = new LinkedHashMap<String, String>();
        for (Map.Entry<String, String> e : rawState.entrySet()) {
            if (isIdentityKeyForUser(e.getKey(), user)) {
                state.put(e.getKey(), e.getValue());
            }
        }
        if (iso.isEmpty()) {
            String fromState = state.get("space_iso." + user);
            if (fromState != null) {
                iso = sanitizeIso(fromState);
            }
        }
        boolean valid = !state.isEmpty() || !region.isEmpty();
        return new Parsed(valid, user, iso, state, region);
    }

    /**
     * Filters and remaps parsed identity keys to {@code targetUser}, stripping any non-allowlisted
     * key so a tampered or cross-user file can never overwrite network or global security state.
     */
    public static Map<String, String> filterForRestore(Parsed parsed, String targetUser) {
        Map<String, String> out = new LinkedHashMap<String, String>();
        if (parsed == null || !parsed.valid) {
            return out;
        }
        String srcU = normalizeUser(parsed.user);
        String dstU = normalizeUser(targetUser);
        for (Map.Entry<String, String> e : parsed.stateEntries.entrySet()) {
            String k = e.getKey();
            String v = e.getValue();
            if (v == null || !isIdentityKeyForUser(k, srcU)) {
                continue;
            }
            String remapped = remapKeyUser(k, srcU, dstU);
            if (isIdentityKeyForUser(remapped, dstU)) {
                out.put(remapped, v);
            }
        }
        return out;
    }

    private static String remapKeyUser(String key, String srcUser, String dstUser) {
        if (srcUser.equals(dstUser)) {
            return key;
        }
        if (key.startsWith("root_psalt." + srcUser + ".")) {
            return "root_psalt." + dstUser + "." + key.substring(("root_psalt." + srcUser + ".").length());
        }
        if (key.startsWith("root_build_pin." + srcUser + ".")) {
            return "root_build_pin." + dstUser + "." + key.substring(("root_build_pin." + srcUser + ".").length());
        }
        if (key.startsWith("root_install_ts." + srcUser + ".")) {
            return "root_install_ts." + dstUser + "." + key.substring(("root_install_ts." + srcUser + ".").length());
        }
        for (String pfx : EXACT_PREFIXES) {
            if (key.equals(pfx + srcUser)) {
                return pfx + dstUser;
            }
        }
        return key;
    }

    private static String normalizeUser(String user) {
        if (user == null) {
            return "0";
        }
        String t = user.trim();
        if (t.isEmpty()) {
            return "0";
        }
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (c < '0' || c > '9') {
                return "0";
            }
        }
        return t;
    }

    /**
     * Extracts an explicit 2-letter uppercase ISO country code from read-only target sandbox clues
     * (e.g. {@code country_code_hint}, RevenueCat {@code storefrontCacheKey}, or non-default region
     * locale tags). Returns {@code ""} when absent or ambiguous so legacy upgrade never guesses.
     */
    public static String detectSandboxRegionIso(String rawClues) {
        if (rawClues == null || rawClues.trim().isEmpty()) {
            return "";
        }
        // 1. Explicit country_code_hint JSON/XML field (highest confidence)
        java.util.regex.Matcher hintM = java.util.regex.Pattern.compile(
                "country_code_hint[\"'\\s:=]+([A-Za-z]{2})(?![A-Za-z])").matcher(rawClues);
        if (hintM.find()) {
            return hintM.group(1).toUpperCase(java.util.Locale.ROOT);
        }
        // 2. RevenueCat storefrontCacheKey (2-letter or common 3-letter ISO)
        java.util.regex.Matcher rcM = java.util.regex.Pattern.compile(
                "storefrontCacheKey[^>]*>\\s*([A-Za-z]{2,3})\\s*<").matcher(rawClues);
        if (rcM.find()) {
            String iso = mapStorefrontTokenToIso2(rcM.group(1));
            if (!iso.isEmpty()) {
                return iso;
            }
        }
        // 3. Explicit non-US locale tags (avoid treating generic default en_US as a hard conflict)
        java.util.regex.Matcher locM = java.util.regex.Pattern.compile(
                "(?<![A-Za-z])(?:en|ja|ko|de|fr|es|it|pt|nl|zh)[-_](AU|JP|KR|GB|SG|CA|DE|FR|NL|TW|HK|IN|BR)(?![A-Za-z])")
                .matcher(rawClues);
        if (locM.find()) {
            return locM.group(1).toUpperCase(java.util.Locale.ROOT);
        }
        return "";
    }

    /**
     * True when silently backfilling {@code persona_identity.txt} onto a legacy snapshot is safe
     * (no cross-region conflict between active space ISO and read-only sandbox clues).
     */
    public static boolean shouldBackfillLegacyIdentity(String currentSpaceIso, String sandboxClueIso) {
        String clue = sanitizeIso(sandboxClueIso);
        if (clue.isEmpty()) {
            return true;
        }
        String cur = sanitizeIso(currentSpaceIso);
        return !cur.isEmpty() && cur.equals(clue);
    }

    private static String mapStorefrontTokenToIso2(String tok) {
        if (tok == null) return "";
        String u = tok.trim().toUpperCase(java.util.Locale.ROOT);
        if (u.matches("[A-Z]{2}")) return u;
        if ("USA".equals(u)) return "US";
        if ("AUS".equals(u)) return "AU";
        if ("JPN".equals(u)) return "JP";
        if ("GBR".equals(u)) return "GB";
        if ("SGP".equals(u)) return "SG";
        if ("KOR".equals(u)) return "KR";
        if ("CAN".equals(u)) return "CA";
        if ("DEU".equals(u)) return "DE";
        if ("FRA".equals(u)) return "FR";
        if ("NLD".equals(u)) return "NL";
        if ("TWN".equals(u)) return "TW";
        if ("HKG".equals(u)) return "HK";
        return "";
    }

    private static String sanitizeIso(String iso) {
        if (iso == null) {
            return "";
        }
        String t = iso.trim().toLowerCase(java.util.Locale.ROOT);
        return t.matches("[a-z]{2}") ? t : "";
    }

    private static String escape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') sb.append("\\\\");
            else if (c == '\n') sb.append("\\n");
            else if (c == '\r') sb.append("\\r");
            else if (c == '\u001f') sb.append("\\x1f");
            else sb.append(c);
        }
        return sb.toString();
    }

    private static String unescape(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char next = s.charAt(i + 1);
                if (next == '\\') {
                    sb.append('\\');
                    i++;
                    continue;
                } else if (next == 'n') {
                    sb.append('\n');
                    i++;
                    continue;
                } else if (next == 'r') {
                    sb.append('\r');
                    i++;
                    continue;
                } else if (next == 'x' && i + 3 < s.length()
                        && s.charAt(i + 2) == '1' && s.charAt(i + 3) == 'f') {
                    sb.append('\u001f');
                    i += 3;
                    continue;
                }
            }
            sb.append(c);
        }
        return sb.toString();
    }
}
