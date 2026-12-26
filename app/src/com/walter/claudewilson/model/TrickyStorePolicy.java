package com.walter.claudewilson.model;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure policy and non-destructive JSON merger for Keystore2 hardware attestation modules
 * ({@code TrickyStore} and {@code TEESimulator}). Zero Android imports, zero CJK.
 */
public final class TrickyStorePolicy {
    private TrickyStorePolicy() {}

    /**
     * Builds the scoped attestation package list for the currently active target space:
     * active primary + its companion packages + GMS + Play Store (+ validated extra packages).
     * Prevents unrelated target spaces from leaking into {@code target.txt} or TEESimulator.
     */
    public static List<String> activeAttestationPackages(TargetSpec activeTarget,
                                                         Collection<String> extraPackages) {
        Set<String> pkgs = new LinkedHashSet<String>();
        if (activeTarget != null) {
            TargetSpec primary = TargetRegistry.primaryOf(activeTarget);
            if (primary != null && ShellQuote.packageName(primary.packageName())) {
                pkgs.add(primary.packageName());
                for (TargetSpec comp : TargetRegistry.companions(primary)) {
                    if (comp != null && ShellQuote.packageName(comp.packageName())) {
                        pkgs.add(comp.packageName());
                    }
                }
            }
        } else {
            pkgs.add(TargetRegistry.CLAUDE.packageName());
            pkgs.add(TargetRegistry.DUET.packageName());
            pkgs.add(TargetRegistry.CHATGPT.packageName());
        }
        pkgs.add("com.google.android.gms");
        pkgs.add("com.android.vending");
        if (extraPackages != null) {
            for (String p : extraPackages) {
                if (p != null && ShellQuote.packageName(p)) {
                    pkgs.add(p);
                }
            }
        }
        return new ArrayList<String>(pkgs);
    }

    /**
     * Aligns the Android release number inside a {@code Build.FINGERPRINT}
     * ({@code brand/product/device:RELEASE/id/inc:type/tags}) to {@code effectiveRelease}
     * so {@code spoof_build_vars} never contradicts the running host OS version.
     */
    public static String alignFingerprintRelease(String fingerprint, String effectiveRelease) {
        if (fingerprint == null || fingerprint.isEmpty()
                || effectiveRelease == null || effectiveRelease.trim().isEmpty()) {
            return fingerprint == null ? "" : fingerprint;
        }
        int colon = fingerprint.indexOf(':');
        if (colon < 0) return fingerprint;
        int slash = fingerprint.indexOf('/', colon + 1);
        if (slash <= colon + 1) return fingerprint;
        String rel = effectiveRelease.trim();
        return fingerprint.substring(0, colon + 1) + rel + fingerprint.substring(slash);
    }

    /**
     * Picks the coherent release version for attestation: never downgrades below the running
     * host Android major version (prevents API-35 vs Android-14 inversion).
     */
    public static String resolveAttestationRelease(String presetRelease, String hostRelease) {
        int presetNum = parseLeadingInt(presetRelease);
        int hostNum = parseLeadingInt(hostRelease);
        if (hostNum > 0 && (presetNum <= 0 || hostNum > presetNum)) {
            return hostRelease.trim();
        }
        return presetRelease != null && !presetRelease.trim().isEmpty()
                ? presetRelease.trim()
                : (hostRelease == null ? "" : hostRelease.trim());
    }

    /**
     * Non-destructively merges spoofed model fields and active target packages into an existing
     * JingMatrix TEESimulator v4.0+ {@code config.json}:
     * <ul>
     *   <li>Preserves all user-defined non-{@code default} profiles verbatim;</li>
     *   <li>Preserves {@code default.keybox}, {@code default.serial}, {@code default.imei},
     *       {@code default.meid}, {@code default.imei2}, and existing non-target {@code apps};</li>
     *   <li>Updates {@code brand/device/product/manufacturer/model/patchLevel/osVersion} and
     *       unions {@code activePkgs} into {@code default.apps}.</li>
     * </ul>
     */
    @SuppressWarnings("unchecked")
    public static String mergeTeesimConfigJson(String existingJson,
                                               String brand, String device, String product,
                                               String manufacturer, String model,
                                               String patchLevel, String osVersion,
                                               Collection<String> activePkgs) {
        Map<String, Object> root = null;
        if (existingJson != null && !existingJson.trim().isEmpty()) {
            try {
                Object parsed = new MiniJsonParser(existingJson).parseValue();
                if (parsed instanceof Map) {
                    root = (Map<String, Object>) parsed;
                }
            } catch (Throwable ignored) {
            }
        }
        if (root == null) {
            root = new LinkedHashMap<String, Object>();
        }
        if (!root.containsKey("version")) {
            root.put("version", Long.valueOf(1L));
        }
        Map<String, Object> profiles = root.get("profiles") instanceof Map
                ? (Map<String, Object>) root.get("profiles")
                : new LinkedHashMap<String, Object>();
        root.put("profiles", profiles);

        Map<String, Object> def = profiles.get("default") instanceof Map
                ? (Map<String, Object>) profiles.get("default")
                : new LinkedHashMap<String, Object>();
        profiles.put("default", def);

        if (!(def.get("keybox") instanceof String) || ((String) def.get("keybox")).trim().isEmpty()) {
            def.put("keybox", "keybox.xml");
        }
        def.put("mode", "generation");
        String pv = (patchLevel == null || patchLevel.trim().isEmpty()) ? "today" : patchLevel.trim();
        Map<String, Object> pl = new LinkedHashMap<String, Object>();
        pl.put("system", pv);
        pl.put("vendor", pv);
        pl.put("boot", pv);
        def.put("patchLevel", pl);
        def.put("osVersion", osVersion == null ? "" : osVersion.trim());
        def.put("brand", nn(brand));
        def.put("device", nn(device));
        def.put("product", nn(product));
        def.put("manufacturer", nn(manufacturer));
        def.put("model", nn(model));
        if (!def.containsKey("serial")) def.put("serial", "");
        if (!def.containsKey("imei")) def.put("imei", "");
        if (!def.containsKey("meid")) def.put("meid", "");
        if (!def.containsKey("imei2")) def.put("imei2", "");

        Set<String> mergedApps = new LinkedHashSet<String>();
        if (def.get("apps") instanceof List) {
            for (Object item : (List<?>) def.get("apps")) {
                if (item instanceof String && !((String) item).trim().isEmpty()) {
                    mergedApps.add(((String) item).trim());
                }
            }
        }
        if (activePkgs != null) {
            for (String p : activePkgs) {
                if (p != null && ShellQuote.packageName(p)) {
                    mergedApps.add(p);
                }
            }
        }
        def.put("apps", new ArrayList<Object>(mergedApps));

        StringBuilder sb = new StringBuilder(512);
        writeJson(sb, root, 0);
        sb.append('\n');
        return sb.toString();
    }

    private static int parseLeadingInt(String s) {
        if (s == null) return -1;
        String t = s.trim();
        int i = 0;
        while (i < t.length() && Character.isDigit(t.charAt(i))) i++;
        if (i == 0) return -1;
        try {
            return Integer.parseInt(t.substring(0, i));
        } catch (NumberFormatException ignored) {
            return -1;
        }
    }

    private static String nn(String s) {
        return s == null ? "" : s.trim();
    }

    // ---- Minimal dependency-free RFC 8259 JSON parser & pretty serializer ----------------

    private static final class MiniJsonParser {
        private final String s;
        private int pos;

        MiniJsonParser(String s) {
            this.s = s;
        }

        Object parseValue() {
            skipWs();
            if (pos >= s.length()) throw new IllegalArgumentException("eof");
            char c = s.charAt(pos);
            if (c == '{') return parseObject();
            if (c == '[') return parseArray();
            if (c == '"') return parseString();
            if (c == 't' && s.startsWith("true", pos)) { pos += 4; return Boolean.TRUE; }
            if (c == 'f' && s.startsWith("false", pos)) { pos += 5; return Boolean.FALSE; }
            if (c == 'n' && s.startsWith("null", pos)) { pos += 4; return null; }
            return parseNumber();
        }

        private Map<String, Object> parseObject() {
            Map<String, Object> map = new LinkedHashMap<String, Object>();
            pos++; // '{'
            skipWs();
            if (pos < s.length() && s.charAt(pos) == '}') {
                pos++;
                return map;
            }
            while (pos < s.length()) {
                skipWs();
                String key = parseString();
                skipWs();
                if (pos >= s.length() || s.charAt(pos) != ':') throw new IllegalArgumentException("colon");
                pos++;
                Object val = parseValue();
                map.put(key, val);
                skipWs();
                if (pos < s.length() && s.charAt(pos) == ',') {
                    pos++;
                    continue;
                }
                if (pos < s.length() && s.charAt(pos) == '}') {
                    pos++;
                    return map;
                }
                throw new IllegalArgumentException("obj-end");
            }
            throw new IllegalArgumentException("obj-eof");
        }

        private List<Object> parseArray() {
            List<Object> list = new ArrayList<Object>();
            pos++; // '['
            skipWs();
            if (pos < s.length() && s.charAt(pos) == ']') {
                pos++;
                return list;
            }
            while (pos < s.length()) {
                list.add(parseValue());
                skipWs();
                if (pos < s.length() && s.charAt(pos) == ',') {
                    pos++;
                    continue;
                }
                if (pos < s.length() && s.charAt(pos) == ']') {
                    pos++;
                    return list;
                }
                throw new IllegalArgumentException("arr-end");
            }
            throw new IllegalArgumentException("arr-eof");
        }

        private String parseString() {
            if (pos >= s.length() || s.charAt(pos) != '"') throw new IllegalArgumentException("quote");
            pos++;
            StringBuilder out = new StringBuilder();
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') return out.toString();
                if (c == '\\' && pos < s.length()) {
                    char e = s.charAt(pos++);
                    if (e == '"' || e == '\\' || e == '/') out.append(e);
                    else if (e == 'b') out.append('\b');
                    else if (e == 'f') out.append('\f');
                    else if (e == 'n') out.append('\n');
                    else if (e == 'r') out.append('\r');
                    else if (e == 't') out.append('\t');
                    else if (e == 'u' && pos + 4 <= s.length()) {
                        out.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                        pos += 4;
                    }
                } else {
                    out.append(c);
                }
            }
            throw new IllegalArgumentException("str-eof");
        }

        private Number parseNumber() {
            int start = pos;
            if (pos < s.length() && s.charAt(pos) == '-') pos++;
            boolean fp = false;
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (Character.isDigit(c)) pos++;
                else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') { fp = true; pos++; }
                else break;
            }
            String num = s.substring(start, pos);
            return fp ? (Number) Double.valueOf(num) : (Number) Long.valueOf(num);
        }

        private void skipWs() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
                else break;
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static void writeJson(StringBuilder sb, Object val, int indent) {
        if (val == null) {
            sb.append("null");
        } else if (val instanceof Boolean || val instanceof Number) {
            sb.append(val.toString());
        } else if (val instanceof String) {
            appendQuoted(sb, (String) val);
        } else if (val instanceof Map) {
            Map<String, Object> map = (Map<String, Object>) val;
            if (map.isEmpty()) {
                sb.append("{}");
                return;
            }
            sb.append("{\n");
            int i = 0;
            for (Map.Entry<String, Object> e : map.entrySet()) {
                if (i++ > 0) sb.append(",\n");
                appendIndent(sb, indent + 2);
                appendQuoted(sb, e.getKey());
                sb.append(": ");
                writeJson(sb, e.getValue(), indent + 2);
            }
            sb.append('\n');
            appendIndent(sb, indent);
            sb.append('}');
        } else if (val instanceof List) {
            List<?> list = (List<?>) val;
            sb.append('[');
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) sb.append(", ");
                writeJson(sb, list.get(i), indent);
            }
            sb.append(']');
        } else {
            appendQuoted(sb, String.valueOf(val));
        }
    }

    private static void appendIndent(StringBuilder sb, int n) {
        for (int i = 0; i < n; i++) sb.append(' ');
    }

    private static void appendQuoted(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') sb.append("\\\"");
            else if (c == '\\') sb.append("\\\\");
            else if (c == '\n') sb.append("\\n");
            else if (c == '\r') sb.append("\\r");
            else if (c == '\t') sb.append("\\t");
            else if (c < 0x20) sb.append(String.format(Locale.US, "\\u%04x", (int) c));
            else sb.append(c);
        }
        sb.append('"');
    }
}
