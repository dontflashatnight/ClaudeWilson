package com.walter.claudewilson.model;

import java.util.Locale;

/**
 * Pure-Java offline validator and status classifier for Keystore2 attestation modules
 * ({@code TEESimulator} / {@code TrickyStore} / {@code OhMyKeymint}) and imported
 * {@code keybox.xml} payloads.
 *
 * <p>Strictly offline and never logs or exposes {@code <PrivateKey>} contents; only inspects
 * structural tags and public X.509 certificate chains via {@link ClaudeChecklist#inspectKeyboxCerts}.
 */
public final class KeyboxValidator {
    public static final int MAX_XML_BYTES = 256 * 1024;

    public static final String CODE_OK = "OK";
    public static final String CODE_EXPIRING_SOON = "EXPIRING_SOON";
    public static final String CODE_EMPTY_OR_TOO_LARGE = "REJECT_EMPTY_OR_TOO_LARGE";
    public static final String CODE_INVALID_XML = "REJECT_INVALID_XML";
    public static final String CODE_EXPIRED = "REJECT_EXPIRED";
    public static final String CODE_AOSP_SW = "REJECT_AOSP_SW";
    public static final String CODE_UNPARSED = "REJECT_UNPARSED";

    public static final String DIAG_READY = "READY";
    public static final String DIAG_NATIVE_TEE_DIRECT = "NATIVE_TEE_DIRECT";
    public static final String DIAG_KEYBOX_EXPIRED = "KEYBOX_EXPIRED";
    public static final String DIAG_KEYBOX_AOSP_SW = "KEYBOX_AOSP_SW";
    public static final String DIAG_KEYBOX_EXPIRING = "KEYBOX_EXPIRING";
    public static final String DIAG_TIER2_MISMATCH = "TIER2_MISMATCH";
    public static final String DIAG_MODULE_MISSING = "MODULE_MISSING";
    public static final String DIAG_DAEMON_STOPPED = "DAEMON_STOPPED";
    public static final String DIAG_KEYBOX_MISSING = "KEYBOX_MISSING";
    public static final String DIAG_UNKNOWN = "UNKNOWN";

    public static final String ISSUER_QCOM_CANDIDATE = "qcom_rkp_candidate";
    public static final String ISSUER_MTK_CANDIDATE = "mtk_rkp_candidate";
    public static final String ISSUER_SAMSUNG_KNOX = "samsung_knox";
    public static final String ISSUER_NO_RKP_HAL = "no_rkp_hal";
    public static final String ISSUER_OTHER_RKP = "other_rkp_hal";
    public static final String ISSUER_UNKNOWN = "unknown";

    private KeyboxValidator() {}

    public static final class Result {
        private final String code;
        private final boolean importAllowed;
        private final String expiryDate;
        private final int certCount;
        private final String inspectDetail;

        Result(String code, boolean importAllowed, String expiryDate,
               int certCount, String inspectDetail) {
            this.code = code;
            this.importAllowed = importAllowed;
            this.expiryDate = expiryDate == null ? "" : expiryDate;
            this.certCount = certCount;
            this.inspectDetail = inspectDetail == null ? "" : inspectDetail;
        }

        public String code() {
            return code;
        }

        public boolean importAllowed() {
            return importAllowed;
        }

        public String expiryDate() {
            return expiryDate;
        }

        public int certCount() {
            return certCount;
        }

        public String inspectDetail() {
            return inspectDetail;
        }
    }

    /** Validates an imported {@code keybox.xml} text completely offline before disk write. */
    public static Result validate(String xml, long nowMs) {
        if (xml == null) {
            return new Result(CODE_EMPTY_OR_TOO_LARGE, false, "", 0, "null");
        }
        String trimmed = xml.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_XML_BYTES) {
            return new Result(CODE_EMPTY_OR_TOO_LARGE, false, "", 0, "size");
        }
        String low = trimmed.toLowerCase(Locale.ROOT);
        boolean hasRoot = low.contains("<androidattestation") && low.contains("</androidattestation>");
        boolean hasKeybox = low.contains("<keybox");
        boolean hasPriv = low.contains("<privatekey");
        int certCount = countPemCerts(trimmed);
        if (!hasRoot || !hasKeybox || !hasPriv || certCount <= 0) {
            return new Result(CODE_INVALID_XML, false, "", certCount, "missing_tags");
        }
        String inspect = ClaudeChecklist.inspectKeyboxCerts(trimmed, nowMs);
        String exp = extractParenDate(inspect);
        if (inspect.startsWith("valid(")) {
            return new Result(CODE_OK, true, exp, certCount, inspect);
        }
        if (inspect.startsWith("expiring(")) {
            return new Result(CODE_EXPIRING_SOON, true, exp, certCount, inspect);
        }
        if (inspect.startsWith("expired(")) {
            return new Result(CODE_EXPIRED, false, exp, certCount, inspect);
        }
        if ("aosp-sw".equals(inspect)) {
            return new Result(CODE_AOSP_SW, false, "", certCount, inspect);
        }
        return new Result(CODE_UNPARSED, false, "", certCount, inspect);
    }

    /** Classifies the collected {@code integrity.keystore_module} summary string into a stable code. */
    public static String diagnoseModuleStatus(String rawValue) {
        return diagnoseModuleStatus(rawValue, false);
    }

    /**
     * Context-aware classification: distinguishes native intact-TEE passthrough (when the model
     * is NOT spoofed and Claude is NOT intercepted by TrickyStore/TEESimulator) from an active
     * expired/AOSP keybox risk.
     */
    public static String diagnoseModuleStatus(String rawValue, boolean spoofedModel) {
        if (rawValue == null || rawValue.trim().isEmpty()) {
            return DIAG_UNKNOWN;
        }
        String low = rawValue.toLowerCase(Locale.ROOT);
        boolean claudeTargeted = low.contains("claude=gen")
                || low.contains("claude=listed")
                || low.contains("teesim_cfg=present");
        boolean nativeTeeHealthy = low.contains("vboot=green") || low.contains("tee_broken=false");
        if (!spoofedModel && (low.contains("native-tee-direct")
                || (!claudeTargeted && nativeTeeHealthy))) {
            return DIAG_NATIVE_TEE_DIRECT;
        }
        if (low.contains("module=none")) {
            return DIAG_MODULE_MISSING;
        }
        if (low.contains("daemon=dead") || low.contains("daemon-stopped")) {
            return DIAG_DAEMON_STOPPED;
        }
        if (low.contains("keybox-expired") || low.contains("kb_state=expired")) {
            return DIAG_KEYBOX_EXPIRED;
        }
        if (low.contains("keybox-aosp-sw") || low.contains("kb_state=aosp-sw")) {
            return DIAG_KEYBOX_AOSP_SW;
        }
        if (low.contains("keybox=absent") || low.contains("keybox=missing")) {
            return DIAG_KEYBOX_MISSING;
        }
        if (low.contains("keybox-expiring-soon") || low.contains("kb_state=expiring")) {
            return DIAG_KEYBOX_EXPIRING;
        }
        if (low.contains("tier2-mismatch-risk")) {
            return DIAG_TIER2_MISMATCH;
        }
        if (low.contains("keybox=present")
                && (low.contains("claude=gen") || low.contains("claude=listed")
                        || low.contains("teesim_cfg=present"))) {
            return DIAG_READY;
        }
        if (low.contains("keybox=present") && low.contains("claude=missing")) {
            return DIAG_TIER2_MISMATCH;
        }
        return DIAG_UNKNOWN;
    }

    /** Returns the hardware-probed RKP self-issuance capability code from {@code issuer_cap=}. */
    public static String issuerCapability(String rawValue) {
        String v = extractField(rawValue, "issuer_cap").toLowerCase(Locale.ROOT);
        if (ISSUER_QCOM_CANDIDATE.equals(v)) return ISSUER_QCOM_CANDIDATE;
        if (ISSUER_MTK_CANDIDATE.equals(v)) return ISSUER_MTK_CANDIDATE;
        if (ISSUER_SAMSUNG_KNOX.equals(v)) return ISSUER_SAMSUNG_KNOX;
        if (ISSUER_NO_RKP_HAL.equals(v)) return ISSUER_NO_RKP_HAL;
        if (ISSUER_OTHER_RKP.equals(v) || "non_qcom_rkp".equals(v)) return ISSUER_OTHER_RKP;
        return ISSUER_UNKNOWN;
    }

    public static String extractField(String rawValue, String key) {
        if (rawValue == null || key == null || key.isEmpty()) {
            return "";
        }
        String needle = key + "=";
        int idx = rawValue.indexOf(needle);
        if (idx < 0) {
            return "";
        }
        int start = idx + needle.length();
        int end = rawValue.indexOf(' ', start);
        if (end < 0) {
            end = rawValue.length();
        }
        return rawValue.substring(start, end).trim();
    }

    public static String extractExpiryDate(String rawValue) {
        String kbState = extractField(rawValue, "kb_state");
        return extractParenDate(kbState);
    }

    private static int countPemCerts(String text) {
        final String begin = "-----BEGIN CERTIFICATE-----";
        int count = 0;
        int pos = 0;
        while ((pos = text.indexOf(begin, pos)) >= 0) {
            count++;
            pos += begin.length();
        }
        return count;
    }

    private static String extractParenDate(String token) {
        if (token == null) {
            return "";
        }
        int l = token.indexOf('(');
        int r = token.indexOf(')', l + 1);
        if (l >= 0 && r > l + 1) {
            return token.substring(l + 1, r).trim();
        }
        return "";
    }
}
