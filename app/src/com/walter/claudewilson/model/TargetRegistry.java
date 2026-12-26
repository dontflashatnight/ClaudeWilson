package com.walter.claudewilson.model;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * The only list of supported applications.
 *
 * <p>Package ids are data. Adding a target is one entry here plus an adapter when it needs
 * hooks; no screen, shell command or probe may compare against a package literal.
 */
public final class TargetRegistry {
    public static final TargetSpec CLAUDE = new TargetSpec(
            "claude",
            "com.anthropic.claude",
            "Claude",
            "market://details?id=com.anthropic.claude",
            "(anthropic|claude)",
            TargetSpec.SUPPORT_FULL,
            "/data/local/tmp/persona.json",
            Collections.<String>emptyList(),
            Collections.<String>emptyList(),
            Arrays.asList("claude.ai", "anthropic.com"),
            Arrays.asList("claude.ai", "anthropic.com"));

    public static final TargetSpec DUET = new TargetSpec(
            "duet",
            "com.anthropic.aibo",
            "Duet",
            "market://details?id=com.anthropic.aibo",
            "(anthropic|claude|aibo|duet)",
            TargetSpec.SUPPORT_FULL,
            null,
            Collections.<String>emptyList(),
            Collections.<String>emptyList(),
            Arrays.asList("claude.ai", "anthropic.com"),
            Arrays.asList("claude.ai", "anthropic.com"));

    /**
     * The full local model is now enabled: the analysis' L1 identity reset is a local-data reset
     * (pm clear), and the UI asks for confirmation before it. Server-side account/integrity
     * remain explicit boundaries.
     */
    public static final TargetSpec CHATGPT = new TargetSpec(
            "chatgpt",
            "com.openai.chatgpt",
            "ChatGPT",
            "market://details?id=com.openai.chatgpt",
            "(openai|chatgpt|oaistatic|oaiusercontent)",
            TargetSpec.SUPPORT_FULL,
            null,
            Arrays.asList("segment", "sentry", "datadog", "firebase", "android_id",
                    "device_id", "uuid", "installation", "account_id"),
            Arrays.asList("integrity", "attestation", "captcha", "codex", "device_key",
                    "playintegrity", "hcaptcha"),
            Arrays.asList("chatgpt.com", "openai.com", "auth0.com"),
            Arrays.asList("chatgpt.com", "openai.com"));

    private static final List<TargetSpec> ALL =
            Collections.unmodifiableList(Arrays.asList(CLAUDE, DUET, CHATGPT));
    private static final List<TargetSpec> PRIMARY =
            Collections.unmodifiableList(Arrays.asList(CLAUDE, CHATGPT));
    private static final List<TargetSpec> CLAUDE_COMPANIONS =
            Collections.unmodifiableList(Collections.singletonList(DUET));

    private TargetRegistry() {
    }

    public static List<TargetSpec> all() {
        return ALL;
    }

    /** Primary UI targets; companion apps share the primary target's persona automatically. */
    public static List<TargetSpec> primary() {
        return PRIMARY;
    }

    /** Companion targets sharing the same vendor/account persona group as {@code spec}. */
    public static List<TargetSpec> companions(TargetSpec spec) {
        return spec == CLAUDE ? CLAUDE_COMPANIONS : Collections.<TargetSpec>emptyList();
    }

    /** Maps a companion target back to its owning primary UI target. */
    public static TargetSpec primaryOf(TargetSpec spec) {
        if (spec == null) return CLAUDE;
        return spec == DUET ? CLAUDE : spec;
    }

    /**
     * True when {@code pkgA} and {@code pkgB} are both registered target packages belonging to
     * the same primary target group (e.g. {@code com.anthropic.claude} and companion
     * {@code com.anthropic.aibo}), enabling vendor SSO handoff under allowlist visibility hiding.
     */
    public static boolean isSameTargetGroup(String pkgA, String pkgB) {
        if (pkgA == null || pkgB == null || pkgA.isEmpty() || pkgB.isEmpty()) {
            return false;
        }
        TargetSpec a = byPackage(pkgA);
        TargetSpec b = byPackage(pkgB);
        return a != null && b != null && primaryOf(a) == primaryOf(b);
    }

    /** The spec for a package, or null when the package is outside the registry. */
    public static TargetSpec byPackage(String packageName) {
        if (packageName == null) {
            return null;
        }
        for (TargetSpec spec : ALL) {
            if (spec.packageName().equals(packageName)) {
                return spec;
            }
        }
        return null;
    }

    /** Exact lookup by target id, returning null when blank or unknown. */
    public static TargetSpec findById(String id) {
        if (id == null || id.trim().isEmpty()) {
            return null;
        }
        String needle = id.trim().toLowerCase(java.util.Locale.ROOT);
        for (TargetSpec spec : ALL) {
            if (spec.id().equals(needle)) {
                return spec;
            }
        }
        return null;
    }

    /** Stored selections survive releases that drop a target; an unknown id falls back. */
    public static TargetSpec byId(String id) {
        TargetSpec exact = findById(id);
        return exact != null ? exact : CLAUDE;
    }

    /**
     * Fallback browser package recognition for companion login / Persona KYC protection when an
     * older config predates dynamic {@code companionBrowsers} discovery.
     */
    public static boolean isFallbackCompanionBrowser(String packageName) {
        return DataCleanPolicy.isKnownBrowserPackage(packageName);
    }
}
