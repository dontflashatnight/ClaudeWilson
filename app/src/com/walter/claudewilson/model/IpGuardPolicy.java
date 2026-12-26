package com.walter.claudewilson.model;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Pure policy, decision engine, and root-shell watchdog builder for Bodyguard Gate 8
 * ({@link BodyguardPolicy#GATE_IP_FLIP}). Zero Android imports, zero CJK.
 *
 * <p>Protects the target application from uncontrollable external network flips:
 * <ul>
 *   <li>Proxy/VPN drop or split-tunnel direct bypass to local interface;</li>
 *   <li>Egress country flip into a restricted region (e.g. CN/HK/MO/RU);</li>
 *   <li>Non-restricted cross-country drift (configurable: OFF / WARN / KILL);</li>
 *   <li>Same-country dynamic IP rotation (configurable: OFF / WARN / KILL; default WARN so
 *       cellular/eSIM IP changes alert once without stranding the user).</li>
 * </ul>
 */
public final class IpGuardPolicy {

    public static final String DRIFT_OFF = "OFF";
    public static final String DRIFT_WARN = "WARN";
    public static final String DRIFT_KILL = "KILL";

    public static final String SAME_COUNTRY_OFF = DRIFT_OFF;
    public static final String SAME_COUNTRY_WARN = DRIFT_WARN;
    public static final String SAME_COUNTRY_KILL = DRIFT_KILL;

    public static final String ACTION_ALLOW = "ALLOW";
    public static final String ACTION_WARN = "OBSERVED";
    public static final String ACTION_KILL = "KILLED";

    public static final String DIR = "/data/local/tmp/claudewilson";
    public static final String LOCK_DIR = DIR + "/lock";
    public static final String CONF_PATH = DIR + "/ip-guard.conf";
    public static final String SCRIPT_PATH = DIR + "/ip-guard.sh";
    public static final String PID_PATH = DIR + "/ip-guard.pid";
    public static final String GUARD_HEARTBEAT_PATH = LOCK_DIR + "/guard.hb";
    public static final long GUARD_HEARTBEAT_STALE_MS = 90_000L;
    /** Grace window after cross-region snapshot restore before idle background locks can arm. */
    public static final long RESTORE_GRACE_TTL_MS = 180_000L;
    /** Handoff window while async {@code doApply()} finishes updating {@code ip-guard.conf}. */
    public static final long RESTORE_GRACE_HANDOFF_MS = 15_000L;
    /** Grace window after first stale heartbeat observation so a Doze-suspended daemon can wake. */
    public static final long GUARD_STALE_WAKE_GRACE_MS = 10_000L;
    public static final int STALE_ACTION_IGNORE = 0;
    public static final int STALE_ACTION_OBSERVE = 1;
    public static final int STALE_ACTION_KILL = 2;
    public static final String SIGNAL_VPN_DOWN = "net:vpn-down";
    public static final String SIGNAL_GUARD_STALE = "net:guard-stale";
    /** Heartbeat third-field tun-mode codes: 0=non-TUN/TPROXY, 1=root-TUN, 2=Android VpnService. */
    public static final int HB_TUN_NONE = 0;
    public static final int HB_TUN_ROOT = 1;
    public static final int HB_TUN_VPN_SVC = 2;
    public static final String IPTABLES_CHAIN = "cw_bg_drop";
    /** Kernel default-deny chain blocking non-tunnel egress for active target UIDs in TUN mode. */
    public static final String IPTABLES_TUN_LOCK_CHAIN = "cw_bg_tun_lock";

    /** User-approved defaults: strict protection on drops/country flips; alert on same-country IP rotation. */
    public static final boolean DEFAULT_KILL_ON_DROP = true;
    public static final boolean DEFAULT_KILL_ON_RESTRICTED = true;
    public static final String DEFAULT_DRIFT_POLICY = DRIFT_KILL;
    public static final String DEFAULT_SAME_COUNTRY_POLICY = SAME_COUNTRY_WARN;
    public static final boolean DEFAULT_POLL_EVERY_MIN = true;

    private IpGuardPolicy() {
    }

    public static final class Config {
        public final boolean killOnDrop;
        public final boolean killOnRestricted;
        public final String driftPolicy;
        public final String sameCountryPolicy;
        public final boolean pollEveryMin;

        public Config(boolean killOnDrop, boolean killOnRestricted,
                      String driftPolicy, boolean pollEveryMin) {
            this(killOnDrop, killOnRestricted, driftPolicy, DEFAULT_SAME_COUNTRY_POLICY, pollEveryMin);
        }

        public Config(boolean killOnDrop, boolean killOnRestricted,
                      String driftPolicy, String sameCountryPolicy, boolean pollEveryMin) {
            this.killOnDrop = killOnDrop;
            this.killOnRestricted = killOnRestricted;
            this.driftPolicy = normalizeDriftPolicy(driftPolicy);
            this.sameCountryPolicy = normalizeSameCountryPolicy(sameCountryPolicy);
            this.pollEveryMin = pollEveryMin;
        }

        public static Config defaults() {
            return new Config(DEFAULT_KILL_ON_DROP, DEFAULT_KILL_ON_RESTRICTED,
                    DEFAULT_DRIFT_POLICY, DEFAULT_SAME_COUNTRY_POLICY, DEFAULT_POLL_EVERY_MIN);
        }

        public boolean blocksSameCountryFlip() {
            return SAME_COUNTRY_KILL.equals(sameCountryPolicy);
        }

        public boolean needsCountryCheck() {
            return killOnRestricted
                    || !DRIFT_OFF.equals(driftPolicy)
                    || !SAME_COUNTRY_OFF.equals(sameCountryPolicy);
        }

        public boolean anyEnabled() {
            return killOnDrop || needsCountryCheck();
        }
    }

    public static final class Verdict {
        public final String action;
        public final String signalKey;
        public final String kind;
        public final String liveIso;
        public final String expectedIso;

        public Verdict(String action, String signalKey, String kind,
                       String liveIso, String expectedIso) {
            this.action = nn(action);
            this.signalKey = nn(signalKey);
            this.kind = nn(kind);
            this.liveIso = nn(liveIso);
            this.expectedIso = nn(expectedIso);
        }

        public boolean isKill() {
            return ACTION_KILL.equals(action);
        }

        public boolean isWarn() {
            return ACTION_WARN.equals(action);
        }

        public boolean isAllow() {
            return ACTION_ALLOW.equals(action);
        }
    }

    /** Normalizes stored cross-country drift policy; unknown defaults to {@link #DRIFT_KILL}. */
    public static String normalizeDriftPolicy(String raw) {
        if (raw == null) {
            return DEFAULT_DRIFT_POLICY;
        }
        String u = raw.trim().toUpperCase(Locale.ROOT);
        if (DRIFT_OFF.equals(u) || DRIFT_WARN.equals(u) || DRIFT_KILL.equals(u)) {
            return u;
        }
        return DEFAULT_DRIFT_POLICY;
    }

    /** Normalizes stored same-country IP rotation policy; unknown defaults to {@link #SAME_COUNTRY_WARN}. */
    public static String normalizeSameCountryPolicy(String raw) {
        if (raw == null) {
            return DEFAULT_SAME_COUNTRY_POLICY;
        }
        String u = raw.trim().toUpperCase(Locale.ROOT);
        if (SAME_COUNTRY_OFF.equals(u) || SAME_COUNTRY_WARN.equals(u) || SAME_COUNTRY_KILL.equals(u)) {
            return u;
        }
        return DEFAULT_SAME_COUNTRY_POLICY;
    }

    /** Normalizes a two-letter ISO country code, or returns empty if invalid. */
    public static String normalizeIso(String raw) {
        if (raw == null) {
            return "";
        }
        String u = raw.trim().toUpperCase(Locale.ROOT);
        return u.matches("[A-Z]{2}") ? u : "";
    }

    /**
     * Evaluates a live network transition or egress check against the active Bodyguard mode and
     * {@link Config}. Same-country IP rotation always returns {@link #ACTION_ALLOW}.
     */
    public static Verdict evaluate(String guardMode, Config cfg,
                                   String expectedIso, String liveIso,
                                   boolean expectProxy, boolean proxyUp,
                                   String directBypassHost,
                                   Set<String> restrictedIsos) {
        String mode = BodyguardPolicy.normalizeMode(guardMode);
        Config c = cfg == null ? Config.defaults() : cfg;
        String exp = normalizeIso(expectedIso);
        String live = normalizeIso(liveIso);
        if (BodyguardPolicy.MODE_OFF.equals(mode) || !c.anyEnabled()) {
            return new Verdict(ACTION_ALLOW, "", "off", live, exp);
        }
        boolean allowKill = BodyguardPolicy.MODE_BLOCK_KILL.equals(mode);

        // 1. Proxy dropped while an active local proxy was expected.
        if (expectProxy && !proxyUp && c.killOnDrop) {
            return new Verdict(allowKill ? ACTION_KILL : ACTION_WARN,
                    "net:vpn-down", "vpn_down", live, exp);
        }

        // 2. Direct split-tunnel bypass on a target outbound host.
        String bypass = directBypassHost == null ? "" : directBypassHost.trim();
        if (expectProxy && !bypass.isEmpty() && c.killOnDrop) {
            String host = BodyguardEventCodec.normalizeHost(bypass);
            String key = host.isEmpty() ? "egress:direct" : "egress:direct:" + host;
            return new Verdict(allowKill ? ACTION_KILL : ACTION_WARN,
                    key, "direct_bypass", live, exp);
        }

        // 3. Country-level checks (restricted region or non-restricted drift).
        if (!live.isEmpty()) {
            boolean restricted = isInSet(restrictedIsos, live);
            if (restricted && c.killOnRestricted) {
                String key = exp.isEmpty() ? "egress:restricted:" + live : "egress:" + exp + "->" + live;
                return new Verdict(allowKill ? ACTION_KILL : ACTION_WARN,
                        key, "restricted", live, exp);
            }
            if (!exp.isEmpty() && !live.equals(exp)) {
                if (DRIFT_KILL.equals(c.driftPolicy)) {
                    return new Verdict(allowKill ? ACTION_KILL : ACTION_WARN,
                            "egress:" + exp + "->" + live, "drift", live, exp);
                }
                if (DRIFT_WARN.equals(c.driftPolicy)) {
                    return new Verdict(ACTION_WARN,
                            "egress:" + exp + "->" + live, "drift", live, exp);
                }
            }
        }

        // Same-country IP rotation (or no violation) is always allowed.
        return new Verdict(ACTION_ALLOW, "", "ok", live, exp);
    }

    /**
     * Target-process-anchored evaluation: compares the target process's live {@code (liveIp, liveIso)}
     * against the target process's own last observed {@code (lastTargetIp, lastTargetIso)} (never
     * against unrelated VPN switches while the target was closed).
     *
     * <p>Any mid-session IP change on an active target process (including same-country IP flips)
     * triggers a circuit-breaker kill in {@link BodyguardPolicy#MODE_BLOCK_KILL} and an alert in
     * {@link BodyguardPolicy#MODE_OBSERVE}.
     */
    public static Verdict evaluateForTarget(String guardMode, Config cfg,
                                            String expectedIso,
                                            String lastTargetIp, String lastTargetIso,
                                            String liveIp, String liveIso,
                                            boolean expectProxy, boolean proxyUp,
                                            String directBypassHost,
                                            Set<String> restrictedIsos) {
        String baseIso = normalizeIso(lastTargetIso);
        if (baseIso.isEmpty()) {
            baseIso = normalizeIso(expectedIso);
        }
        Verdict base = evaluate(guardMode, cfg, baseIso, liveIso,
                expectProxy, proxyUp, directBypassHost, restrictedIsos);
        if (!base.isAllow()) {
            return base;
        }
        // Also check against expectedIso when lastTargetIso differed from expectedIso.
        String exp = normalizeIso(expectedIso);
        if (!exp.isEmpty() && !exp.equals(baseIso)) {
            Verdict expV = evaluate(guardMode, cfg, exp, liveIso,
                    expectProxy, proxyUp, directBypassHost, restrictedIsos);
            if (!expV.isAllow()) {
                return expV;
            }
        }
        String prevIp = lastTargetIp == null ? "" : lastTargetIp.trim();
        String curIp = liveIp == null ? "" : liveIp.trim();
        String mode = BodyguardPolicy.normalizeMode(guardMode);
        Config c = cfg == null ? Config.defaults() : cfg;
        if (!BodyguardPolicy.MODE_OFF.equals(mode)
                && !prevIp.isEmpty() && !curIp.isEmpty() && !prevIp.equals(curIp)) {
            if (SAME_COUNTRY_KILL.equals(c.sameCountryPolicy)) {
                String act = BodyguardPolicy.MODE_BLOCK_KILL.equals(mode)
                        ? ACTION_KILL : ACTION_WARN;
                return new Verdict(act, "ip:flip:" + prevIp + "->" + curIp,
                        "ip_flip", normalizeIso(liveIso), baseIso);
            }
            if (SAME_COUNTRY_WARN.equals(c.sameCountryPolicy)) {
                return new Verdict(ACTION_WARN, "ip:flip:" + prevIp + "->" + curIp,
                        "ip_flip", normalizeIso(liveIso), baseIso);
            }
        }
        return base;
    }

    /**
     * Decides whether the daemon should write or roll forward {@code <target>.lastip} after a
     * non-kill verification verdict.
     *
     * <p>Always pins on first observation. Under {@link #SAME_COUNTRY_KILL} an existing baseline
     * IP is never silently overwritten; under {@link #SAME_COUNTRY_OFF} / {@link #SAME_COUNTRY_WARN}
     * (eSIM/cellular dynamic IP) the baseline rolls forward once the live egress stays in
     * {@code expectedIso}, preventing repeated alerts on subsequent polls while never letting a
     * foreign-country drift overwrite the expected-region baseline.
     */
    public static boolean shouldRollBaselineIp(Config cfg,
                                               String existingIp, String liveIp,
                                               String expectedIso, String liveIso) {
        String cur = liveIp == null ? "" : liveIp.trim();
        String curIso = normalizeIso(liveIso);
        if (cur.isEmpty() || curIso.isEmpty()) {
            return false;
        }
        String prev = existingIp == null ? "" : existingIp.trim();
        if (prev.isEmpty()) {
            return true;
        }
        Config c = cfg == null ? Config.defaults() : cfg;
        if (c.blocksSameCountryFlip() || prev.equals(cur)) {
            return false;
        }
        String exp = normalizeIso(expectedIso);
        return exp.isEmpty() || curIso.equals(exp);
    }

    /**
     * Decides whether an IP-locked target can auto-unlock on network recovery.
     *
     * <p>Under {@link #SAME_COUNTRY_KILL} with a pinned baseline IP, recovery requires the exact
     * pinned IP to return. Under {@link #SAME_COUNTRY_OFF} / {@link #SAME_COUNTRY_WARN}
     * (eSIM/cellular), any fresh IP in {@code expectedIso} that passes policy checks auto-unlocks.
     */
    public static boolean canAutoUnlockIpLock(Config cfg, String pinnedIp,
                                              String expectedIso,
                                              String liveIp, String liveIso,
                                              boolean expectProxy, boolean proxyUp,
                                              Set<String> restrictedIsos) {
        String curIso = normalizeIso(liveIso);
        String exp = normalizeIso(expectedIso);
        if (curIso.isEmpty() || exp.isEmpty() || !curIso.equals(exp)) {
            return false;
        }
        Config c = cfg == null ? Config.defaults() : cfg;
        String pin = pinnedIp == null ? "" : pinnedIp.trim();
        String cur = liveIp == null ? "" : liveIp.trim();
        if (!pin.isEmpty() && c.blocksSameCountryFlip()) {
            return pin.equals(cur) && (!expectProxy || proxyUp);
        }
        Verdict rec = evaluate(BodyguardPolicy.MODE_BLOCK_KILL, c, exp, curIso,
                expectProxy, proxyUp, "", restrictedIsos);
        return !rec.isKill();
    }

    /** Action returned by {@link #reconcileProbe} for immediate UI/daemon lock-state sync. */
    public static final int SYNC_NONE = 0;
    public static final int SYNC_LOCK = 1;
    public static final int SYNC_OBSERVE = 2;
    public static final int SYNC_UNLOCK = 3;
    public static final int SYNC_ROLL_BASELINE = 4;

    public static final class ProbeSync {
        public final int action;
        public final String kind;
        public final String signalKey;
        public final boolean rollBaseline;

        public ProbeSync(int action, String kind, String signalKey, boolean rollBaseline) {
            this.action = action;
            this.kind = kind == null ? "" : kind;
            this.signalKey = signalKey == null ? "" : signalKey;
            this.rollBaseline = rollBaseline;
        }
    }

    /**
     * Reconciles a fresh target-domain network probe against current Bodyguard lock state with
     * zero polling delay: immediately pre-arm locks on violation, or auto-unlocks an IP-lock as
     * soon as compliant egress returns. Never unlocks non-IP locks (API/hardware/config).
     */
    public static ProbeSync reconcileProbe(String guardMode, Config cfg, String expectedIso,
                                           String pinnedIp, String pinnedIso,
                                           boolean isLocked, boolean isIpLocked,
                                           String liveIp, String liveIso,
                                           boolean expectProxy, boolean proxyUp,
                                           Set<String> restrictedIsos) {
        String mode = BodyguardPolicy.normalizeMode(guardMode);
        Config c = cfg == null ? Config.defaults() : cfg;
        String exp = normalizeIso(expectedIso);
        String ip = liveIp == null ? "" : liveIp.trim();
        String iso = normalizeIso(liveIso);
        if (BodyguardPolicy.MODE_OFF.equals(mode) || !c.anyEnabled() || exp.isEmpty()) {
            return new ProbeSync(SYNC_NONE, "", "", false);
        }
        if (isLocked) {
            if (!isIpLocked) {
                return new ProbeSync(SYNC_NONE, "", "", false);
            }
            if (canAutoUnlockIpLock(c, pinnedIp, exp, ip, iso, expectProxy, proxyUp, restrictedIsos)) {
                boolean roll = shouldRollBaselineIp(c, pinnedIp, ip, exp, iso);
                return new ProbeSync(SYNC_UNLOCK, "recovered", "", roll);
            }
            return new ProbeSync(SYNC_NONE, "", "", false);
        }
        if (iso.isEmpty() && (!expectProxy || proxyUp)) {
            return new ProbeSync(SYNC_NONE, "", "", false);
        }
        Verdict v = evaluateForTarget(mode, c, exp, pinnedIp, pinnedIso,
                ip, iso, expectProxy, proxyUp, "", restrictedIsos);
        if (v.isKill()) {
            return new ProbeSync(SYNC_LOCK, v.kind, v.signalKey, false);
        }
        boolean roll = shouldRollBaselineIp(c, pinnedIp, ip, exp, iso);
        if (v.isWarn()) {
            return new ProbeSync(SYNC_OBSERVE, v.kind, v.signalKey, roll);
        }
        if (v.isAllow() && roll) {
            return new ProbeSync(SYNC_ROLL_BASELINE, "baseline", "", true);
        }
        return new ProbeSync(SYNC_NONE, "", "", false);
    }

    /**
     * True when a persisted Bodyguard lock is stale and should be cleared automatically:
     * <ul>
     *   <li>In native mode ({@code activeIso} empty): any simulated-region IP/egress lock
     *       ({@link #isIpFlipSignal}) is no longer applicable and must clear immediately;</li>
     *   <li>In an active region ({@code activeIso} non-empty): clears {@code config:missing},
     *       {@code config:corrupt}, empty legacy reasons, or an egress-drift lock whose target ISO
     *       already matches {@code activeIso}.</li>
     * </ul>
     */
    public static boolean isStaleLockResolved(String activeIso, String effectiveCause) {
        String cause = effectiveCause == null ? "" : effectiveCause.trim();
        String isoUp = normalizeIso(activeIso);
        if (isoUp.isEmpty()) {
            return isIpFlipSignal(cause);
        }
        return "config:missing".equals(cause)
                || "config:corrupt".equals(cause)
                || SIGNAL_GUARD_STALE.equals(cause)
                || cause.startsWith("target:locked-to-")
                || cause.isEmpty()
                || isoUp.equalsIgnoreCase(parseTargetIsoFromSignal(cause));
    }

    /**
     * Pure dynamic state transition for {@code expectTun} across live proxy changes:
     * <ul>
     *   <li>{@code tunUp == true}: immediately promotes {@code expectTun = true} so Architecture A+B
     *       auto-arm even if the user started the persona before turning on FlClash/VPN;</li>
     *   <li>{@code !tunUp && tproxyUp}: transitions to {@code false} when the user explicitly
     *       switches to transparent TPROXY/REDIRECT (releases {@code cw_bg_tun_lock} cleanly);</li>
     *   <li>{@code !tunUp && !tproxyUp}: preserves {@code prevExpectTun} so a sudden VPN drop never
     *       disarms {@code cw_bg_tun_lock} or weakens drop detection.</li>
     * </ul>
     */
    public static boolean resolveDynamicExpectTun(boolean prevExpectTun,
                                                  boolean tunUp, boolean tproxyUp) {
        if (tunUp) {
            return true;
        }
        if (tproxyUp) {
            return false;
        }
        return prevExpectTun;
    }

    /** Formats legacy 2-field daemon heartbeat payload {@code <epochMs>|<tunUp 0|1>}. */
    public static String formatGuardHeartbeat(long nowMs, boolean tunUp) {
        return nowMs + "|" + (tunUp ? "1" : "0");
    }

    /**
     * Formats 3-field daemon heartbeat payload {@code <epochMs>|<proxyUp 0|1>|<tunMode 0|1|2>}
     * so target-process hooks dynamically track TUN/VpnService vs TPROXY transitions without
     * requiring a manual persona re-save.
     */
    public static String formatGuardHeartbeat(long nowMs, boolean proxyUp, int tunMode) {
        return formatGuardHeartbeat(nowMs, proxyUp, tunMode, "");
    }

    /**
     * Formats 3- or 4-field daemon heartbeat payload
     * {@code <epochMs>|<proxyUp 0|1>|<tunMode 0|1|2>[|<activeTunIface>]}. The optional 4th field
     * carries the live OS-resolved target tunnel interface name (including custom-named TUN/WG
     * devices like {@code meta0} or {@code sing0}) when active.
     */
    public static String formatGuardHeartbeat(long nowMs, boolean proxyUp, int tunMode,
                                              String activeTunIface) {
        int m = (tunMode == HB_TUN_ROOT || tunMode == HB_TUN_VPN_SVC) ? tunMode : HB_TUN_NONE;
        String base = nowMs + "|" + (proxyUp ? "1" : "0") + "|" + m;
        String iface = activeTunIface == null ? "" : activeTunIface.trim();
        if (!iface.isEmpty() && isSafeIfaceName(iface) && !isExcludedCarrierOrPhysicalIface(iface)) {
            return base + "|" + iface;
        }
        return base;
    }

    /**
     * Extracts the dynamic {@code tunMode} ({@link #HB_TUN_NONE}/{@link #HB_TUN_ROOT}/
     * {@link #HB_TUN_VPN_SVC}) from a 3- or 4-field heartbeat, or {@code -1} for legacy 2-field/missing.
     */
    public static int parseGuardHeartbeatTunMode(String raw) {
        if (raw == null) {
            return -1;
        }
        String s = raw.trim();
        int sep1 = s.indexOf('|');
        if (sep1 <= 0) {
            return -1;
        }
        int sep2 = s.indexOf('|', sep1 + 1);
        if (sep2 <= sep1 + 1 || sep2 >= s.length() - 1) {
            return -1;
        }
        int sep3 = s.indexOf('|', sep2 + 1);
        String m = (sep3 > sep2 ? s.substring(sep2 + 1, sep3) : s.substring(sep2 + 1)).trim();
        if ("0".equals(m)) return HB_TUN_NONE;
        if ("1".equals(m)) return HB_TUN_ROOT;
        if ("2".equals(m)) return HB_TUN_VPN_SVC;
        return -1;
    }

    /**
     * Extracts the optional 4th-field active tunnel interface name from a daemon heartbeat,
     * validated against {@link #isSafeIfaceName} and {@link #isExcludedCarrierOrPhysicalIface}.
     */
    public static String parseGuardHeartbeatTunIface(String raw) {
        if (raw == null) {
            return "";
        }
        String s = raw.trim();
        int sep1 = s.indexOf('|');
        if (sep1 <= 0) {
            return "";
        }
        int sep2 = s.indexOf('|', sep1 + 1);
        if (sep2 <= sep1 + 1) {
            return "";
        }
        int sep3 = s.indexOf('|', sep2 + 1);
        if (sep3 <= sep2 + 1 || sep3 >= s.length() - 1) {
            return "";
        }
        String iface = s.substring(sep3 + 1).trim();
        return (isSafeIfaceName(iface) && !isExcludedCarrierOrPhysicalIface(iface)) ? iface : "";
    }

    /**
     * Evaluates root {@code IpGuardDaemon} heartbeat (both 2-field and 3-field formats) when
     * Android 15 SELinux blocks direct {@code /sys/class/net} enumeration inside
     * {@code untrusted_app}.
     *
     * <p>Returns {@code ""} when healthy or absent (no false kill if daemon has not published yet),
     * {@link #SIGNAL_VPN_DOWN} when the daemon explicitly recorded {@code proxyUp=0}, or
     * {@link #SIGNAL_GUARD_STALE} when the daemon stopped refreshing past {@code maxAgeMs}.
     */
    public static String evaluateGuardHeartbeat(String raw, long nowMs, long maxAgeMs) {
        if (raw == null) {
            return "";
        }
        String s = raw.trim();
        int sep = s.indexOf('|');
        if (sep <= 0 || sep >= s.length() - 1) {
            return "";
        }
        long ts;
        try {
            ts = Long.parseLong(s.substring(0, sep).trim());
        } catch (NumberFormatException e) {
            return "";
        }
        if (ts <= 0L) {
            return "";
        }
        int sep2 = s.indexOf('|', sep + 1);
        String flag = (sep2 > sep ? s.substring(sep + 1, sep2) : s.substring(sep + 1)).trim();
        if ("0".equals(flag)) {
            return SIGNAL_VPN_DOWN;
        }
        if (!"1".equals(flag)) {
            return "";
        }
        long limit = maxAgeMs > 0L ? maxAgeMs : GUARD_HEARTBEAT_STALE_MS;
        if (nowMs > ts && (nowMs - ts) > limit) {
            return SIGNAL_GUARD_STALE;
        }
        return "";
    }

    /**
     * True when a persisted {@code guard.hb} timestamp predates the current OS boot time (with a
     * 5s RTC/NTP jitter margin), proving the device rebooted and {@code IpGuardDaemon} +
     * {@code iptables}/{@code disable_ipv6} have NOT been re-armed in this boot session.
     */
    public static boolean isHeartbeatFromPreviousBoot(String raw, long bootTimeMs) {
        if (raw == null || bootTimeMs <= 5_000L) {
            return false;
        }
        String s = raw.trim();
        int sep = s.indexOf('|');
        if (sep <= 0) {
            return false;
        }
        try {
            long ts = Long.parseLong(s.substring(0, sep).trim());
            return ts > 0L && ts < (bootTimeMs - 5_000L);
        } catch (NumberFormatException ignored) {
            return false;
        }
    }

    /**
     * Resolves how {@link #SIGNAL_GUARD_STALE} should be enforced when a target wakes from deep
     * Doze (where {@code IpGuardDaemon}'s timers pause while wall-clock time advances):
     * <ul>
     *   <li>When {@code fromPreviousBoot} is true ({@code guard.hb} predates current OS boot):
     *       returns {@link #STALE_ACTION_KILL} at 0ms (zero 10s grace, even if VPN is up) because
     *       {@code IpGuardDaemon}, {@code iptables}, and kernel {@code disable_ipv6} are all
     *       absent until the user opens ClaudeWilson once;</li>
     *   <li>Within {@code wakeGraceMs} of first stale observation in the same boot:
     *       {@link #STALE_ACTION_IGNORE} so a Doze-waking daemon can refresh {@code guard.hb};</li>
     *   <li>Past {@code wakeGraceMs} while native {@code ConnectivityManager TRANSPORT_VPN} is
     *       verified UP: {@link #STALE_ACTION_OBSERVE};</li>
     *   <li>Past {@code wakeGraceMs} without verified {@code TRANSPORT_VPN}:
     *       {@link #STALE_ACTION_KILL} (fail-closed for a genuinely dead daemon).</li>
     * </ul>
     */
    public static int resolveGuardStaleAction(boolean vpnTransportVerifiedUp,
                                              long firstStaleObservedMs,
                                              long nowMs,
                                              long wakeGraceMs) {
        return resolveGuardStaleAction(vpnTransportVerifiedUp, firstStaleObservedMs,
                nowMs, wakeGraceMs, false);
    }

    public static int resolveGuardStaleAction(boolean vpnTransportVerifiedUp,
                                              long firstStaleObservedMs,
                                              long nowMs,
                                              long wakeGraceMs,
                                              boolean fromPreviousBoot) {
        if (fromPreviousBoot) {
            return STALE_ACTION_KILL;
        }
        long grace = wakeGraceMs > 0L ? wakeGraceMs : GUARD_STALE_WAKE_GRACE_MS;
        if (firstStaleObservedMs <= 0L || nowMs < firstStaleObservedMs
                || (nowMs - firstStaleObservedMs) < grace) {
            return STALE_ACTION_IGNORE;
        }
        return vpnTransportVerifiedUp ? STALE_ACTION_OBSERVE : STALE_ACTION_KILL;
    }

    /** Extracts the pre-flip IP (e.g. "1.1.1.1") from {@code ip:flip:1.1.1.1->2.2.2.2}, else "". */
    public static String parsePrevIpFromFlipSignal(String signalKey) {
        if (signalKey == null || !signalKey.startsWith("ip:flip:")) {
            return "";
        }
        int arrow = signalKey.indexOf("->", "ip:flip:".length());
        if (arrow > "ip:flip:".length()) {
            return signalKey.substring("ip:flip:".length(), arrow).trim();
        }
        return "";
    }

    /** Extracts expected ISO (e.g. "US") from an {@code egress:US->JP} signal key, else "". */
    public static String parseExpectedIsoFromSignal(String signalKey) {
        if (signalKey == null || !signalKey.startsWith("egress:")) {
            return "";
        }
        int arrow = signalKey.indexOf("->");
        if (arrow > "egress:".length()) {
            return normalizeIso(signalKey.substring("egress:".length(), arrow));
        }
        return "";
    }

    /** Extracts target drift ISO (e.g. "JP") from an {@code egress:US->JP} signal key, else "". */
    public static String parseTargetIsoFromSignal(String signalKey) {
        if (signalKey == null) {
            return "";
        }
        int arrow = signalKey.indexOf("->");
        if (arrow > 0 && arrow + 2 < signalKey.length()) {
            return normalizeIso(signalKey.substring(arrow + 2));
        }
        if (signalKey.startsWith("egress:restricted:")) {
            return normalizeIso(signalKey.substring("egress:restricted:".length()));
        }
        return "";
    }

    /** True for signal keys produced by {@link BodyguardPolicy#GATE_IP_FLIP}. */
    public static boolean isIpFlipSignal(String signalKey) {
        if (signalKey == null) {
            return false;
        }
        return "net:vpn-down".equals(signalKey)
                || signalKey.startsWith("egress:direct")
                || signalKey.startsWith("egress:")
                || signalKey.startsWith("ip:flip:");
    }

    /** Netlink line classification for event-driven route/tunnel gating. */
    public static final int NETLINK_IGNORE = 0;
    public static final int NETLINK_ROUTE_CHANGE = 1;
    public static final int NETLINK_TUN_DROP = 2;

    /** Formats the per-target last observed target-process IP file (outside target directories). */
    public static String lastTargetIpPath(String targetId) {
        String id = safeId(targetId);
        return LOCK_DIR + "/" + id + ".lastip";
    }

    /** Formats the per-target lock-reason metadata file (used to distinguish IP locks on auto-recovery). */
    public static String lockReasonPath(String targetId) {
        String id = safeId(targetId);
        return LOCK_DIR + "/" + id + ".lockreason";
    }

    /** Formats the short-lived post-restore region-handoff grace marker path. */
    public static String restoreGracePath(String targetId) {
        String id = safeId(targetId);
        return LOCK_DIR + "/" + id + ".restoregrace";
    }

    /** Formats a post-restore grace marker {@code <ISO>|<expiresAtMs>}. */
    public static String formatRestoreGrace(String expectedIso, long expiresAtMs) {
        String iso = normalizeIso(expectedIso);
        if (iso.isEmpty() || expiresAtMs <= 0L) {
            return "";
        }
        return iso + "|" + expiresAtMs;
    }

    /** True when a valid, unexpired post-restore grace marker matches {@code expectedIso}. */
    public static boolean isRestoreGraceActive(String raw, String expectedIso, long nowMs) {
        if (raw == null || raw.trim().isEmpty()) {
            return false;
        }
        String exp = normalizeIso(expectedIso);
        if (exp.isEmpty()) {
            return false;
        }
        String s = raw.trim();
        int sep = s.indexOf('|');
        if (sep <= 0 || sep >= s.length() - 1) {
            return false;
        }
        String gIso = normalizeIso(s.substring(0, sep));
        if (!exp.equals(gIso)) {
            return false;
        }
        try {
            long expiresAt = Long.parseLong(s.substring(sep + 1).trim());
            return expiresAt > 0L && nowMs < expiresAt;
        } catch (NumberFormatException ignored) {
            return false;
        }
    }

    /**
     * True when an idle background country check should defer locking right after a cross-region
     * snapshot restore so the user has time to switch VPN nodes. Always returns {@code false}
     * whenever the target process is running or launching (strict fail-closed).
     */
    public static boolean shouldDeferLockForRestoreGrace(String graceRaw, String expectedIso,
                                                         String liveIso,
                                                         boolean targetActiveOrLaunching,
                                                         long nowMs) {
        if (targetActiveOrLaunching || !isRestoreGraceActive(graceRaw, expectedIso, nowMs)) {
            return false;
        }
        String exp = normalizeIso(expectedIso);
        String live = normalizeIso(liveIso);
        if (!live.isEmpty() && live.equals(exp)) {
            return false;
        }
        return true;
    }

    /**
     * True when an existing {@code .restoregrace} file can be cleaned up (expired, live VPN
     * egress has aligned with {@code expectedIso}, or mismatched past the 15s {@code doApply()}
     * handoff window so an async cross-region apply never deletes its own fresh grace marker).
     */
    public static boolean isRestoreGraceSatisfied(String graceRaw, String expectedIso,
                                                  String liveIso, long nowMs) {
        if (graceRaw == null || graceRaw.trim().isEmpty()) {
            return false;
        }
        String s = graceRaw.trim();
        int sep = s.indexOf('|');
        if (sep <= 0 || sep >= s.length() - 1) {
            return true;
        }
        String gIso = normalizeIso(s.substring(0, sep));
        long expiresAt;
        try {
            expiresAt = Long.parseLong(s.substring(sep + 1).trim());
        } catch (NumberFormatException ignored) {
            return true;
        }
        if (gIso.isEmpty() || expiresAt <= 0L || nowMs >= expiresAt) {
            return true;
        }
        String exp = normalizeIso(expectedIso);
        String live = normalizeIso(liveIso);
        if (!exp.isEmpty() && exp.equals(gIso)) {
            return exp.equals(live);
        }
        // Grace targets a different ISO: protect freshly-written markers during async doApply()
        // handoff (<15s old) from being deleted before ip-guard.conf updates to gIso.
        long remaining = expiresAt - nowMs;
        return remaining <= (RESTORE_GRACE_TTL_MS - RESTORE_GRACE_HANDOFF_MS);
    }

    /**
     * Parses the resumed foreground package name from an Android events logcat line
     * ({@code wm_set_resumed_activity} or {@code am_focused_activity}).
     */
    public static String parseResumedPackageFromEventLine(String line) {
        if (line == null || line.isEmpty()) {
            return "";
        }
        if (!line.contains("wm_set_resumed_activity") && !line.contains("am_focused_activity")) {
            return "";
        }
        int lb = line.indexOf('[');
        int rb = line.indexOf(']', lb + 1);
        if (lb < 0 || rb <= lb) {
            return "";
        }
        String body = line.substring(lb + 1, rb);
        for (String part : body.split(",")) {
            String trimmed = part.trim();
            int slash = trimmed.indexOf('/');
            if (slash > 0) {
                String pkg = trimmed.substring(0, slash).trim();
                if (ShellQuote.packageName(pkg)) {
                    return pkg;
                }
            }
        }
        return "";
    }

    /**
     * Parses the started process/package name from an Android {@code am_proc_start} events line,
     * e.g. {@code am_proc_start: [0,15111,10391,com.anthropic.claude,next-top-activity,...]}.
     */
    public static String parseStartedPackageFromProcStartLine(String line) {
        if (line == null || !line.contains("am_proc_start")) {
            return "";
        }
        int lb = line.indexOf('[');
        int rb = line.indexOf(']', lb + 1);
        if (lb < 0 || rb <= lb) {
            return "";
        }
        String[] parts = line.substring(lb + 1, rb).split(",");
        if (parts.length < 4) {
            return "";
        }
        String proc = parts[3].trim();
        int colon = proc.indexOf(':');
        if (colon > 0) {
            proc = proc.substring(0, colon);
        }
        return ShellQuote.packageName(proc) ? proc : "";
    }

    /** Extracts the active Android VpnService owner package from {@code dumpsys connectivity}. */
    public static String parseVpnPackageFromConnectivity(String dumpsysText) {
        if (dumpsysText == null || dumpsysText.isEmpty()) {
            return "";
        }
        int idx = 0;
        while (idx >= 0) {
            int pos = dumpsysText.indexOf("VPN:", idx);
            if (pos < 0) {
                return "";
            }
            int start = pos + 4;
            int end = start;
            while (end < dumpsysText.length()) {
                char ch = dumpsysText.charAt(end);
                if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
                        || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_') {
                    end++;
                } else {
                    break;
                }
            }
            String candidate = dumpsysText.substring(start, end);
            if (ShellQuote.packageName(candidate) && candidate.contains(".")) {
                return candidate;
            }
            idx = end;
        }
        return "";
    }

    /** True when {@code pkg} is the active VPN host or a known Android proxy/VPN controller app. */
    public static boolean isKnownProxyPackage(String pkg, String dynamicVpnPkg) {
        if (pkg == null || pkg.isEmpty()) {
            return false;
        }
        String p = pkg.trim();
        if (dynamicVpnPkg != null && !dynamicVpnPkg.isEmpty() && p.equals(dynamicVpnPkg.trim())) {
            return true;
        }
        String lower = p.toLowerCase(Locale.ROOT);
        if (lower.equals("com.follow.clash")
                || lower.equals("com.github.metacubex.clash.meta")
                || lower.equals("com.github.kr328.clash")
                || lower.equals("com.github.kr328.clash.foss")
                || lower.equals("io.nekohasekai.sfa")
                || lower.equals("io.nekohasekai.sagernet")
                || lower.equals("com.v2ray.ang")
                || lower.equals("moe.nb4a")
                || lower.equals("com.getsurfboard")
                || lower.equals("com.wireguard.android")
                || lower.equals("com.tailscale.ipn")
                || lower.equals("app.hiddify.com")
                || lower.equals("com.nebula.karing")
                || lower.equals("com.matsuri.v2")
                || lower.equals("com.cloudflare.onedotonedotonedotone")
                || lower.equals("org.outline.android.client")
                || lower.equals("com.github.shadowsocks")
                || lower.equals("com.v2ray.v2fly")
                || lower.equals("dev.mihomo.app")) {
            return true;
        }
        return lower.contains(".clash")
                || lower.contains(".v2ray")
                || lower.contains(".singbox")
                || lower.contains(".nekobox")
                || lower.contains(".sagernet")
                || lower.contains(".surfboard")
                || lower.contains(".wireguard")
                || lower.contains(".shadowsocks");
    }

    /** Classifies an {@code ip monitor link route} line for event-driven gating. */
    public static int classifyNetlinkLine(String line) {
        if (line == null) {
            return NETLINK_IGNORE;
        }
        String s = line.trim();
        return classifyNetlinkLine(line, "");
    }

    /**
     * Classifies an {@code ip monitor link route} line, also recognizing a live custom-named
     * active tunnel interface (e.g. {@code meta0}, {@code sing0}) for 0ms {@link #NETLINK_TUN_DROP}.
     */
    public static int classifyNetlinkLine(String line, String activeTunIface) {
        if (line == null) {
            return NETLINK_IGNORE;
        }
        String s = line.trim();
        if (s.isEmpty() || s.contains(" lo ") || s.contains(" lo:")
                || s.startsWith("local ") || s.startsWith("broadcast ")
                || s.startsWith("Deleted local ") || s.startsWith("Deleted broadcast ")
                || s.contains("fe80::") || s.contains("ff00::")) {
            return NETLINK_IGNORE;
        }
        String lower = s.toLowerCase(Locale.ROOT);
        boolean mentionsTun = lower.contains(" tun") || lower.contains(" utun")
                || lower.contains(" wg") || lower.contains(" tailscale")
                || lower.contains(" ppp") || lower.contains(" zt") || lower.contains(" warp")
                || lower.contains(": tun") || lower.contains(": utun")
                || lower.contains(": wg") || lower.contains(": tailscale")
                || lower.contains(": ppp") || lower.contains(": zt") || lower.contains(": warp");
        if (!mentionsTun && activeTunIface != null) {
            String act = activeTunIface.trim().toLowerCase(Locale.ROOT);
            if (!act.isEmpty() && isSafeIfaceName(act) && !isExcludedCarrierOrPhysicalIface(act)) {
                if (lower.contains(" " + act + " ") || lower.contains(" " + act + ":")
                        || lower.contains(": " + act + ":") || lower.contains(": " + act + " ")
                        || lower.endsWith(" " + act)) {
                    mentionsTun = true;
                }
            }
        }
        if (mentionsTun && (lower.startsWith("deleted ") || lower.contains("state down")
                || lower.contains("no-carrier"))) {
            return NETLINK_TUN_DROP;
        }
        if (mentionsTun || lower.startsWith("default ") || lower.startsWith("deleted default ")
                || lower.contains("dev wlan") || lower.contains("dev rmnet")
                || lower.contains("dev ccmni") || lower.contains("dev eth")
                || lower.contains("wlan0") || lower.contains("rmnet")
                || lower.contains("ccmni") || lower.contains("state up")
                || lower.contains("state down")) {
            return NETLINK_ROUTE_CHANGE;
        }
        return NETLINK_IGNORE;
    }

    /** True when {@code name} is a safe Linux network interface identifier (1..15 chars). */
    public static boolean isSafeIfaceName(String name) {
        return name != null && name.matches("[A-Za-z0-9_.-]{1,15}");
    }

    /**
     * True when {@code name} is a physical NIC, loopback, carrier VoWiFi ePDG tunnel, or
     * kernel-internal encap stub that must never be treated as a user proxy VPN tunnel.
     */
    public static boolean isExcludedCarrierOrPhysicalIface(String name) {
        if (name == null || name.isEmpty()) {
            return true;
        }
        String n = name.toLowerCase(Locale.ROOT);
        return "lo".equals(n)
                || n.startsWith("wlan")
                || n.startsWith("swlan")
                || n.startsWith("rmnet")
                || n.startsWith("r_rmnet")
                || n.startsWith("ccmni")
                || n.startsWith("epdg")
                || n.startsWith("eth")
                || n.startsWith("p2p")
                || n.startsWith("dummy")
                || n.startsWith("bond")
                || n.startsWith("sit")
                || n.startsWith("gre")
                || n.startsWith("ip_vti")
                || n.startsWith("ip6_vti")
                || n.startsWith("ip6tnl")
                || n.startsWith("tunl")
                || n.startsWith("erspan")
                || n.startsWith("ifb")
                || n.startsWith("wifi-aware")
                || n.startsWith("ap")
                || n.startsWith("bt-pan")
                || n.startsWith("usb")
                || n.startsWith("rndis")
                || n.startsWith("ncm");
    }

    /**
     * Parses the egress device name following {@code dev } from {@code ip route get 1.1.1.1 ...}
     * output, returning {@code ""} when unreachable or invalid.
     */
    public static String parseRouteDevice(String routeOutput) {
        if (routeOutput == null || routeOutput.isEmpty()) {
            return "";
        }
        String firstLine = routeOutput.trim();
        int nl = firstLine.indexOf('\n');
        if (nl > 0) {
            firstLine = firstLine.substring(0, nl).trim();
        }
        if (firstLine.isEmpty() || firstLine.toLowerCase(Locale.ROOT).contains("unreachable")) {
            return "";
        }
        String[] toks = firstLine.split("\\s+");
        for (int i = 0; i + 1 < toks.length; i++) {
            if ("dev".equals(toks[i])) {
                String dev = toks[i + 1].trim();
                return isSafeIfaceName(dev) ? dev : "";
            }
        }
        return "";
    }

    /**
     * Name-agnostic classifier for an active target tunnel interface: returns {@code true} when
     * the interface is UP/UNKNOWN ({@code operUp}), not a physical/carrier/ePDG interface, and
     * EITHER carries Linux kernel TUN/WireGuard proof ({@code hasKernelTunProof}: sysfs
     * {@code tun_flags} or {@code DEVTYPE=wireguard}) OR matches a standard tunnel prefix.
     */
    public static boolean isActiveTargetTunnelIface(String ifaceName,
                                                    boolean hasKernelTunProof,
                                                    boolean operUp) {
        if (!operUp || !isSafeIfaceName(ifaceName) || isExcludedCarrierOrPhysicalIface(ifaceName)) {
            return false;
        }
        return hasKernelTunProof || isTunnelInterfaceName(ifaceName);
    }

    /**
     * POSIX/mksh snippet assigning {@code outVar} to the active tunnel interface routed by
     * {@code uidVar} (if non-empty) via {@code ip route get 1.1.1.1 uid "$<uidVar>"} plus Linux
     * kernel {@code /sys/class/net/<dev>/tun_flags} and {@code DEVTYPE=wireguard} verification.
     * Ignores physical NICs, carrier {@code epdg*} tunnels, and unrouted side TUNs (such as
     * transparent TPROXY's idle {@code netproxy}). Falls back to standard prefixes only when
     * target UID routing is unavailable.
     */
    public static String shellDetectActiveTunSnippet(String uidVar, String outVar) {
        String out = (outVar != null && outVar.matches("[A-Za-z_][A-Za-z0-9_]*")) ? outVar : "KTUN";
        String uid = (uidVar != null && uidVar.matches("[A-Za-z_][A-Za-z0-9_]*")) ? uidVar : "";
        StringBuilder sb = new StringBuilder();
        sb.append(out).append("=''; RDEV=''; ");
        if (!uid.isEmpty()) {
            sb.append("if [ -n \"$").append(uid).append("\" ]; then ")
                    .append("RDEV=$(ip route get 1.1.1.1 uid \"$").append(uid)
                    .append("\" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"dev\" && i<NF){print $(i+1); exit}}'); ")
                    .append("fi; ");
        }
        sb.append("if [ -n \"$RDEV\" ]; then ")
                .append("case \"$RDEV\" in ")
                .append("lo|wlan*|swlan*|rmnet*|r_rmnet*|ccmni*|epdg*|eth*|p2p*|dummy*|bond*|sit*|gre*|ip_vti*|ip6_vti*|ip6tnl*|tunl*|erspan*|ifb*|wifi-aware*|ap*|bt-pan*|usb*|rndis*|ncm*) ;; ")
                .append("*) ST=$(cat \"/sys/class/net/$RDEV/operstate\" 2>/dev/null); ")
                .append("if [ \"$ST\" != \"down\" ]; then ")
                .append("if [ -f \"/sys/class/net/$RDEV/tun_flags\" ] || grep -q 'DEVTYPE=wireguard' \"/sys/class/net/$RDEV/uevent\" 2>/dev/null; then ")
                .append(out).append("=\"$RDEV\"; ")
                .append("else case \"$RDEV\" in tun*|utun*|wg*|tailscale*|ppp*|zt*|warp*) ")
                .append(out).append("=\"$RDEV\" ;; esac; fi; ")
                .append("fi ;; esac; ")
                .append("else ")
                .append("for d in /sys/class/net/*; do n=\"${d##*/}\"; ")
                .append("case \"$n\" in tun*|utun*|wg*|tailscale*|ppp*|zt*|warp*) ")
                .append("ST=$(cat \"$d/operstate\" 2>/dev/null); ")
                .append("if [ \"$ST\" != \"down\" ]; then ").append(out).append("=\"$n\"; break; fi ;; ")
                .append("esac; done; ")
                .append("fi; ");
        return sb.toString();
    }

    /** True when the interface name is a known VPN / WireGuard / Tailscale / ZeroTier tunnel device. */
    public static boolean isTunnelInterfaceName(String name) {
        if (name == null || name.isEmpty()) {
            return false;
        }
        String n = name.toLowerCase(Locale.ROOT);
        return n.startsWith("tun")
                || n.startsWith("utun")
                || n.startsWith("wg")
                || n.startsWith("tailscale")
                || n.startsWith("ppp")
                || n.startsWith("zt")
                || n.startsWith("warp");
    }

    /** Formats the per-target external incident log file path (outside target directories). */
    public static String netEventPath(String targetId) {
        String id = safeId(targetId);
        return LOCK_DIR + "/" + id + ".netevent";
    }

    /** Builds a comma-separated uppercase restricted-ISO list safe for shell config files. */
    public static String restrictedCsv(Collection<String> isos) {
        Set<String> clean = new LinkedHashSet<String>();
        if (isos != null) {
            for (String s : isos) {
                String norm = normalizeIso(s);
                if (!norm.isEmpty()) {
                    clean.add(norm);
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        for (String iso : clean) {
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(iso);
        }
        return sb.toString();
    }

    /**
     * Inserts an idempotent kernel Netfilter UID-level kill-switch rule in custom chain
     * {@link #IPTABLES_CHAIN} for {@code targetPkg} only (blocking TCP/UDP/QUIC/DNS for that UID).
     */
    public static String shellBlockUidCommand(String targetPkg) {
        if (!ShellQuote.packageName(targetPkg)) {
            return "true";
        }
        return "TUID=$(pm list packages -U " + targetPkg + " 2>/dev/null | sed -n 's/.*uid://p' | head -1); "
                + "if [ -n \"$TUID\" ]; then "
                + "for IPT in iptables ip6tables; do "
                + "$IPT -N " + IPTABLES_CHAIN + " 2>/dev/null || true; "
                + "$IPT -C OUTPUT -j " + IPTABLES_CHAIN + " 2>/dev/null || $IPT -I OUTPUT 1 -j " + IPTABLES_CHAIN + " 2>/dev/null || true; "
                + "$IPT -C " + IPTABLES_CHAIN + " -m owner --uid-owner \"$TUID\" -j REJECT 2>/dev/null || "
                + "$IPT -I " + IPTABLES_CHAIN + " 1 -m owner --uid-owner \"$TUID\" -j REJECT 2>/dev/null || true; "
                + "done; fi";
    }

    /** Removes any kernel Netfilter UID block rules for {@code targetPkg}. */
    public static String shellUnblockUidCommand(String targetPkg) {
        if (!ShellQuote.packageName(targetPkg)) {
            return "true";
        }
        return "TUID=$(pm list packages -U " + targetPkg + " 2>/dev/null | sed -n 's/.*uid://p' | head -1); "
                + "if [ -n \"$TUID\" ]; then "
                + "for IPT in iptables ip6tables; do "
                + "while $IPT -D " + IPTABLES_CHAIN + " -m owner --uid-owner \"$TUID\" -j REJECT 2>/dev/null; do :; done; "
                + "done; fi";
    }

    /**
     * Returns true when kernel default-deny tunnel-only firewall ({@link #IPTABLES_TUN_LOCK_CHAIN})
     * must be armed: strict {@code BLOCK_KILL} mode, {@code killOnDrop} enabled, and an active
     * tunnel interface ({@code EXPECT_TUN=1}) rather than transparent TPROXY/REDIRECT on wlan0.
     */
    public static boolean shouldEngageTunLock(String guardMode, Config cfg, boolean expectTun) {
        return expectTun
                && cfg != null
                && cfg.killOnDrop
                && BodyguardPolicy.MODE_BLOCK_KILL.equals(BodyguardPolicy.normalizeMode(guardMode));
    }

    /**
     * Builds an atomic kernel Netfilter default-deny chain ({@link #IPTABLES_TUN_LOCK_CHAIN}) on
     * both {@code iptables} and {@code ip6tables}: allows loopback, standard tunnel prefixes
     * ({@code lo}, {@code tun+}, {@code utun+}, {@code wg+}, {@code tailscale+}, {@code ppp+},
     * {@code zt+}, {@code warp+}), and any validated custom-named active tunnel interfaces
     * (e.g. {@code meta0}, {@code sing0}) while rejecting all direct non-tunnel egress for the
     * specified numeric target UIDs at 0ms even if every userspace daemon and hook is absent.
     */
    public static String shellApplyTunLockUidsCommand(Collection<String> numericUids) {
        return shellApplyTunLockUidsCommand(numericUids, null);
    }

    public static String shellApplyTunLockUidsCommand(Collection<String> numericUids,
                                                      Collection<String> extraTunnelIfaces) {
        Set<String> valid = new LinkedHashSet<String>();
        if (numericUids != null) {
            for (String u : numericUids) {
                if (u != null && u.trim().matches("\\d+")) {
                    valid.add(u.trim());
                }
            }
        }
        if (valid.isEmpty()) {
            return shellClearTunLockCommand();
        }
        Set<String> customIfaces = new LinkedHashSet<String>();
        if (extraTunnelIfaces != null) {
            for (String raw : extraTunnelIfaces) {
                if (raw == null) {
                    continue;
                }
                String iface = raw.trim();
                if (isSafeIfaceName(iface)
                        && !isExcludedCarrierOrPhysicalIface(iface)
                        && !isTunnelInterfaceName(iface)) {
                    customIfaces.add(iface);
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        sb.append("for IPT in iptables ip6tables; do ")
                .append("$IPT -N ").append(IPTABLES_TUN_LOCK_CHAIN).append(" 2>/dev/null || true; ")
                .append("$IPT -F ").append(IPTABLES_TUN_LOCK_CHAIN).append(" 2>/dev/null || true; ")
                .append("$IPT -C OUTPUT -j ").append(IPTABLES_TUN_LOCK_CHAIN)
                .append(" 2>/dev/null || $IPT -I OUTPUT 1 -j ").append(IPTABLES_TUN_LOCK_CHAIN)
                .append(" 2>/dev/null || true; ")
                .append("$IPT -A ").append(IPTABLES_TUN_LOCK_CHAIN).append(" -o lo -j RETURN 2>/dev/null || true; ")
                .append("$IPT -A ").append(IPTABLES_TUN_LOCK_CHAIN).append(" -o tun+ -j RETURN 2>/dev/null || true; ")
                .append("$IPT -A ").append(IPTABLES_TUN_LOCK_CHAIN).append(" -o utun+ -j RETURN 2>/dev/null || true; ")
                .append("$IPT -A ").append(IPTABLES_TUN_LOCK_CHAIN).append(" -o wg+ -j RETURN 2>/dev/null || true; ")
                .append("$IPT -A ").append(IPTABLES_TUN_LOCK_CHAIN).append(" -o tailscale+ -j RETURN 2>/dev/null || true; ")
                .append("$IPT -A ").append(IPTABLES_TUN_LOCK_CHAIN).append(" -o ppp+ -j RETURN 2>/dev/null || true; ")
                .append("$IPT -A ").append(IPTABLES_TUN_LOCK_CHAIN).append(" -o zt+ -j RETURN 2>/dev/null || true; ")
                .append("$IPT -A ").append(IPTABLES_TUN_LOCK_CHAIN).append(" -o warp+ -j RETURN 2>/dev/null || true; ");
        for (String iface : customIfaces) {
            sb.append("$IPT -A ").append(IPTABLES_TUN_LOCK_CHAIN)
                    .append(" -o ").append(iface).append(" -j RETURN 2>/dev/null || true; ");
        }
        for (String uid : valid) {
            sb.append("$IPT -A ").append(IPTABLES_TUN_LOCK_CHAIN)
                    .append(" -m owner --uid-owner ").append(uid)
                    .append(" -j REJECT 2>/dev/null || true; ");
        }
        sb.append("done");
        return sb.toString();
    }

    /** Cleanly unhooks and deletes {@link #IPTABLES_TUN_LOCK_CHAIN} from iptables and ip6tables. */
    public static String shellClearTunLockCommand() {
        return "for IPT in iptables ip6tables; do "
                + "while $IPT -D OUTPUT -j " + IPTABLES_TUN_LOCK_CHAIN + " 2>/dev/null; do :; done; "
                + "$IPT -F " + IPTABLES_TUN_LOCK_CHAIN + " 2>/dev/null || true; "
                + "$IPT -X " + IPTABLES_TUN_LOCK_CHAIN + " 2>/dev/null || true; "
                + "done";
    }

    /** Cleanly unhooks and deletes {@link #IPTABLES_CHAIN} and {@link #IPTABLES_TUN_LOCK_CHAIN}. */
    public static String shellUnblockAllCommand() {
        return "for IPT in iptables ip6tables; do "
                + "while $IPT -D OUTPUT -j " + IPTABLES_CHAIN + " 2>/dev/null; do :; done; "
                + "$IPT -F " + IPTABLES_CHAIN + " 2>/dev/null || true; "
                + "$IPT -X " + IPTABLES_CHAIN + " 2>/dev/null || true; "
                + "while $IPT -D OUTPUT -j " + IPTABLES_TUN_LOCK_CHAIN + " 2>/dev/null; do :; done; "
                + "$IPT -F " + IPTABLES_TUN_LOCK_CHAIN + " 2>/dev/null || true; "
                + "$IPT -X " + IPTABLES_TUN_LOCK_CHAIN + " 2>/dev/null || true; "
                + "done";
    }

    public static String shellQuickCheckCommand(String selfPkg) {
        return shellQuickCheckCommand(selfPkg, "");
    }

    /**
     * Quick single-shot shell verification used by the Unlock button to check whether proxy &amp;
     * egress country have recovered before clearing the UID kill-switch and process lock.
     * When {@code targetId} is provided, probes that target's split-routing domains first.
     */
    public static String shellQuickCheckCommand(String selfPkg, String targetId) {
        if (!ShellQuote.packageName(selfPkg)) {
            return "echo 'QUICK vpn=0 tproxy=0 ip= cc='";
        }
        String safeTarget = (targetId != null && targetId.matches("[a-z0-9-]{1,24}"))
                ? " " + targetId : "";
        TargetSpec spec = (targetId != null && !targetId.isEmpty())
                ? TargetRegistry.findById(targetId) : null;
        String uidResolve = (spec != null && ShellQuote.packageName(spec.packageName()))
                ? "TUID=$(pm list packages -U " + spec.packageName() + " 2>/dev/null | sed -n 's/.*uid://p' | head -1); "
                : "TUID=''; ";
        return uidResolve
                + shellDetectActiveTunSnippet("TUID", "KTUN")
                + "VPN=0; [ -n \"$KTUN\" ] && VPN=1; "
                + "TP=0; "
                + "if iptables -t nat -S 2>/dev/null | grep -qE -- '-j (REDIRECT|TPROXY)( |$)' || "
                + "iptables -t mangle -S 2>/dev/null | grep -qE -- '-j TPROXY( |$)'; then TP=1; fi; "
                + "APK=$(pm path " + selfPkg + " 2>/dev/null | cut -d: -f2); "
                + "EG=''; "
                + "if [ -n \"$APK\" ]; then "
                + "EG=$(app_process -Djava.class.path=$APK /system/bin com.walter.claudewilson.Bridge egress" + safeTarget + " 2>/dev/null | grep '^EGRESS ' | head -1); "
                + "fi; "
                + "echo \"QUICK vpn=$VPN tproxy=$TP $EG\"";
    }

    /**
     * Stops the persistent {@code Bridge guard} daemon (and any legacy {@code ip-guard.sh}),
     * cleans up all child {@code ip monitor} / {@code logcat} processes, removes config files,
     * and clears any active {@link #IPTABLES_CHAIN} rules cleanly.
     */
    public static String shellStopCommand() {
        return "rm -f " + CONF_PATH + " " + SCRIPT_PATH + " " + GUARD_HEARTBEAT_PATH + "; "
                + "if [ -f " + PID_PATH + " ]; then "
                + "  P=$(cat " + PID_PATH + " 2>/dev/null); "
                + "  if [ -n \"$P\" ]; then "
                + "    for C in $(ps -ef 2>/dev/null | awk -v p=\"$P\" '$3==p{print $2}'); do "
                + "      pkill -9 -P \"$C\" 2>/dev/null; kill -9 \"$C\" 2>/dev/null; "
                + "    done; "
                + "    pkill -9 -P \"$P\" 2>/dev/null; kill -9 \"$P\" 2>/dev/null; "
                + "  fi; "
                + "  rm -f " + PID_PATH + "; "
                + "fi; "
                + "for P in $(ps -ef 2>/dev/null | grep -E 'claudewilson\\.Bridge guard|ip-guard\\.sh|ip monitor link route|wm_set_resumed_activity' | grep -v grep | awk '{print $2}'); do "
                + "  pkill -9 -P \"$P\" 2>/dev/null; kill -9 \"$P\" 2>/dev/null; "
                + "done; "
                + shellUnblockAllCommand() + "; echo ok";
    }

    /**
     * Full fail-open cleanup executed only when ClaudeWilson itself is uninstalled while the
     * headless daemon is running:
     * <ul>
     *   <li>Clears all {@code cw_ipg_*} UID iptables block rules.</li>
     *   <li>Removes persisted {@code .lock}/{@code .lockreason} files and writes fresh
     *       {@code .unlock} timestamps so {@code SystemBodyguardHooks} inside {@code system_server}
     *       immediately releases both disk and in-memory locks without requiring a reboot.</li>
     *   <li>Disarms standalone {@code guard.mode} to {@code OFF} and removes {@code ip-guard.conf}.</li>
     *   <li>Stops IPv6 watchdogs and restores kernel IPv6 via {@link Ipv6Policy#shellRestoreCommand}.</li>
     * </ul>
     */
    public static String shellUninstallCleanupCommand(Collection<String> targetIds) {
        StringBuilder sb = new StringBuilder();
        sb.append(shellUnblockAllCommand()).append("; ");
        sb.append("mkdir -p ").append(DIR).append(" ").append(LOCK_DIR).append("; ");
        sb.append("NOW=$(date +%s 2>/dev/null); [ -n \"$NOW\" ] && NOW=\"${NOW}000\" || NOW=9999999999999; ");
        if (targetIds != null) {
            Set<String> seen = new LinkedHashSet<String>();
            for (String raw : targetIds) {
                if (raw == null || raw.trim().isEmpty()) {
                    continue;
                }
                String tid = safeId(raw);
                if (seen.add(tid)) {
                    sb.append("rm -f ").append(LOCK_DIR).append('/').append(tid).append(".lock ")
                            .append(LOCK_DIR).append('/').append(tid).append(".lockreason; ")
                            .append("printf '%s' \"$NOW\" > ").append(LOCK_DIR).append('/')
                            .append(tid).append(".unlock && chmod 644 ").append(LOCK_DIR)
                            .append('/').append(tid).append(".unlock; ");
                }
            }
        }
        sb.append("printf '%s' '").append(BodyguardPolicy.MODE_OFF).append("' > ")
                .append(DIR).append("/guard.mode && chmod 644 ").append(DIR).append("/guard.mode; ");
        sb.append("rm -f ").append(CONF_PATH).append(' ').append(PID_PATH)
                .append(' ').append(GUARD_HEARTBEAT_PATH).append("; ");
        sb.append(Ipv6Policy.shellRestoreCommand());
        return sb.toString();
    }

    /**
     * Writes {@link #CONF_PATH} atomically and ensures the single-instance persistent root Java
     * daemon ({@code Bridge guard}) is running on the current APK. When already running on the
     * same APK, the daemon hot-reloads {@link #CONF_PATH} without restarting.
     */
    public static String shellSyncCommand(String guardMode, Config cfg,
                                          String selfPkg, String targetId, String targetPkg,
                                          String targetLabel, String expectedIso,
                                          Collection<String> restrictedIsos) {
        String mode = BodyguardPolicy.normalizeMode(guardMode);
        Config c = cfg == null ? Config.defaults() : cfg;
        String exp = normalizeIso(expectedIso);
        if (BodyguardPolicy.MODE_OFF.equals(mode) || !c.anyEnabled()
                || exp.isEmpty() || !ShellQuote.packageName(selfPkg)
                || !ShellQuote.packageName(targetPkg)) {
            return shellStopCommand();
        }
        String tid = safeId(targetId);
        String label = safeAsciiLabel(targetLabel, tid);
        String restCsv = restrictedCsv(restrictedIsos);
        int kDrop = c.killOnDrop ? 1 : 0;
        int kRest = c.killOnRestricted ? 1 : 0;
        int pollMin = (c.pollEveryMin && c.needsCountryCheck()) ? 1 : 0;

        StringBuilder sb = new StringBuilder();
        sb.append("mkdir -p ").append(DIR).append(" ").append(LOCK_DIR)
                .append(" && chmod 755 ").append(DIR).append(" ").append(LOCK_DIR).append("; ");
        sb.append("APK=$(pm path ").append(selfPkg).append(" 2>/dev/null | cut -d: -f2 | head -1); ");
        sb.append("EXP_TUN=0; EXP_PROXY=0; EXP_VPN_SVC=0; ")
                .append("TUID=$(pm list packages -U ").append(targetPkg)
                .append(" 2>/dev/null | sed -n 's/.*uid://p' | head -1); ")
                .append(shellDetectActiveTunSnippet("TUID", "KTUN"))
                .append("if [ -n \"$KTUN\" ]; then EXP_TUN=1; EXP_PROXY=1; fi; ")
                .append("if [ \"$EXP_TUN\" = \"1\" ]; then ")
                .append("dumpsys connectivity 2>/dev/null | grep -qE 'Transports: [^ ]*VPN' && EXP_VPN_SVC=1; ")
                .append("fi; ")
                .append("if [ \"$EXP_PROXY\" = \"0\" ]; then ")
                .append("iptables -t nat -S 2>/dev/null | grep -qE -- '-j (REDIRECT|TPROXY)( |$)' && EXP_PROXY=1; ")
                .append("iptables -t mangle -S 2>/dev/null | grep -qE -- '-j TPROXY( |$)' && EXP_PROXY=1; ")
                .append("fi; ");
        sb.append("cat > ").append(CONF_PATH).append(".tmp << CW_IPCONF_EOF\n")
                .append("MODE=").append(mode).append('\n')
                .append("SELF_PKG=").append(selfPkg).append('\n')
                .append("APK_PATH=$APK\n")
                .append("TARGET_ID=").append(tid).append('\n')
                .append("TARGET_PKG=").append(targetPkg).append('\n')
                .append("TARGET_LABEL=").append(label).append('\n')
                .append("EXPECTED_ISO=").append(exp).append('\n')
                .append("KILL_ON_DROP=").append(kDrop).append('\n')
                .append("KILL_ON_RESTRICTED=").append(kRest).append('\n')
                .append("DRIFT_POLICY=").append(c.driftPolicy).append('\n')
                .append("SAME_COUNTRY_POLICY=").append(c.sameCountryPolicy).append('\n')
                .append("POLL_MIN=").append(pollMin).append('\n')
                .append("RESTRICTED_CSV=").append(restCsv).append('\n')
                .append("EXPECT_TUN=$EXP_TUN\n")
                .append("EXPECT_VPN_SVC=$EXP_VPN_SVC\n")
                .append("EXPECT_PROXY=$EXP_PROXY\n")
                .append("CW_IPCONF_EOF\n");
        sb.append("chmod 644 ").append(CONF_PATH).append(".tmp && mv -f ")
                .append(CONF_PATH).append(".tmp ").append(CONF_PATH).append("; ");
        // Retire any legacy ip-guard.sh daemon from prior APK versions.
        sb.append("rm -f ").append(SCRIPT_PATH).append("; ")
                .append("for LP in $(ps -ef 2>/dev/null | grep 'ip-guard\\.sh' | grep -v grep | awk '{print $2}'); do ")
                .append("  for LC in $(ps -ef 2>/dev/null | awk -v p=\"$LP\" '$3==p{print $2}'); do kill -9 \"$LC\" 2>/dev/null; done; ")
                .append("  kill -9 \"$LP\" 2>/dev/null; ")
                .append("done; ");
        // Keep the single persistent Bridge guard process if it is alive on the exact current APK.
        sb.append("KEEP=''; ")
                .append("if [ -f ").append(PID_PATH).append(" ]; then ")
                .append("  P=$(cat ").append(PID_PATH).append(" 2>/dev/null); ")
                .append("  if [ -n \"$P\" ] && kill -0 \"$P\" 2>/dev/null ")
                .append("    && grep -qa 'com.walter.claudewilson.Bridge' \"/proc/$P/cmdline\" 2>/dev/null ")
                .append("    && [ -n \"$APK\" ] && grep -qa \"$APK\" \"/proc/$P/cmdline\" 2>/dev/null; then ")
                .append("    KEEP=\"$P\"; ")
                .append("  fi; ")
                .append("fi; ")
                .append("for P in $(ps -ef 2>/dev/null | grep 'claudewilson\\.Bridge guard' | grep -v grep | awk '{print $2}'); do ")
                .append("  if [ -z \"$KEEP\" ] && [ -n \"$APK\" ] && grep -qa \"$APK\" \"/proc/$P/cmdline\" 2>/dev/null; then ")
                .append("    KEEP=\"$P\"; echo \"$P\" > ").append(PID_PATH).append("; ")
                .append("  elif [ \"$P\" != \"$KEEP\" ]; then ")
                .append("    for C in $(ps -ef 2>/dev/null | awk -v p=\"$P\" '$3==p{print $2}'); do kill -9 \"$C\" 2>/dev/null; done; ")
                .append("    kill -9 \"$P\" 2>/dev/null; ")
                .append("  fi; ")
                .append("done; ")
                .append("for OP in $(ps -ef 2>/dev/null | grep -E 'ip monitor link route|wm_set_resumed_activity' | grep -v grep | awk '$3==1{print $2}'); do ")
                .append("  kill -9 \"$OP\" 2>/dev/null; ")
                .append("done; ")
                .append("if [ -z \"$KEEP\" ] && [ -n \"$APK\" ]; then ")
                .append("  nohup app_process -Djava.class.path=\"$APK\" /system/bin com.walter.claudewilson.Bridge guard </dev/null >/dev/null 2>&1 & ")
                .append("fi; ")
                .append("echo ok");
        return sb.toString();
    }

    private static boolean isInSet(Set<String> set, String iso) {
        if (set == null || set.isEmpty() || iso.isEmpty()) {
            return false;
        }
        return set.contains(iso) || set.contains(iso.toLowerCase(Locale.ROOT));
    }

    private static String safeId(String id) {
        if (id == null) {
            return "target";
        }
        String s = id.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9_-]", "");
        return s.isEmpty() ? "target" : s;
    }

    private static String safeAsciiLabel(String label, String fallback) {
        if (label == null) {
            return fallback;
        }
        String s = label.trim().replaceAll("[^A-Za-z0-9 _.-]", "");
        return s.isEmpty() ? fallback : s;
    }

    private static String nn(String s) {
        return s == null ? "" : s;
    }
}
