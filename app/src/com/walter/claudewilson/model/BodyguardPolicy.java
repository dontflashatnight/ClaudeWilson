package com.walter.claudewilson.model;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Pure model for the Target View Bodyguard policy, 8 monitoring gates, and searchable
 * audited-baseline catalog.
 */
public final class BodyguardPolicy {

    public static final String MODE_OFF = "OFF";
    public static final String MODE_OBSERVE = "OBSERVE";
    public static final String MODE_BLOCK_KILL = "BLOCK_KILL";

    public static final String GATE_IP_FLIP = "IP_FLIP";
    public static final String GATE_TELEMETRY_KEY = "TELEMETRY_KEY";
    public static final String GATE_SYS_PROP = "SYS_PROP";
    public static final String GATE_SETTINGS_KEY = "SETTINGS_KEY";
    public static final String GATE_TRIPWIRE_API = "TRIPWIRE_API";
    public static final String GATE_DYNAMIC_CODE = "DYNAMIC_CODE";
    public static final String GATE_SENSITIVE_PATH = "SENSITIVE_PATH";
    public static final String GATE_EGRESS_HOST = "EGRESS_HOST";
    /** Fail-closed startup guard when target launches without an active persona baseline. */
    public static final String GATE_NO_PERSONA = "NO_PERSONA";

    public static final String STATUS_HOOKED = "HOOKED";
    public static final String STATUS_TRIPWIRE = "TRIPWIRE";
    public static final String STATUS_EXEMPT = "EXEMPT";
    public static final String STATUS_CUSTOM = "CUSTOM";

    public static final List<String> ALL_GATES = Collections.unmodifiableList(Arrays.asList(
            GATE_IP_FLIP,
            GATE_TELEMETRY_KEY,
            GATE_SYS_PROP,
            GATE_SETTINGS_KEY,
            GATE_TRIPWIRE_API,
            GATE_DYNAMIC_CODE,
            GATE_SENSITIVE_PATH,
            GATE_EGRESS_HOST));

    private BodyguardPolicy() {
    }

    public static final class SignalEntry {
        public final String key;
        public final String gate;
        public final String status;
        public final String owner;
        public final String version;
        public final boolean custom;

        public SignalEntry(String key, String gate, String status, String owner,
                           String version, boolean custom) {
            this.key = nn(key);
            this.gate = nn(gate);
            this.status = nn(status);
            this.owner = nn(owner);
            this.version = nn(version);
            this.custom = custom;
        }
    }

    public static final class TargetBaseline {
        public final String targetId;
        public final long versionCode;
        public final String versionName;
        public final List<SignalEntry> entries;

        public TargetBaseline(String targetId, long versionCode, String versionName,
                              List<SignalEntry> entries) {
            this.targetId = nn(targetId);
            this.versionCode = versionCode;
            this.versionName = nn(versionName);
            this.entries = Collections.unmodifiableList(
                    entries == null ? Collections.<SignalEntry>emptyList() : entries);
        }
    }

    /** Normalizes any stored mode string, defaulting to OBSERVE on first upgrade. */
    public static String normalizeMode(String raw) {
        if (MODE_OFF.equals(raw) || MODE_OBSERVE.equals(raw) || MODE_BLOCK_KILL.equals(raw)) {
            return raw;
        }
        return MODE_OBSERVE;
    }

    /** Filters baseline + custom entries by gate/CUSTOM filter and case-insensitive substring. */
    public static List<SignalEntry> filter(List<SignalEntry> entries,
                                           String gateOrCustomFilter, String query) {
        if (entries == null || entries.isEmpty()) {
            return Collections.emptyList();
        }
        String f = nn(gateOrCustomFilter).trim();
        String q = nn(query).trim().toLowerCase(Locale.ROOT);
        List<SignalEntry> out = new ArrayList<SignalEntry>();
        for (SignalEntry e : entries) {
            if ("CUSTOM".equals(f)) {
                if (!e.custom) {
                    continue;
                }
            } else if (!f.isEmpty() && !"ALL".equals(f)) {
                if (!f.equals(e.gate)) {
                    continue;
                }
            }
            if (!q.isEmpty()) {
                boolean hit = e.key.toLowerCase(Locale.ROOT).contains(q)
                        || e.owner.toLowerCase(Locale.ROOT).contains(q)
                        || e.gate.toLowerCase(Locale.ROOT).contains(q);
                if (!hit) {
                    continue;
                }
            }
            out.add(e);
        }
        return out;
    }

    /** Counts signals per gate in canonical ALL_GATES order. */
    public static Map<String, Integer> gateCounts(List<SignalEntry> entries) {
        Map<String, Integer> counts = new LinkedHashMap<String, Integer>();
        for (String gate : ALL_GATES) {
            counts.put(gate, Integer.valueOf(0));
        }
        if (entries != null) {
            for (SignalEntry e : entries) {
                Integer cur = counts.get(e.gate);
                counts.put(e.gate, Integer.valueOf(cur == null ? 1 : cur.intValue() + 1));
            }
        }
        return counts;
    }

    /**
     * Pure lock-state decision shared with {@code SystemBodyguardHooks} inside {@code system_server}.
     * A lock from either in-memory auto-lock or persisted {@code .lock} file remains active until a
     * newer {@code .unlock} timestamp supersedes it.
     */
    public static boolean isLockEffective(long memoryLockedAtMs, long lockFileTimeMs,
                                          long unlockFileTimeMs) {
        long effectiveLock = Math.max(memoryLockedAtMs, lockFileTimeMs);
        return effectiveLock > 0L && effectiveLock > unlockFileTimeMs;
    }

    /**
     * True when a newly harvested {@code KILLED} event at {@code eventTimeMs} should engage the
     * process lock and UID kill-switch. Returns false if a newer or equal {@code .unlock}
     * timestamp already superseded the event (e.g. {@code IpGuardDaemon.autoUnlockIpLock}
     * already cleared the lock before the UI harvested {@code .netevent}).
     */
    public static boolean shouldLockFromHarvestedKill(boolean killMode, String action,
                                                      long eventTimeMs,
                                                      boolean sawLockLine,
                                                      long unlockFileTimeMs) {
        if (!killMode || !"KILLED".equalsIgnoreCase(nn(action).trim())) {
            return false;
        }
        if (sawLockLine && unlockFileTimeMs > 0L && eventTimeMs <= unlockFileTimeMs) {
            return false;
        }
        return true;
    }

    /**
     * Returns true only when ClaudeWilson has a previously recorded install stamp and the current
     * APK install stamp differs (i.e. an in-place upgrade occurred, not a fresh install).
     */
    public static boolean isAppStampChanged(String previousStamp, String currentStamp) {
        String prev = nn(previousStamp).trim();
        String curr = nn(currentStamp).trim();
        return !prev.isEmpty() && !curr.isEmpty() && !prev.equals(curr);
    }

    /** Parses the standalone {@code guard.mode} sentinel file; empty/unknown defaults to OFF. */
    public static String parseGuardMode(String raw) {
        String s = nn(raw).trim();
        if (MODE_BLOCK_KILL.equals(s) || MODE_OBSERVE.equals(s) || MODE_OFF.equals(s)) {
            return s;
        }
        return MODE_OFF;
    }

    /** True when Bodyguard must fail-closed (kill target before init) if no persona is active. */
    public static boolean shouldFailClosedWithoutPersona(String guardMode) {
        return MODE_BLOCK_KILL.equals(parseGuardMode(guardMode));
    }

    /**
     * Parses the standalone {@code active.target} sentinel identifying the single primary target
     * group that currently holds the device-wide persona lock; empty means no cross-target lock.
     */
    public static String parseActiveTarget(String raw) {
        String s = nn(raw).trim().toLowerCase(Locale.ROOT);
        if (s.isEmpty() || !s.matches("[a-z0-9_-]{1,32}")) {
            return "";
        }
        return s;
    }

    /**
     * True when {@code targetPrimaryId} is permitted under the currently locked primary target
     * {@code activePrimaryId}. Empty {@code activePrimaryId} permits any target with its own valid
     * payload; otherwise only the matching primary target group (primary + companions) may run.
     */
    public static boolean isTargetAllowedByActiveLock(String activePrimaryId,
                                                      String targetPrimaryId) {
        String active = parseActiveTarget(activePrimaryId);
        if (active.isEmpty()) {
            return true;
        }
        String cur = parseActiveTarget(targetPrimaryId);
        return !cur.isEmpty() && active.equals(cur);
    }

    /**
     * Pure process-start hosting classification shared with {@code SystemBodyguardHooks}.
     *
     * <p>Foreground activity launches must be aborted BEFORE task/starting-window creation (at
     * {@code ActivityTaskManagerService}), never by returning {@code null}/{@code false} from
     * {@code ProcessList.startProcessLocked}, which otherwise leaves an orphaned fullscreen
     * Splash Screen with {@code mCurrentFocus=null} on Android 15+. Only explicitly identified
     * non-activity background spawns (service, broadcast, content provider, job, etc.) may be
     * short-circuited inside {@code ProcessList.startProcessLocked}.
     */
    public static boolean shouldBlockProcessStart(String hostingType) {
        String norm = nn(hostingType).trim().toLowerCase(Locale.ROOT);
        if (norm.isEmpty()) {
            return false;
        }
        return !norm.contains("activity");
    }

    /**
     * Detects 1200-byte GREASE QUIC Initial UDP latency probes (RFC 8701/9000 reserved
     * 0x?A?A?A?A version such as 0x1A2A3A4A with QUIC long header 0xC0..0xFF).
     * Real HTTP/3, DNS, and WebRTC STUN/SRTP/DTLS traffic never carries a GREASE QUIC version.
     */
    public static boolean isGreaseQuicUdpProbe(byte[] data, int offset, int length) {
        if (data == null || offset < 0 || length < 1200 || offset + 6 > data.length) {
            return false;
        }
        int b0 = data[offset] & 0xFF;
        if ((b0 & 0xC0) != 0xC0) {
            return false;
        }
        int v1 = data[offset + 1] & 0xFF;
        int v2 = data[offset + 2] & 0xFF;
        int v3 = data[offset + 3] & 0xFF;
        int v4 = data[offset + 4] & 0xFF;
        return (v1 & 0x0F) == 0x0A
                && (v2 & 0x0F) == 0x0A
                && (v3 & 0x0F) == 0x0A
                && (v4 & 0x0F) == 0x0A;
    }

    /** True when the socket target host refers to the device's own loopback interface. */
    public static boolean isLoopbackHost(String host) {
        if (host == null) {
            return false;
        }
        String h = host.trim().toLowerCase(Locale.ROOT);
        if (h.startsWith("/")) {
            h = h.substring(1);
        }
        return "127.0.0.1".equals(h)
                || "::1".equals(h)
                || "0:0:0:0:0:0:0:1".equals(h)
                || "localhost".equals(h);
    }

    /**
     * Ports commonly probed by anti-fraud loopback scanners (e.g. Claude VM case 511) to detect
     * local proxies (Clash/Sing-box/V2Ray/Tor), Frida, ADB, or Termux SSH.
     */
    public static boolean isSensitiveLoopbackProbePort(int port) {
        switch (port) {
            case 1080:
            case 1081:
            case 5037:
            case 5555:
            case 7890:
            case 7891:
            case 7892:
            case 7893:
            case 7897:
            case 8022:
            case 8080:
            case 8888:
            case 9050:
            case 9090:
            case 10808:
            case 10809:
            case 20170:
            case 20171:
            case 20172:
            case 23946:
            case 27042:
            case 27043:
                return true;
            default:
                return false;
        }
    }

    private static String nn(String value) {
        return value == null ? "" : value;
    }
}
