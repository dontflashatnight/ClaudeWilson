package com.walter.claudewilson.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Pure policy, wire-format codec, retention planner, and shell command builders for zero-reboot
 * target update locking and Swift-Backup-grade full snapshot backup / one-click restore
 * (split APKs + CE/DE/External app data + runtime permissions + UID/SELinux restoration).
 *
 * <p>Strictly pure Java: zero {@code android.*} imports and ASCII-only strings so it can be
 * tested directly on the host JVM and pre-warmed inside {@code system_server}.
 */
public final class TargetVersionPolicy {
    public static final String LOCK_PREFIX = "CWUL1|";
    public static final String ROLLBACK_PREFIX = "CWRB1|";
    public static final String LOCK_DIR = "/data/local/tmp/claudewilson/lock";
    public static final String APKS_ROOT = "/data/local/tmp/claudewilson/apks";
    public static final String HOOK_READY_MARKER = LOCK_DIR + "/.sys_verguard_ready";
    public static final int MAX_SNAPSHOTS_PER_TARGET = 100;
    public static final long ROLLBACK_BYPASS_TTL_MS = 180_000L;

    public static final class LockState {
        public final boolean locked;
        public final String packageName;
        public final long versionCode;
        public final String versionName;
        public final long armedAtMs;

        public LockState(boolean locked, String packageName, long versionCode,
                         String versionName, long armedAtMs) {
            this.locked = locked;
            this.packageName = packageName == null ? "" : packageName;
            this.versionCode = Math.max(0L, versionCode);
            this.versionName = versionName == null ? "" : versionName;
            this.armedAtMs = Math.max(0L, armedAtMs);
        }

        public static LockState unlocked() {
            return new LockState(false, "", 0L, "", 0L);
        }
    }

    public static final class SnapshotMeta {
        public final String snapshotId;
        public final String targetId;
        public final String packageName;
        public final long versionCode;
        public final String versionName;
        public final int apkCount;
        public final long apkBytes;
        public final long dataBytes;
        public final boolean hasData;
        public final long capturedAtMs;
        public final String baseSha256;
        public final String label;
        public final boolean pinned;
        public final String companions;

        public SnapshotMeta(String snapshotId, String targetId, String packageName,
                            long versionCode, String versionName, int apkCount, long apkBytes,
                            long dataBytes, boolean hasData,
                            long capturedAtMs, String baseSha256) {
            this(snapshotId, targetId, packageName, versionCode, versionName, apkCount, apkBytes,
                    dataBytes, hasData, capturedAtMs, baseSha256, "", false, "");
        }

        public SnapshotMeta(String snapshotId, String targetId, String packageName,
                            long versionCode, String versionName, int apkCount, long apkBytes,
                            long dataBytes, boolean hasData,
                            long capturedAtMs, String baseSha256,
                            String label, boolean pinned, String companions) {
            String sid = sanitizeId(snapshotId);
            this.snapshotId = "unknown".equals(sid)
                    ? makeSnapshotId(versionCode, capturedAtMs) : sid;
            this.targetId = sanitizeToken(targetId);
            this.packageName = sanitizeToken(packageName);
            this.versionCode = Math.max(0L, versionCode);
            this.versionName = sanitizeValue(versionName);
            this.apkCount = Math.max(0, apkCount);
            this.apkBytes = Math.max(0L, apkBytes);
            this.dataBytes = Math.max(0L, dataBytes);
            this.hasData = hasData;
            this.capturedAtMs = Math.max(0L, capturedAtMs);
            this.baseSha256 = sanitizeToken(baseSha256);
            this.label = sanitizeLabel(label);
            this.pinned = pinned;
            this.companions = sanitizeToken(companions);
        }

        public SnapshotMeta withLabelAndPinned(String newLabel, boolean newPinned) {
            return new SnapshotMeta(snapshotId, targetId, packageName, versionCode, versionName,
                    apkCount, apkBytes, dataBytes, hasData, capturedAtMs, baseSha256,
                    newLabel, newPinned, companions);
        }

        public SnapshotMeta withCompanionsAndDataBytes(String newCompanions, long newDataBytes) {
            return new SnapshotMeta(snapshotId, targetId, packageName, versionCode, versionName,
                    apkCount, apkBytes, Math.max(0L, newDataBytes), hasData, capturedAtMs, baseSha256,
                    label, pinned, newCompanions);
        }

        public long totalBytes() {
            return apkBytes + dataBytes;
        }

        public boolean isValid() {
            return !targetId.isEmpty() && !packageName.isEmpty()
                    && versionCode > 0L && apkCount > 0 && apkBytes > 0L;
        }
    }

    private TargetVersionPolicy() {
    }

    public static String makeSnapshotId(long versionCode, long capturedAtMs) {
        long vc = Math.max(0L, versionCode);
        long ts = Math.max(0L, capturedAtMs);
        return ts > 0L ? (vc + "_" + ts) : String.valueOf(vc);
    }

    public static String lockFilePath(String targetId) {
        return LOCK_DIR + "/" + sanitizeId(targetId) + ".updatelock";
    }

    public static String userDisabledFilePath(String targetId) {
        return LOCK_DIR + "/" + sanitizeId(targetId) + ".updatelock.off";
    }

    public static boolean shouldAutoEnableUpdateLock(boolean locked, boolean userDisabled,
                                                     long installedVersionCode) {
        return installedVersionCode > 0L && !locked && !userDisabled;
    }

    public static SnapshotMeta findRecentSnapshot(List<SnapshotMeta> existing, long versionCode,
                                                  long nowMs, long windowMs) {
        if (existing == null || versionCode <= 0L || windowMs <= 0L) {
            return null;
        }
        for (SnapshotMeta s : existing) {
            if (s != null && s.isValid() && s.versionCode == versionCode
                    && s.capturedAtMs > 0L
                    && nowMs >= s.capturedAtMs
                    && (nowMs - s.capturedAtMs) <= windowMs) {
                return s;
            }
        }
        return null;
    }

    public static String rollbackFilePath(String targetId) {
        return LOCK_DIR + "/" + sanitizeId(targetId) + ".rollback";
    }

    public static String targetApksDir(String targetId) {
        return APKS_ROOT + "/" + sanitizeId(targetId);
    }

    public static String snapshotDir(String targetId, String snapshotId) {
        return targetApksDir(targetId) + "/" + sanitizeId(snapshotId);
    }

    public static String snapshotDir(String targetId, long versionCode) {
        return targetApksDir(targetId) + "/" + Math.max(0L, versionCode);
    }

    public static String snapshotMetaPath(String targetId, String snapshotId) {
        return snapshotDir(targetId, snapshotId) + "/meta.txt";
    }

    public static String snapshotIdentityPath(String targetId, String snapshotId) {
        return snapshotDir(targetId, snapshotId) + "/" + PersonaSnapshotCodec.FILE_NAME;
    }

    public static final class ActiveSnapshotState {
        public final String snapshotId;
        public final long versionCode;
        public final long lastUpdateTime;
        public final boolean withData;

        public ActiveSnapshotState(String snapshotId, long versionCode,
                                   long lastUpdateTime, boolean withData) {
            this.snapshotId = snapshotId == null ? "" : snapshotId;
            this.versionCode = versionCode;
            this.lastUpdateTime = lastUpdateTime;
            this.withData = withData;
        }

        public boolean isPresent() {
            return !snapshotId.isEmpty() && versionCode > 0L;
        }

        public static ActiveSnapshotState none() {
            return new ActiveSnapshotState("", 0L, 0L, false);
        }
    }

    public static String activeSnapshotFilePath(String targetId) {
        return LOCK_DIR + "/" + sanitizeId(targetId) + ".activesnap";
    }

    public static String formatActiveSnapshot(String snapshotId, long versionCode,
                                              long lastUpdateTime, boolean withData) {
        return "snapshot=" + (snapshotId == null ? "" : snapshotId.trim()) + "\n"
                + "versionCode=" + Math.max(0L, versionCode) + "\n"
                + "lastUpdateTime=" + Math.max(0L, lastUpdateTime) + "\n"
                + "withData=" + (withData ? "1" : "0") + "\n";
    }

    public static ActiveSnapshotState parseActiveSnapshot(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return ActiveSnapshotState.none();
        }
        String sid = "";
        long vc = 0L;
        long lut = 0L;
        boolean wd = false;
        for (String line : raw.split("\\r?\\n")) {
            int eq = line.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String k = line.substring(0, eq).trim();
            String v = line.substring(eq + 1).trim();
            if ("snapshot".equals(k)) {
                sid = v;
            } else if ("versionCode".equals(k)) {
                vc = parseLongSafe(v, 0L);
            } else if ("lastUpdateTime".equals(k)) {
                lut = parseLongSafe(v, 0L);
            } else if ("withData".equals(k)) {
                wd = "1".equals(v) || "true".equalsIgnoreCase(v);
            }
        }
        if (sid.isEmpty() || vc <= 0L) {
            return ActiveSnapshotState.none();
        }
        return new ActiveSnapshotState(sid, vc, lut, wd);
    }

    public static final int BADGE_NONE = 0;
    public static final int BADGE_CURRENT = 1;
    public static final int BADGE_SAME_VERSION = 2;
    public static final int BADGE_AUDITED = 3;

    public static String resolveActiveSnapshotId(ActiveSnapshotState active,
                                                 List<SnapshotMeta> snaps,
                                                 long liveVersionCode,
                                                 long liveLastUpdateTime) {
        if (active == null || !active.isPresent() || snaps == null || liveVersionCode <= 0L) {
            return "";
        }
        if (active.versionCode != liveVersionCode) {
            return "";
        }
        if (active.lastUpdateTime > 0L && liveLastUpdateTime > 0L
                && active.lastUpdateTime != liveLastUpdateTime) {
            return "";
        }
        for (SnapshotMeta s : snaps) {
            if (s != null && s.isValid()
                    && active.snapshotId.equals(s.snapshotId)
                    && s.versionCode == liveVersionCode) {
                return s.snapshotId;
            }
        }
        return "";
    }

    public static int snapshotBadge(SnapshotMeta snap, String activeSnapshotId,
                                    long currentVersionCode, long auditedVersionCode) {
        if (snap == null || snap.versionCode <= 0L) {
            return BADGE_NONE;
        }
        if (currentVersionCode > 0L && snap.versionCode == currentVersionCode) {
            if (activeSnapshotId != null
                    && !activeSnapshotId.isEmpty()
                    && activeSnapshotId.equals(snap.snapshotId)) {
                return BADGE_CURRENT;
            }
            return BADGE_SAME_VERSION;
        }
        if (auditedVersionCode > 0L && snap.versionCode == auditedVersionCode) {
            return BADGE_AUDITED;
        }
        return BADGE_NONE;
    }

    public static boolean hasSnapshotForVersion(List<SnapshotMeta> snaps, long versionCode) {
        if (snaps == null || versionCode <= 0L) {
            return false;
        }
        for (SnapshotMeta s : snaps) {
            if (s != null && s.isValid() && s.versionCode == versionCode) {
                return true;
            }
        }
        return false;
    }

    public static boolean shouldAutoBackupNewVersion(long installedVersionCode,
                                                     List<SnapshotMeta> existing,
                                                     boolean updateLocked) {
        if (installedVersionCode <= 0L) {
            return false;
        }
        boolean optedIn = updateLocked || (existing != null && !existing.isEmpty());
        if (!optedIn) {
            return false;
        }
        return !hasSnapshotForVersion(existing, installedVersionCode);
    }

    public static String playTriggerPrefix(String packageName) {
        StringBuilder sb = new StringBuilder("cw_ul_");
        if (packageName != null) {
            for (int i = 0; i < packageName.length(); i++) {
                char c = packageName.charAt(i);
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
                    sb.append(Character.toLowerCase(c));
                } else {
                    sb.append('_');
                }
            }
        }
        return sb.toString();
    }

    public static String formatLock(String packageName, long versionCode,
                                    String versionName, long armedAtMs) {
        return LOCK_PREFIX
                + sanitizeToken(packageName) + "|"
                + Math.max(0L, versionCode) + "|"
                + sanitizeValue(versionName) + "|"
                + Math.max(0L, armedAtMs) + "\n";
    }

    public static LockState parseLock(String raw) {
        if (raw == null) {
            return LockState.unlocked();
        }
        String line = raw.trim();
        if (!line.startsWith(LOCK_PREFIX)) {
            return LockState.unlocked();
        }
        String body = line.substring(LOCK_PREFIX.length());
        String[] parts = body.split("\\|", -1);
        if (parts.length < 4 || parts[0].isEmpty()) {
            return LockState.unlocked();
        }
        long vc = parseLongSafe(parts[1], 0L);
        long ts = parseLongSafe(parts[3], 0L);
        return new LockState(true, parts[0], vc, parts[2], ts);
    }

    public static String formatRollbackBypass(String packageName, long targetVersionCode,
                                              long expiresAtMs) {
        return ROLLBACK_PREFIX
                + sanitizeToken(packageName) + "|"
                + Math.max(0L, targetVersionCode) + "|"
                + Math.max(0L, expiresAtMs) + "\n";
    }

    public static boolean isRollbackBypassActive(String raw, String packageName, long nowMs) {
        if (raw == null || packageName == null || packageName.isEmpty()) {
            return false;
        }
        String line = raw.trim();
        if (!line.startsWith(ROLLBACK_PREFIX)) {
            return false;
        }
        String[] parts = line.substring(ROLLBACK_PREFIX.length()).split("\\|", -1);
        if (parts.length < 3) {
            return false;
        }
        if (!packageName.equals(parts[0])) {
            return false;
        }
        long expiresAt = parseLongSafe(parts[2], 0L);
        return expiresAt > 0L && nowMs < expiresAt;
    }

    public static boolean shouldBlockInstall(LockState lock, String packageName,
                                             boolean rollbackBypassActive) {
        if (lock == null || !lock.locked || rollbackBypassActive) {
            return false;
        }
        if (packageName == null || packageName.isEmpty()) {
            return false;
        }
        return packageName.equals(lock.packageName);
    }

    public static String formatMeta(SnapshotMeta meta) {
        if (meta == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(360);
        sb.append("snapshotId=").append(meta.snapshotId).append('\n');
        sb.append("targetId=").append(meta.targetId).append('\n');
        sb.append("packageName=").append(meta.packageName).append('\n');
        sb.append("versionCode=").append(meta.versionCode).append('\n');
        sb.append("versionName=").append(meta.versionName).append('\n');
        sb.append("apkCount=").append(meta.apkCount).append('\n');
        sb.append("apkBytes=").append(meta.apkBytes).append('\n');
        sb.append("totalBytes=").append(meta.totalBytes()).append('\n');
        sb.append("dataBytes=").append(meta.dataBytes).append('\n');
        sb.append("hasData=").append(meta.hasData ? "1" : "0").append('\n');
        sb.append("capturedAtMs=").append(meta.capturedAtMs).append('\n');
        sb.append("baseSha256=").append(meta.baseSha256).append('\n');
        if (!meta.label.isEmpty()) {
            sb.append("label=").append(meta.label).append('\n');
        }
        if (meta.pinned) {
            sb.append("pinned=1\n");
        }
        if (!meta.companions.isEmpty()) {
            sb.append("companions=").append(meta.companions).append('\n');
        }
        return sb.toString();
    }

    public static SnapshotMeta parseMeta(String raw, String dirNameFallback) {
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        String snapshotId = "";
        String targetId = "";
        String pkg = "";
        long vc = 0L;
        String vn = "";
        int count = 0;
        long apkBytes = 0L;
        long totalBytesLegacy = 0L;
        long dataBytes = 0L;
        boolean hasData = false;
        long captured = 0L;
        String sha = "";
        String label = "";
        boolean pinned = false;
        String companions = "";
        String[] lines = raw.split("\\r?\\n");
        for (String line : lines) {
            int eq = line.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String k = line.substring(0, eq).trim();
            String v = line.substring(eq + 1).trim();
            if ("snapshotId".equals(k)) snapshotId = v;
            else if ("targetId".equals(k)) targetId = v;
            else if ("packageName".equals(k)) pkg = v;
            else if ("versionCode".equals(k)) vc = parseLongSafe(v, 0L);
            else if ("versionName".equals(k)) vn = v;
            else if ("apkCount".equals(k)) count = (int) parseLongSafe(v, 0L);
            else if ("apkBytes".equals(k)) apkBytes = parseLongSafe(v, 0L);
            else if ("totalBytes".equals(k)) totalBytesLegacy = parseLongSafe(v, 0L);
            else if ("dataBytes".equals(k)) dataBytes = parseLongSafe(v, 0L);
            else if ("hasData".equals(k)) hasData = "1".equals(v) || "true".equalsIgnoreCase(v);
            else if ("capturedAtMs".equals(k)) captured = parseLongSafe(v, 0L);
            else if ("baseSha256".equals(k)) sha = v;
            else if ("label".equals(k)) label = v;
            else if ("pinned".equals(k)) pinned = "1".equals(v) || "true".equalsIgnoreCase(v);
            else if ("companions".equals(k)) companions = v;
        }
        if (apkBytes <= 0L && totalBytesLegacy > 0L) {
            apkBytes = totalBytesLegacy;
        }
        if (snapshotId.isEmpty() && dirNameFallback != null && !dirNameFallback.isEmpty()) {
            snapshotId = dirNameFallback;
        }
        SnapshotMeta meta = new SnapshotMeta(
                snapshotId, targetId, pkg, vc, vn, count, apkBytes, dataBytes, hasData, captured, sha,
                label, pinned, companions);
        return meta.isValid() ? meta : null;
    }

    public static SnapshotMeta parseMeta(String raw) {
        return parseMeta(raw, "");
    }

    /** Sorts snapshots pinned-first, then newest-first by capture time, then versionCode desc. */
    public static List<SnapshotMeta> sortSnapshots(List<SnapshotMeta> input) {
        List<SnapshotMeta> out = new ArrayList<SnapshotMeta>();
        if (input != null) {
            for (SnapshotMeta s : input) {
                if (s != null && s.isValid()) {
                    out.add(s);
                }
            }
        }
        Collections.sort(out, new Comparator<SnapshotMeta>() {
            @Override public int compare(SnapshotMeta a, SnapshotMeta b) {
                int p = Boolean.compare(b.pinned, a.pinned);
                if (p != 0) return p;
                int c = Long.compare(b.capturedAtMs, a.capturedAtMs);
                if (c != 0) return c;
                return Long.compare(b.versionCode, a.versionCode);
            }
        });
        return out;
    }

    public static List<SnapshotMeta> pruneCandidates(List<SnapshotMeta> all,
                                                     int maxKeep,
                                                     long protectedVersionCode) {
        List<SnapshotMeta> sorted = sortSnapshots(all);
        if (maxKeep < 1 || sorted.size() <= maxKeep) {
            return Collections.emptyList();
        }
        String protectedId = "";
        if (protectedVersionCode > 0L) {
            for (SnapshotMeta s : sorted) {
                if (s.versionCode == protectedVersionCode) {
                    protectedId = s.snapshotId;
                    break;
                }
            }
        }
        int protectedCount = 0;
        for (SnapshotMeta s : sorted) {
            if (s.pinned || (!protectedId.isEmpty() && protectedId.equals(s.snapshotId))) {
                protectedCount++;
            }
        }
        int nonProtectedBudget = Math.max(0, maxKeep - protectedCount);
        List<SnapshotMeta> toDrop = new ArrayList<SnapshotMeta>();
        int keptNonProtected = 0;
        for (SnapshotMeta s : sorted) {
            if (s.pinned || (!protectedId.isEmpty() && protectedId.equals(s.snapshotId))) {
                continue;
            }
            if (keptNonProtected < nonProtectedBudget) {
                keptNonProtected++;
            } else {
                toDrop.add(s);
            }
        }
        return toDrop;
    }

    public static String formatSizeMb(long bytes) {
        if (bytes <= 0L) {
            return "0 MB";
        }
        double mb = bytes / (1024.0 * 1024.0);
        return String.format(Locale.US, "%.1f MB", mb);
    }

    /**
     * POSIX shell helpers that keep Android toybox {@code tar} off {@code /proc/1/root/...} paths.
     * On Android 15 (Samsung One UI toybox 0.8.11), {@code tar -xzpf -C /proc/1/root/...} triggers
     * a deterministic SIGSEGV inside {@code dirflush()} because {@code realpath}/{@code getcwd}
     * diverges from the procfs prefix. Preferring {@code nsenter -t 1 -m -- tar} on the plain
     * {@code /data/user/0/...} path (or plain direct path / root busybox tar fallback) avoids the
     * crash while still seeing init's mount namespace.
     */
    private static String tarNsHelpers() {
        return "NS_OK=0; if nsenter -t 1 -m -- true 2>/dev/null; then NS_OK=1; fi; "
                + "BB_TAR=''; for B in /data/adb/ksu/bin/busybox /data/adb/magisk/busybox /data/adb/ap/bin/busybox; do "
                + "  if [ -x \"$B\" ]; then BB_TAR=\"$B tar\"; break; fi; "
                + "done; "
                + "cw_tar_c() { "
                + "  ARCHIVE=\"$1\"; PLAIN=\"$2\"; INITP=\"$3\"; shift 3; "
                + "  if [ \"$NS_OK\" = 1 ] && nsenter -t 1 -m -- test -d \"$PLAIN\" 2>/dev/null; then "
                + "    nsenter -t 1 -m -- tar -czpf \"$ARCHIVE\" \"$@\" -C \"$PLAIN\" .; "
                + "  elif [ -d \"$PLAIN\" ]; then "
                + "    tar -czpf \"$ARCHIVE\" \"$@\" -C \"$PLAIN\" .; "
                + "  elif [ -n \"$BB_TAR\" ] && [ -d \"$INITP\" ]; then "
                + "    $BB_TAR -czpf \"$ARCHIVE\" \"$@\" -C \"$INITP\" .; "
                + "  else "
                + "    tar -czpf \"$ARCHIVE\" \"$@\" -C \"$INITP\" .; "
                + "  fi; "
                + "}; "
                + "cw_tar_x() { "
                + "  ARCHIVE=\"$1\"; PLAIN=\"$2\"; INITP=\"$3\"; "
                + "  if [ \"$NS_OK\" = 1 ] && nsenter -t 1 -m -- test -d \"$PLAIN\" 2>/dev/null; then "
                + "    nsenter -t 1 -m -- tar -xzpf \"$ARCHIVE\" -C \"$PLAIN\"; "
                + "  elif [ -d \"$PLAIN\" ]; then "
                + "    tar -xzpf \"$ARCHIVE\" -C \"$PLAIN\"; "
                + "  elif [ -n \"$BB_TAR\" ] && [ -d \"$INITP\" ]; then "
                + "    $BB_TAR -xzpf \"$ARCHIVE\" -C \"$INITP\"; "
                + "  else "
                + "    tar -xzpf \"$ARCHIVE\" -C \"$INITP\"; "
                + "  fi; "
                + "}; ";
    }

    /**
     * Fast read-only probe counting non-directory user-data files in CE (excluding cache/code_cache/lib),
     * matching {@link #buildFullBackupCommand} so the UI can warn before creating an APK-only snapshot.
     */
    public static String buildHasBackupableDataCommand(String packageName) {
        String qCeInit = ShellQuote.quote("/proc/1/root/data/user/0/" + packageName);
        String qCe = ShellQuote.quote("/data/user/0/" + packageName);
        return "CE=" + qCeInit + "; [ -d \"$CE\" ] || CE=" + qCe + "; "
                + "if [ -d \"$CE\" ]; then "
                + "  find \"$CE\" -mindepth 1 ! -path \"$CE/cache\" ! -path \"$CE/cache/*\" "
                + "    ! -path \"$CE/code_cache\" ! -path \"$CE/code_cache/*\" "
                + "    ! -path \"$CE/lib\" ! -path \"$CE/lib/*\" ! -type d 2>/dev/null | wc -l; "
                + "else echo 0; fi";
    }

    public static String buildFullBackupCommand(String packageName, String destDir) {
        String qPkg = ShellQuote.quote(packageName);
        String qDest = ShellQuote.quote(destDir);
        String qTmp = ShellQuote.quote(destDir + ".tmp");
        String qCeInit = ShellQuote.quote("/proc/1/root/data/user/0/" + packageName);
        String qCe = ShellQuote.quote("/data/user/0/" + packageName);
        String qDeInit = ShellQuote.quote("/proc/1/root/data/user_de/0/" + packageName);
        String qDe = ShellQuote.quote("/data/user_de/0/" + packageName);
        String qExtInit = ShellQuote.quote("/proc/1/root/data/media/0/Android/data/" + packageName);
        String qExt = ShellQuote.quote("/data/media/0/Android/data/" + packageName);
        return "set -e; "
                + tarNsHelpers()
                + "PATHS=$(pm path " + qPkg + " 2>/dev/null | sed 's/^package://'); "
                + "[ -n \"$PATHS\" ] || { echo 'CW_ERR|not_installed'; exit 1; }; "
                + "am force-stop " + qPkg + " >/dev/null 2>&1 || true; "
                + "rm -rf " + qTmp + " && mkdir -p " + qTmp + "/apks; "
                + "CNT=0; APKB=0; SHA=''; "
                + "for P in $PATHS; do "
                + "  [ -f \"$P\" ] || continue; "
                + "  BN=$(basename \"$P\"); "
                + "  cp -f \"$P\" " + qTmp + "/apks/\"$BN\"; "
                + "  SZ=$(stat -c %s " + qTmp + "/apks/\"$BN\" 2>/dev/null || wc -c < " + qTmp + "/apks/\"$BN\"); "
                + "  APKB=$((APKB + SZ)); CNT=$((CNT + 1)); "
                + "  if [ \"$BN\" = 'base.apk' ]; then "
                + "    SHA=$(sha256sum " + qTmp + "/apks/\"$BN\" 2>/dev/null | awk '{print $1}'); "
                + "  fi; "
                + "done; "
                + "[ \"$CNT\" -gt 0 ] || { rm -rf " + qTmp + "; echo 'CW_ERR|no_apks'; exit 1; }; "
                + "CE=" + qCeInit + "; [ -d \"$CE\" ] || CE=" + qCe + "; "
                + "DE=" + qDeInit + "; [ -d \"$DE\" ] || DE=" + qDe + "; "
                + "EXT=" + qExtInit + "; [ -d \"$EXT\" ] || EXT=" + qExt + "; "
                + "DATAB=0; HASD=0; "
                + "if [ -d \"$CE\" ]; then "
                + "  CE_FILES=$(find \"$CE\" -mindepth 1 ! -path \"$CE/cache\" ! -path \"$CE/cache/*\" "
                + "    ! -path \"$CE/code_cache\" ! -path \"$CE/code_cache/*\" "
                + "    ! -path \"$CE/lib\" ! -path \"$CE/lib/*\" ! -type d 2>/dev/null | wc -l); "
                + "  if [ \"${CE_FILES:-0}\" -gt 0 ]; then "
                + "    cw_tar_c " + qTmp + "/data_ce.tar.gz " + qCe + " " + qCeInit
                + "      --exclude='./cache' --exclude='./code_cache' --exclude='./lib' 2>/dev/null "
                + "      || { rm -rf " + qTmp + "; echo 'CW_ERR|corrupt_backup_ce'; exit 1; }; "
                + "    tar -tzf " + qTmp + "/data_ce.tar.gz >/dev/null 2>&1 "
                + "      || { rm -rf " + qTmp + "; echo 'CW_ERR|corrupt_backup_ce'; exit 1; }; "
                + "    S=$(stat -c %s " + qTmp + "/data_ce.tar.gz 2>/dev/null || wc -c < " + qTmp + "/data_ce.tar.gz); "
                + "    DATAB=$((DATAB + S)); HASD=1; "
                + "  fi; "
                + "fi; "
                + "if [ -d \"$DE\" ]; then "
                + "  DE_FILES=$(find \"$DE\" -mindepth 1 ! -path \"$DE/cache\" ! -path \"$DE/cache/*\" "
                + "    ! -path \"$DE/code_cache\" ! -path \"$DE/code_cache/*\" ! -type d 2>/dev/null | wc -l); "
                + "  if [ \"${DE_FILES:-0}\" -gt 0 ]; then "
                + "    cw_tar_c " + qTmp + "/data_de.tar.gz " + qDe + " " + qDeInit
                + "      --exclude='./cache' --exclude='./code_cache' 2>/dev/null || true; "
                + "    if [ -s " + qTmp + "/data_de.tar.gz ] && tar -tzf " + qTmp + "/data_de.tar.gz >/dev/null 2>&1; then "
                + "      S=$(stat -c %s " + qTmp + "/data_de.tar.gz 2>/dev/null || wc -c < " + qTmp + "/data_de.tar.gz); "
                + "      DATAB=$((DATAB + S)); "
                + "    else rm -f " + qTmp + "/data_de.tar.gz; fi; "
                + "  fi; "
                + "fi; "
                + "if [ -d \"$EXT\" ]; then "
                + "  EXT_FILES=$(find \"$EXT\" -mindepth 1 ! -path \"$EXT/cache\" ! -path \"$EXT/cache/*\" ! -type d 2>/dev/null | wc -l); "
                + "  if [ \"${EXT_FILES:-0}\" -gt 0 ]; then "
                + "    cw_tar_c " + qTmp + "/data_ext.tar.gz " + qExt + " " + qExtInit
                + "      --exclude='./cache' 2>/dev/null || true; "
                + "    if [ -s " + qTmp + "/data_ext.tar.gz ] && tar -tzf " + qTmp + "/data_ext.tar.gz >/dev/null 2>&1; then "
                + "      S=$(stat -c %s " + qTmp + "/data_ext.tar.gz 2>/dev/null || wc -c < " + qTmp + "/data_ext.tar.gz); "
                + "      DATAB=$((DATAB + S)); "
                + "    else rm -f " + qTmp + "/data_ext.tar.gz; fi; "
                + "  fi; "
                + "fi; "
                + "dumpsys package " + qPkg + " 2>/dev/null "
                + "  | awk '/runtime permissions:/{f=1;next} f && /^[^ ]/{f=0} f && /granted=true/{sub(/:.*/,\"\",$1); print $1}' "
                + "  > " + qTmp + "/perms.txt 2>/dev/null || true; "
                + "rm -rf " + qDest + " && mv " + qTmp + " " + qDest + " && chmod 755 " + qDest + " " + qDest + "/apks; "
                + "echo \"CW_SNAP|$CNT|$APKB|$DATAB|$HASD|$SHA\"";
    }

    public static String buildInstallMultipleCommand(String snapshotDir, boolean allowDowngrade) {
        String qDir = ShellQuote.quote(snapshotDir);
        String flags = allowDowngrade ? "-i com.android.vending -r -d" : "-i com.android.vending -r";
        return "APKDIR=" + qDir + "/apks; [ -d \"$APKDIR\" ] || APKDIR=" + qDir + "; "
                + "TOT=0; CNT=0; "
                + "for F in \"$APKDIR\"/*.apk; do "
                + "  [ -f \"$F\" ] || continue; "
                + "  SZ=$(stat -c %s \"$F\" 2>/dev/null || wc -c < \"$F\"); "
                + "  TOT=$((TOT + SZ)); CNT=$((CNT + 1)); "
                + "done; "
                + "[ \"$CNT\" -gt 0 ] || { echo 'CW_ERR|empty_snapshot'; exit 1; }; "
                + "OUT=$(pm install-create " + flags + " -S \"$TOT\" 2>&1); "
                + "SID=$(echo \"$OUT\" | sed -n 's/.*\\[\\([0-9][0-9]*\\)\\].*/\\1/p' | head -n1); "
                + "[ -n \"$SID\" ] || { echo \"CW_ERR|create:$OUT\"; exit 1; }; "
                + "IDX=0; "
                + "for F in \"$APKDIR\"/*.apk; do "
                + "  [ -f \"$F\" ] || continue; "
                + "  SZ=$(stat -c %s \"$F\" 2>/dev/null || wc -c < \"$F\"); "
                + "  BN=$(basename \"$F\"); "
                + "  pm install-write -S \"$SZ\" \"$SID\" \"${IDX}_${BN}\" \"$F\" >/dev/null 2>&1 "
                + "    || { pm install-abandon \"$SID\" >/dev/null 2>&1 || true; echo \"CW_ERR|write:$BN\"; exit 1; }; "
                + "  IDX=$((IDX + 1)); "
                + "done; "
                + "RES=$(pm install-commit \"$SID\" 2>&1) || { echo \"CW_ERR|commit:$RES\"; exit 1; }; "
                + "echo \"CW_INSTALL_OK|$RES\"";
    }

    public static String buildFullRestoreCommand(String packageName, String snapshotDir,
                                                 long targetVersionCode, boolean restoreData) {
        String qPkg = ShellQuote.quote(packageName);
        String qSnap = ShellQuote.quote(snapshotDir);
        String qCeInit = ShellQuote.quote("/proc/1/root/data/user/0/" + packageName);
        String qCe = ShellQuote.quote("/data/user/0/" + packageName);
        String qDeInit = ShellQuote.quote("/proc/1/root/data/user_de/0/" + packageName);
        String qDe = ShellQuote.quote("/data/user_de/0/" + packageName);
        String qExtInit = ShellQuote.quote("/proc/1/root/data/media/0/Android/data/" + packageName);
        String qExt = ShellQuote.quote("/data/media/0/Android/data/" + packageName);

        StringBuilder sb = new StringBuilder(2400);
        sb.append(tarNsHelpers());
        sb.append("am force-stop ").append(qPkg).append(" >/dev/null 2>&1 || true; ");
        sb.append("MODE='inplace'; ");
        if (!restoreData) {
            sb.append("pm uninstall ").append(qPkg).append(" >/dev/null 2>&1 || true; ");
            sb.append("MODE='clean'; ");
            sb.append("if ! (").append(buildInstallMultipleCommand(snapshotDir, false)).append("); then exit 1; fi; ");
            sb.append("echo \"CW_RESTORE_OK|$MODE|0\"");
            return sb.toString();
        }
        // Pre-validate data_ce.tar.gz BEFORE touching APK or deleting existing sandbox data.
        sb.append("if [ -f ").append(qSnap).append("/data_ce.tar.gz ]; then ")
                .append("  tar -tzf ").append(qSnap).append("/data_ce.tar.gz >/dev/null 2>&1 ")
                .append("    || { echo 'CW_ERR|corrupt_data_ce'; exit 1; }; ")
                .append("fi; ");
        // Fast path: when restoring data onto the EXACT same installed versionCode, skip APK
        // reinstall so native Play Store initiatingPackageName / packageSource stay untouched.
        sb.append("CUR_VC=$(dumpsys package ").append(qPkg)
                .append(" 2>/dev/null | sed -n 's/.*versionCode=\\([0-9][0-9]*\\).*/\\1/p' | head -n1); ");
        sb.append("if [ \"$CUR_VC\" = '").append(Math.max(0L, targetVersionCode))
                .append("' ] && [ -s ").append(qSnap).append("/data_ce.tar.gz ]; then ");
        sb.append("  MODE='same_ver_data'; ");
        sb.append("else ");
        sb.append("  if ! (").append(buildInstallMultipleCommand(snapshotDir, true)).append("); then ");
        sb.append("    MODE='downgrade_reinstall'; ");
        sb.append("    am force-stop ").append(qPkg).append(" >/dev/null 2>&1 || true; ");
        sb.append("    pm uninstall ").append(qPkg).append(" >/dev/null 2>&1 || true; ");
        sb.append("    if ! (").append(buildInstallMultipleCommand(snapshotDir, false)).append("); then exit 1; fi; ");
        sb.append("  fi; ");
        sb.append("fi; ");

        sb.append("am force-stop ").append(qPkg).append(" >/dev/null 2>&1 || true; ");
        sb.append("CE=").append(qCeInit).append("; [ -d \"$CE\" ] || CE=").append(qCe).append("; ");
        sb.append("DE=").append(qDeInit).append("; [ -d \"$DE\" ] || DE=").append(qDe).append("; ");
        sb.append("EXT=").append(qExtInit).append("; [ -d \"$EXT\" ] || EXT=").append(qExt).append("; ");
        sb.append("DATA_OK=0; ");
        sb.append("if [ -d \"$CE\" ]; then ");
        sb.append("  APP_UID=$(stat -c %u \"$CE\"); ");
        sb.append("  APP_GID=$(stat -c %g \"$CE\"); ");
        sb.append("  CE_CTX=$(stat -c %C \"$CE\" 2>/dev/null || true); ");
        sb.append("  DE_CTX=$( [ -d \"$DE\" ] && stat -c %C \"$DE\" 2>/dev/null || true ); ");
        sb.append("  CACHE_GID=$(stat -c %g \"$CE/cache\" 2>/dev/null || echo \"$APP_GID\"); ");
        sb.append("  if [ -s ").append(qSnap).append("/data_ce.tar.gz ]; then ");
        sb.append("    PREV=\"$CE/.cw_prev_$$\"; rm -rf \"$PREV\" && mkdir -p \"$PREV\"; ");
        sb.append("    find \"$CE\" -mindepth 1 -maxdepth 1 ! -name lib ! -name cache ! -name code_cache ! -name \".cw_prev_$$\" -exec mv {} \"$PREV/\" \\; 2>/dev/null || true; ");
        sb.append("    if ! cw_tar_x ").append(qSnap).append("/data_ce.tar.gz ").append(qCe).append(' ').append(qCeInit).append("; then ");
        sb.append("      find \"$CE\" -mindepth 1 -maxdepth 1 ! -name lib ! -name cache ! -name code_cache ! -name \".cw_prev_$$\" -exec rm -rf {} + 2>/dev/null || true; ");
        sb.append("      find \"$PREV\" -mindepth 1 -maxdepth 1 -exec mv {} \"$CE/\" \\; 2>/dev/null || true; ");
        sb.append("      rm -rf \"$PREV\"; ");
        sb.append("      echo 'CW_ERR|extract_data_ce'; exit 1; ");
        sb.append("    fi; ");
        sb.append("    rm -rf \"$PREV\"; ");
        sb.append("    rm -rf \"$CE\"/cache/* \"$CE\"/code_cache/* 2>/dev/null || true; ");
        sb.append("    chown -R \"$APP_UID:$APP_GID\" \"$CE\"; ");
        sb.append("    [ -d \"$CE/cache\" ] && chown -R \"$APP_UID:$CACHE_GID\" \"$CE/cache\" 2>/dev/null || true; ");
        sb.append("    [ -d \"$CE/code_cache\" ] && chown -R \"$APP_UID:$CACHE_GID\" \"$CE/code_cache\" 2>/dev/null || true; ");
        sb.append("    DATA_OK=1; ");
        sb.append("  fi; ");
        sb.append("  if [ -s ").append(qSnap).append("/data_de.tar.gz ] && [ -d \"$DE\" ]; then ");
        sb.append("    DE_CGID=$(stat -c %g \"$DE/cache\" 2>/dev/null || echo \"$APP_GID\"); ");
        sb.append("    find \"$DE\" -mindepth 1 -maxdepth 1 ! -name cache ! -name code_cache -exec rm -rf {} + 2>/dev/null || true; ");
        sb.append("    cw_tar_x ").append(qSnap).append("/data_de.tar.gz ").append(qDe).append(' ').append(qDeInit).append(" 2>/dev/null || true; ");
        sb.append("    chown -R \"$APP_UID:$APP_GID\" \"$DE\"; ");
        sb.append("    [ -d \"$DE/cache\" ] && chown -R \"$APP_UID:$DE_CGID\" \"$DE/cache\" 2>/dev/null || true; ");
        sb.append("    [ -d \"$DE/code_cache\" ] && chown -R \"$APP_UID:$DE_CGID\" \"$DE/code_cache\" 2>/dev/null || true; ");
        sb.append("  fi; ");
        sb.append("  if [ -s ").append(qSnap).append("/data_ext.tar.gz ]; then ");
        sb.append("    if [ \"$NS_OK\" = 1 ]; then nsenter -t 1 -m -- mkdir -p ").append(qExt).append(" 2>/dev/null || mkdir -p \"$EXT\"; else mkdir -p \"$EXT\"; fi; ");
        sb.append("    find \"$EXT\" -mindepth 1 -maxdepth 1 ! -name cache -exec rm -rf {} + 2>/dev/null || true; ");
        sb.append("    cw_tar_x ").append(qSnap).append("/data_ext.tar.gz ").append(qExt).append(' ').append(qExtInit).append(" 2>/dev/null || true; ");
        sb.append("    chown -R \"$APP_UID:ext_data_rw\" \"$EXT\" 2>/dev/null || true; ");
        sb.append("  fi; ");
        sb.append("  if [ -n \"$CE_CTX\" ] && [ \"$CE_CTX\" != '?' ]; then ");
        sb.append("    if [ \"$NS_OK\" = 1 ]; then nsenter -t 1 -m -- chcon -hR \"$CE_CTX\" ").append(qCe)
                .append(" 2>/dev/null || chcon -hR \"$CE_CTX\" \"$CE\" 2>/dev/null || true; ");
        sb.append("    else chcon -hR \"$CE_CTX\" \"$CE\" 2>/dev/null || true; fi; ");
        sb.append("  else ");
        sb.append("    nsenter -t 1 -m -- restorecon -RF ").append(qCe)
                .append(" 2>/dev/null || restorecon -RF \"$CE\" 2>/dev/null || true; ");
        sb.append("  fi; ");
        sb.append("  if [ -d \"$DE\" ]; then ");
        sb.append("    if [ -n \"$DE_CTX\" ] && [ \"$DE_CTX\" != '?' ]; then ");
        sb.append("      if [ \"$NS_OK\" = 1 ]; then nsenter -t 1 -m -- chcon -hR \"$DE_CTX\" ").append(qDe)
                .append(" 2>/dev/null || chcon -hR \"$DE_CTX\" \"$DE\" 2>/dev/null || true; ");
        sb.append("      else chcon -hR \"$DE_CTX\" \"$DE\" 2>/dev/null || true; fi; ");
        sb.append("    else ");
        sb.append("      nsenter -t 1 -m -- restorecon -RF ").append(qDe)
                .append(" 2>/dev/null || restorecon -RF \"$DE\" 2>/dev/null || true; ");
        sb.append("    fi; ");
        sb.append("  fi; ");
        sb.append("fi; ");
        sb.append("if [ -s ").append(qSnap).append("/perms.txt ]; then ");
        sb.append("  while IFS= read -r PERM; do ");
        sb.append("    [ -n \"$PERM\" ] && pm grant ").append(qPkg).append(" \"$PERM\" >/dev/null 2>&1 || true; ");
        sb.append("  done < ").append(qSnap).append("/perms.txt; ");
        sb.append("fi; ");
        sb.append("echo \"CW_RESTORE_OK|$MODE|$DATA_OK\"");
        return sb.toString();
    }

    /**
     * Co-backs up an installed companion package's CE/DE data into the primary snapshot directory
     * ({@code comp_<compId>_ce.tar.gz} / {@code comp_<compId>_de.tar.gz}) using the Android 15
     * nsenter-safe tar helper whenever the companion has non-cache user data.
     */
    public static String buildCompanionBackupCommand(String compId, String compPkg,
                                                     String snapshotDir) {
        String cid = sanitizeId(compId);
        String qPkg = ShellQuote.quote(compPkg);
        String qSnap = ShellQuote.quote(snapshotDir);
        String qCeInit = ShellQuote.quote("/proc/1/root/data/user/0/" + compPkg);
        String qCe = ShellQuote.quote("/data/user/0/" + compPkg);
        String qDeInit = ShellQuote.quote("/proc/1/root/data/user_de/0/" + compPkg);
        String qDe = ShellQuote.quote("/data/user_de/0/" + compPkg);
        String ceTar = qSnap + "/comp_" + cid + "_ce.tar.gz";
        String deTar = qSnap + "/comp_" + cid + "_de.tar.gz";
        return tarNsHelpers()
                + "if ! pm path " + qPkg + " >/dev/null 2>&1; then "
                + "  echo 'CW_COMP_SNAP|" + cid + "|0|0'; exit 0; fi; "
                + "am force-stop " + qPkg + " >/dev/null 2>&1 || true; "
                + "CE=" + qCeInit + "; [ -d \"$CE\" ] || CE=" + qCe + "; "
                + "DE=" + qDeInit + "; [ -d \"$DE\" ] || DE=" + qDe + "; "
                + "CB=0; CHAS=0; "
                + "if [ -d \"$CE\" ]; then "
                + "  CF=$(find \"$CE\" -mindepth 1 ! -path \"$CE/cache\" ! -path \"$CE/cache/*\" "
                + "    ! -path \"$CE/code_cache\" ! -path \"$CE/code_cache/*\" "
                + "    ! -path \"$CE/lib\" ! -path \"$CE/lib/*\" ! -type d 2>/dev/null | wc -l); "
                + "  if [ \"${CF:-0}\" -gt 0 ]; then "
                + "    cw_tar_c " + ceTar + " " + qCe + " " + qCeInit
                + "      --exclude='./cache' --exclude='./code_cache' --exclude='./lib' 2>/dev/null "
                + "      && tar -tzf " + ceTar + " >/dev/null 2>&1 "
                + "      && { S=$(stat -c %s " + ceTar + " 2>/dev/null || wc -c < " + ceTar + "); "
                + "           CB=$((CB + S)); CHAS=1; } "
                + "      || rm -f " + ceTar + "; "
                + "  fi; "
                + "fi; "
                + "if [ \"$CHAS\" = 1 ] && [ -d \"$DE\" ]; then "
                + "  DF=$(find \"$DE\" -mindepth 1 ! -path \"$DE/cache\" ! -path \"$DE/cache/*\" "
                + "    ! -path \"$DE/code_cache\" ! -path \"$DE/code_cache/*\" ! -type d 2>/dev/null | wc -l); "
                + "  if [ \"${DF:-0}\" -gt 0 ]; then "
                + "    cw_tar_c " + deTar + " " + qDe + " " + qDeInit
                + "      --exclude='./cache' --exclude='./code_cache' 2>/dev/null || true; "
                + "    if [ -s " + deTar + " ] && tar -tzf " + deTar + " >/dev/null 2>&1; then "
                + "      S=$(stat -c %s " + deTar + " 2>/dev/null || wc -c < " + deTar + "); "
                + "      CB=$((CB + S)); "
                + "    else rm -f " + deTar + "; fi; "
                + "  fi; "
                + "fi; "
                + "echo \"CW_COMP_SNAP|" + cid + "|$CB|$CHAS\"";
    }

    /**
     * Synchronizes an installed companion app on primary full restore to prevent cross-account
     * contamination: restores co-backed companion CE/DE data (with atomic rollback and SELinux MLS
     * preservation) if present in the snapshot, or clears stale companion data when absent.
     */
    public static String buildCompanionRestoreOrIsolateCommand(String compId, String compPkg,
                                                               String snapshotDir) {
        String cid = sanitizeId(compId);
        String qPkg = ShellQuote.quote(compPkg);
        String qSnap = ShellQuote.quote(snapshotDir);
        String qCeInit = ShellQuote.quote("/proc/1/root/data/user/0/" + compPkg);
        String qCe = ShellQuote.quote("/data/user/0/" + compPkg);
        String qDeInit = ShellQuote.quote("/proc/1/root/data/user_de/0/" + compPkg);
        String qDe = ShellQuote.quote("/data/user_de/0/" + compPkg);
        String ceTar = qSnap + "/comp_" + cid + "_ce.tar.gz";
        String deTar = qSnap + "/comp_" + cid + "_de.tar.gz";
        StringBuilder sb = new StringBuilder(1600);
        sb.append(tarNsHelpers());
        sb.append("if ! pm path ").append(qPkg).append(" >/dev/null 2>&1; then ");
        sb.append("  echo 'CW_COMP_RESTORE|").append(cid).append("|not_installed'; exit 0; fi; ");
        sb.append("am force-stop ").append(qPkg).append(" >/dev/null 2>&1 || true; ");
        sb.append("if [ -s ").append(ceTar).append(" ]; then ");
        sb.append("  tar -tzf ").append(ceTar).append(" >/dev/null 2>&1 || { echo 'CW_ERR|corrupt_comp_ce'; exit 1; }; ");
        sb.append("  CE=").append(qCeInit).append("; [ -d \"$CE\" ] || CE=").append(qCe).append("; ");
        sb.append("  DE=").append(qDeInit).append("; [ -d \"$DE\" ] || DE=").append(qDe).append("; ");
        sb.append("  if [ -d \"$CE\" ]; then ");
        sb.append("    APP_UID=$(stat -c %u \"$CE\"); APP_GID=$(stat -c %g \"$CE\"); ");
        sb.append("    CE_CTX=$(stat -c %C \"$CE\" 2>/dev/null || true); ");
        sb.append("    DE_CTX=$( [ -d \"$DE\" ] && stat -c %C \"$DE\" 2>/dev/null || true ); ");
        sb.append("    CACHE_GID=$(stat -c %g \"$CE/cache\" 2>/dev/null || echo \"$APP_GID\"); ");
        sb.append("    PREV=\"$CE/.cw_prev_$$\"; rm -rf \"$PREV\" && mkdir -p \"$PREV\"; ");
        sb.append("    find \"$CE\" -mindepth 1 -maxdepth 1 ! -name lib ! -name cache ! -name code_cache ! -name \".cw_prev_$$\" -exec mv {} \"$PREV/\" \\; 2>/dev/null || true; ");
        sb.append("    if ! cw_tar_x ").append(ceTar).append(' ').append(qCe).append(' ').append(qCeInit).append("; then ");
        sb.append("      find \"$CE\" -mindepth 1 -maxdepth 1 ! -name lib ! -name cache ! -name code_cache ! -name \".cw_prev_$$\" -exec rm -rf {} + 2>/dev/null || true; ");
        sb.append("      find \"$PREV\" -mindepth 1 -maxdepth 1 -exec mv {} \"$CE/\" \\; 2>/dev/null || true; ");
        sb.append("      rm -rf \"$PREV\"; echo 'CW_ERR|extract_comp_ce'; exit 1; ");
        sb.append("    fi; ");
        sb.append("    rm -rf \"$PREV\"; ");
        sb.append("    rm -rf \"$CE\"/cache/* \"$CE\"/code_cache/* 2>/dev/null || true; ");
        sb.append("    chown -R \"$APP_UID:$APP_GID\" \"$CE\"; ");
        sb.append("    [ -d \"$CE/cache\" ] && chown -R \"$APP_UID:$CACHE_GID\" \"$CE/cache\" 2>/dev/null || true; ");
        sb.append("    [ -d \"$CE/code_cache\" ] && chown -R \"$APP_UID:$CACHE_GID\" \"$CE/code_cache\" 2>/dev/null || true; ");
        sb.append("    if [ -d \"$DE\" ]; then ");
        sb.append("      DE_CGID=$(stat -c %g \"$DE/cache\" 2>/dev/null || echo \"$APP_GID\"); ");
        sb.append("      find \"$DE\" -mindepth 1 -maxdepth 1 ! -name cache ! -name code_cache -exec rm -rf {} + 2>/dev/null || true; ");
        sb.append("      if [ -s ").append(deTar).append(" ]; then ");
        sb.append("        cw_tar_x ").append(deTar).append(' ').append(qDe).append(' ').append(qDeInit).append(" 2>/dev/null || true; ");
        sb.append("      fi; ");
        sb.append("      chown -R \"$APP_UID:$APP_GID\" \"$DE\"; ");
        sb.append("      [ -d \"$DE/cache\" ] && chown -R \"$APP_UID:$DE_CGID\" \"$DE/cache\" 2>/dev/null || true; ");
        sb.append("      [ -d \"$DE/code_cache\" ] && chown -R \"$APP_UID:$DE_CGID\" \"$DE/code_cache\" 2>/dev/null || true; ");
        sb.append("    fi; ");
        sb.append("    if [ -n \"$CE_CTX\" ] && [ \"$CE_CTX\" != '?' ]; then ");
        sb.append("      if [ \"$NS_OK\" = 1 ]; then nsenter -t 1 -m -- chcon -hR \"$CE_CTX\" ").append(qCe)
                .append(" 2>/dev/null || chcon -hR \"$CE_CTX\" \"$CE\" 2>/dev/null || true; ");
        sb.append("      else chcon -hR \"$CE_CTX\" \"$CE\" 2>/dev/null || true; fi; ");
        sb.append("    fi; ");
        sb.append("    if [ -d \"$DE\" ] && [ -n \"$DE_CTX\" ] && [ \"$DE_CTX\" != '?' ]; then ");
        sb.append("      if [ \"$NS_OK\" = 1 ]; then nsenter -t 1 -m -- chcon -hR \"$DE_CTX\" ").append(qDe)
                .append(" 2>/dev/null || chcon -hR \"$DE_CTX\" \"$DE\" 2>/dev/null || true; ");
        sb.append("      else chcon -hR \"$DE_CTX\" \"$DE\" 2>/dev/null || true; fi; ");
        sb.append("    fi; ");
        sb.append("    echo 'CW_COMP_RESTORE|").append(cid).append("|restored'; ");
        sb.append("  else echo 'CW_COMP_RESTORE|").append(cid).append("|no_ce'; fi; ");
        sb.append("else ");
        sb.append("  pm clear ").append(qPkg).append(" >/dev/null 2>&1 || true; ");
        sb.append("  echo 'CW_COMP_RESTORE|").append(cid).append("|cleared'; ");
        sb.append("fi");
        return sb.toString();
    }

    public static boolean isDowngradeRejected(String output) {
        if (output == null) {
            return false;
        }
        return output.contains("INSTALL_FAILED_VERSION_DOWNGRADE")
                || output.contains("DOWNGRADE");
    }

    private static String sanitizeId(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "unknown";
        }
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '_' || c == '-') {
                sb.append(c);
            }
        }
        return sb.length() == 0 ? "unknown" : sb.toString();
    }

    private static String sanitizeToken(String raw) {
        if (raw == null) return "";
        return raw.replace("|", "").replace("\n", "").replace("\r", "").trim();
    }

    private static String sanitizeValue(String raw) {
        if (raw == null) return "";
        return raw.replace("|", "/").replace("\n", "").replace("\r", "").trim();
    }

    public static String sanitizeLabel(String raw) {
        if (raw == null) return "";
        String s = raw.replace("|", "/").replace("\n", " ").replace("\r", " ").trim();
        return s.length() > 24 ? s.substring(0, 24).trim() : s;
    }

    private static long parseLongSafe(String s, long fallback) {
        if (s == null || s.isEmpty()) return fallback;
        try {
            return Long.parseLong(s.trim());
        } catch (Throwable ignored) {
            return fallback;
        }
    }
}
