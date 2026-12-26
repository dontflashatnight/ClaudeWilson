package com.walter.claudewilson;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import com.walter.claudewilson.model.Output;
import com.walter.claudewilson.model.ShellQuote;
import com.walter.claudewilson.model.TargetSpec;
import com.walter.claudewilson.model.TargetVersionPolicy;

import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Zero-reboot root execution engine for target update blocking (Google Play SQLite triggers +
 * optional {@code system_server} hook) and Swift-Backup-grade full backup / one-click restore
 * (split APKs + CE/DE/External app data + runtime permissions + UID/SELinux restoration).
 */
final class TargetVersionStore {

    static final class OpResult {
        final boolean ok;
        final boolean playLockApplied;
        final String mode;
        final String detail;
        final TargetVersionPolicy.SnapshotMeta snapshot;
        final boolean identityRestored;
        final String restoredIso;

        OpResult(boolean ok, boolean playLockApplied, String mode, String detail,
                 TargetVersionPolicy.SnapshotMeta snapshot) {
            this(ok, playLockApplied, mode, detail, snapshot, false, "");
        }

        OpResult(boolean ok, boolean playLockApplied, String mode, String detail,
                 TargetVersionPolicy.SnapshotMeta snapshot,
                 boolean identityRestored, String restoredIso) {
            this.ok = ok;
            this.playLockApplied = playLockApplied;
            this.mode = mode == null ? "" : mode;
            this.detail = detail == null ? "" : detail;
            this.snapshot = snapshot;
            this.identityRestored = identityRestored;
            this.restoredIso = restoredIso == null ? "" : restoredIso;
        }
    }

    private static final java.util.Set<String> AUTO_BACKUP_ATTEMPTED =
            Collections.synchronizedSet(new java.util.HashSet<String>());
    private static final java.util.Set<String> AUTO_LOCK_ATTEMPTED =
            Collections.synchronizedSet(new java.util.HashSet<String>());
    private static final java.util.Set<String> BACKUP_IN_FLIGHT =
            Collections.synchronizedSet(new java.util.HashSet<String>());
    private static final Object BACKUP_SERIAL_LOCK = new Object();
    private static final long DEDUP_WINDOW_MS = 15_000L;

    static boolean isBackupInFlight(TargetSpec spec) {
        return spec != null && BACKUP_IN_FLIGHT.contains(spec.id());
    }

    /** True if the target currently has non-cache user data files in CE worth backing up. */
    static boolean hasBackupableData(TargetSpec spec) {
        if (spec == null || !RootShell.rootReady()) {
            return false;
        }
        String out = RootShell.run(
                TargetVersionPolicy.buildHasBackupableDataCommand(spec.packageName()),
                512, 8_000L);
        return parseLong(out == null ? "" : out.trim()) > 0L;
    }

    private TargetVersionStore() {
    }

    static boolean isUserDisabledUpdateLock(TargetSpec spec) {
        if (spec == null) {
            return false;
        }
        return new File(TargetVersionPolicy.userDisabledFilePath(spec.id())).isFile();
    }

    /**
     * Enables update lock by default once per target when root is ready, the target is installed,
     * and the user has never explicitly disabled update locking ({@code .updatelock.off} absent).
     */
    static void ensureDefaultUpdateLock(final Context ctx, final TargetSpec spec,
                                        final Runnable onLocked) {
        if (ctx == null || spec == null || !RootShell.rootReady()) {
            return;
        }
        final VersionInfo cur = queryInstalledVersion(ctx, spec.packageName());
        if (cur == null || cur.versionCode <= 0L) {
            return;
        }
        final TargetVersionPolicy.LockState lock = readLockState(spec);
        if (!TargetVersionPolicy.shouldAutoEnableUpdateLock(
                lock.locked, isUserDisabledUpdateLock(spec), cur.versionCode)) {
            return;
        }
        if (!AUTO_LOCK_ATTEMPTED.add(spec.id())) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext();
        new Thread(() -> {
            OpResult res = setUpdateLock(appCtx, spec, true);
            if (!res.ok) {
                AUTO_LOCK_ATTEMPTED.remove(spec.id());
            } else {
                maybeAutoBackupNewVersion(appCtx, spec, onLocked);
                if (onLocked != null) {
                    onLocked.run();
                }
            }
        }, "verguard-autolock-" + spec.id()).start();
    }

    /**
     * Automatically captures one full local snapshot when the user upgrades a target that already
     * has local backups or an active version lock, and the newly installed version has no snapshot
     * yet. Runs once per (targetId, versionCode) on a background thread; never launches the target.
     */
    static void maybeAutoBackupNewVersion(final Context ctx, final TargetSpec spec,
                                          final Runnable onCompleted) {
        if (ctx == null || spec == null || !RootShell.rootReady()) {
            return;
        }
        final VersionInfo cur = queryInstalledVersion(ctx, spec.packageName());
        if (cur == null || cur.versionCode <= 0L) {
            return;
        }
        final String key = spec.id() + ":" + cur.versionCode;
        if (AUTO_BACKUP_ATTEMPTED.contains(key)) {
            return;
        }
        final TargetVersionPolicy.LockState lock = readLockState(spec);
        final List<TargetVersionPolicy.SnapshotMeta> snaps = listSnapshots(spec);
        if (!TargetVersionPolicy.shouldAutoBackupNewVersion(cur.versionCode, snaps, lock.locked)) {
            return;
        }
        if (!AUTO_BACKUP_ATTEMPTED.add(key)) {
            return;
        }
        final Context appCtx = ctx.getApplicationContext();
        new Thread(() -> {
            OpResult res = backupCurrentVersionInternal(appCtx, spec, true);
            if (!res.ok) {
                AUTO_BACKUP_ATTEMPTED.remove(key);
            } else if (onCompleted != null) {
                onCompleted.run();
            }
        }, "verguard-autobak-" + spec.id()).start();
    }

    static boolean isSystemHookReady() {
        File f = new File(TargetVersionPolicy.HOOK_READY_MARKER);
        return f.isFile() && f.length() > 0L;
    }

    static TargetVersionPolicy.LockState readLockState(TargetSpec spec) {
        if (spec == null) {
            return TargetVersionPolicy.LockState.unlocked();
        }
        String raw = readTextFile(TargetVersionPolicy.lockFilePath(spec.id()));
        return TargetVersionPolicy.parseLock(raw);
    }

    static TargetVersionPolicy.ActiveSnapshotState readActiveSnapshot(TargetSpec spec) {
        if (spec == null) {
            return TargetVersionPolicy.ActiveSnapshotState.none();
        }
        String raw = readTextFile(TargetVersionPolicy.activeSnapshotFilePath(spec.id()));
        return TargetVersionPolicy.parseActiveSnapshot(raw);
    }

    static void recordActiveSnapshot(Context ctx, TargetSpec spec,
                                     TargetVersionPolicy.SnapshotMeta snap,
                                     boolean withData, long lastUpdateTime) {
        if (spec == null || snap == null || !snap.isValid() || !RootShell.rootReady()) {
            return;
        }
        long lut = lastUpdateTime;
        if (lut <= 0L && ctx != null) {
            VersionInfo cur = queryInstalledVersion(ctx, spec.packageName());
            if (cur != null && cur.versionCode == snap.versionCode) {
                lut = cur.lastUpdateTime;
            }
        }
        String path = TargetVersionPolicy.activeSnapshotFilePath(spec.id());
        String body = TargetVersionPolicy.formatActiveSnapshot(
                snap.snapshotId, snap.versionCode, lut, withData);
        String cmd = "mkdir -p " + ShellQuote.quote(TargetVersionPolicy.LOCK_DIR)
                + " && chmod 755 " + ShellQuote.quote(TargetVersionPolicy.LOCK_DIR)
                + " && printf %s " + ShellQuote.quote(body) + " > " + ShellQuote.quote(path)
                + " && chmod 644 " + ShellQuote.quote(path);
        RootShell.run(cmd, Output.MAX, 10_000L);
    }

    static void clearActiveSnapshot(TargetSpec spec) {
        if (spec == null || !RootShell.rootReady()) {
            return;
        }
        String path = TargetVersionPolicy.activeSnapshotFilePath(spec.id());
        RootShell.run("rm -f " + ShellQuote.quote(path), Output.MAX, 10_000L);
    }

    static boolean isUpdateLocked(TargetSpec spec) {
        return readLockState(spec).locked;
    }

    static List<TargetVersionPolicy.SnapshotMeta> listSnapshots(TargetSpec spec) {
        if (spec == null) {
            return Collections.emptyList();
        }
        File dir = new File(TargetVersionPolicy.targetApksDir(spec.id()));
        File[] children = dir.listFiles();
        if (children == null || children.length == 0) {
            return Collections.emptyList();
        }
        List<TargetVersionPolicy.SnapshotMeta> out = new ArrayList<TargetVersionPolicy.SnapshotMeta>();
        for (File child : children) {
            if (!child.isDirectory()) {
                continue;
            }
            File metaFile = new File(child, "meta.txt");
            if (!metaFile.isFile()) {
                continue;
            }
            TargetVersionPolicy.SnapshotMeta meta =
                    TargetVersionPolicy.parseMeta(
                            readTextFile(metaFile.getAbsolutePath()), child.getName());
            if (meta != null && meta.isValid() && hasAnyApk(child)) {
                out.add(meta);
            }
        }
        return TargetVersionPolicy.sortSnapshots(out);
    }

    /**
     * Swift-Backup-grade full backup: split APKs + CE/DE/External app data (login state, cookies,
     * chat databases, DataStores, WebView profiles) + granted runtime permissions.
     */
    static OpResult backupCurrentVersion(Context ctx, TargetSpec spec) {
        return backupCurrentVersionInternal(ctx, spec, false);
    }

    private static OpResult backupCurrentVersionInternal(Context ctx, TargetSpec spec,
                                                         boolean autoTrigger) {
        if (spec == null) {
            return new OpResult(false, false, "", "invalid_target", null);
        }
        if (!RootShell.rootReady()) {
            return new OpResult(false, false, "", "root_required", null);
        }
        VersionInfo ver = queryInstalledVersion(ctx, spec.packageName());
        if (ver == null || ver.versionCode <= 0L) {
            return new OpResult(false, false, "", "target_not_installed", null);
        }
        synchronized (BACKUP_SERIAL_LOCK) {
            List<TargetVersionPolicy.SnapshotMeta> before = listSnapshots(spec);
            long nowMs = System.currentTimeMillis();
            if (autoTrigger) {
                if (TargetVersionPolicy.hasSnapshotForVersion(before, ver.versionCode)) {
                    return new OpResult(true, false, "already_backed_up", "dedup", before.get(0));
                }
                TargetVersionPolicy.SnapshotMeta recent = TargetVersionPolicy.findRecentSnapshot(
                        before, ver.versionCode, nowMs, DEDUP_WINDOW_MS);
                if (recent != null) {
                    return new OpResult(true, false, "recent_dedup", "already_fresh", recent);
                }
            }
            BACKUP_IN_FLIGHT.add(spec.id());
            try {
                String snapshotId = TargetVersionPolicy.makeSnapshotId(ver.versionCode, nowMs);
                String destDir = TargetVersionPolicy.snapshotDir(spec.id(), snapshotId);
                String cmd = "mkdir -p " + ShellQuote.quote(TargetVersionPolicy.targetApksDir(spec.id()))
                        + " && chmod 755 " + ShellQuote.quote(TargetVersionPolicy.APKS_ROOT)
                        + " " + ShellQuote.quote(TargetVersionPolicy.targetApksDir(spec.id())) + "; "
                        + TargetVersionPolicy.buildFullBackupCommand(spec.packageName(), destDir);
                String out = RootShell.run(cmd, Output.MAX, 150_000L);
                String snapLine = findPrefixedLine(out, "CW_SNAP|");
                if (snapLine == null) {
                    String errLine = findPrefixedLine(out, "CW_ERR|");
                    return new OpResult(false, false, "",
                            errLine != null ? errLine : trimOut(out), null);
                }
                String[] parts = snapLine.substring("CW_SNAP|".length()).split("\\|", -1);
                int count = parts.length > 0 ? (int) parseLong(parts[0]) : 0;
                long apkBytes = parts.length > 1 ? parseLong(parts[1]) : 0L;
                long dataBytes = parts.length > 2 ? parseLong(parts[2]) : 0L;
                boolean hasData = parts.length > 3 && "1".equals(parts[3].trim());
                String sha = parts.length > 4 ? parts[4].trim() : "";
                TargetVersionPolicy.SnapshotMeta meta = new TargetVersionPolicy.SnapshotMeta(
                        snapshotId, spec.id(), spec.packageName(), ver.versionCode, ver.versionName,
                        count, apkBytes, dataBytes, hasData, nowMs, sha);
                if (!meta.isValid()) {
                    return new OpResult(false, false, "", "invalid_snapshot_meta", null);
                }
                if (hasData) {
                    StringBuilder compIds = new StringBuilder();
                    long totalDataBytes = dataBytes;
                    for (TargetSpec comp : com.walter.claudewilson.model.TargetRegistry.companions(spec)) {
                        String cCmd = TargetVersionPolicy.buildCompanionBackupCommand(
                                comp.id(), comp.packageName(), destDir);
                        String cOut = RootShell.run(cCmd, Output.MAX, 60_000L);
                        String cLine = findPrefixedLine(cOut, "CW_COMP_SNAP|" + comp.id() + "|");
                        if (cLine != null) {
                            String[] cp = cLine.split("\\|", -1);
                            long cb = cp.length > 2 ? parseLong(cp[2]) : 0L;
                            boolean chas = cp.length > 3 && "1".equals(cp[3].trim());
                            if (chas) {
                                totalDataBytes += cb;
                                if (compIds.length() > 0) compIds.append(',');
                                compIds.append(comp.id());
                            }
                        }
                    }
                    if (compIds.length() > 0) {
                        meta = meta.withCompanionsAndDataBytes(compIds.toString(), totalDataBytes);
                    }
                }
                if (!updateSnapshotMeta(spec, meta)) {
                    return new OpResult(false, false, "", "write_meta_failed", null);
                }
                if (hasData && ctx != null) {
                    writeSnapshotIdentity(ctx, spec, snapshotId, ver.firstInstallTime);
                }
                recordActiveSnapshot(ctx, spec, meta, hasData, ver.lastUpdateTime);

                TargetVersionPolicy.LockState lock = readLockState(spec);
                List<TargetVersionPolicy.SnapshotMeta> prune = TargetVersionPolicy.pruneCandidates(
                        listSnapshots(spec), TargetVersionPolicy.MAX_SNAPSHOTS_PER_TARGET,
                        lock.locked ? lock.versionCode : ver.versionCode);
                for (TargetVersionPolicy.SnapshotMeta old : prune) {
                    deleteSnapshot(spec, old.snapshotId);
                }
                return new OpResult(true, false, hasData ? "full" : "apk_only", "ok", meta);
            } finally {
                BACKUP_IN_FLIGHT.remove(spec.id());
            }
        }
    }

    /**
     * Zero-reboot update lock toggle:
     * <ol>
     *   <li>Immediately locks or unlocks Google Play Store per-app auto-update via
     *       {@link PlayStoreLockHelper} (SQLite triggers on {@code localappstate.db} and
     *       {@code auto_update.db}, zero reboot, preserves Play Billing in {@code library.db});</li>
     *   <li>Writes or removes {@code .updatelock} for {@code SystemUpdateLockHooks} when active.</li>
     * </ol>
     */
    static OpResult setUpdateLock(Context ctx, TargetSpec spec, boolean enable) {
        if (spec == null) {
            return new OpResult(false, false, "", "invalid_target", null);
        }
        if (!RootShell.rootReady()) {
            return new OpResult(false, false, "", "root_required", null);
        }
        String lockPath = TargetVersionPolicy.lockFilePath(spec.id());
        String offPath = TargetVersionPolicy.userDisabledFilePath(spec.id());
        if (!enable) {
            // Remove .updatelock first and persist explicit user opt-out (.updatelock.off) so
            // default-ON auto-arming respects manual unlock when updating the target.
            String disableCmd = "mkdir -p " + ShellQuote.quote(TargetVersionPolicy.LOCK_DIR)
                    + " && chmod 755 " + ShellQuote.quote(TargetVersionPolicy.LOCK_DIR)
                    + " && rm -f " + ShellQuote.quote(lockPath)
                    + " && printf '1' > " + ShellQuote.quote(offPath)
                    + " && chmod 644 " + ShellQuote.quote(offPath);
            RootShell.run(disableCmd, Output.MAX, 10_000L);
            boolean playOk = runPlayStoreLock(ctx, spec.packageName(), false, 0L);
            if (new File(lockPath).exists()) {
                RootShell.run("rm -f " + ShellQuote.quote(lockPath), Output.MAX, 10_000L);
            }
            boolean stillLocked = new File(lockPath).exists();
            return new OpResult(!stillLocked, playOk,
                    stillLocked ? "unlock_failed" : "unlocked",
                    stillLocked ? "lock_file_still_present" : "unlocked", null);
        }
        VersionInfo ver = queryInstalledVersion(ctx, spec.packageName());
        if (ver == null || ver.versionCode <= 0L) {
            return new OpResult(false, false, "", "target_not_installed", null);
        }
        String content = TargetVersionPolicy.formatLock(
                spec.packageName(), ver.versionCode, ver.versionName, System.currentTimeMillis());
        String writeLock = "mkdir -p " + ShellQuote.quote(TargetVersionPolicy.LOCK_DIR)
                + " && chmod 755 " + ShellQuote.quote(TargetVersionPolicy.LOCK_DIR)
                + " && rm -f " + ShellQuote.quote(offPath)
                + " && printf %s " + ShellQuote.quote(content) + " > " + ShellQuote.quote(lockPath)
                + " && chmod 644 " + ShellQuote.quote(lockPath);
        RootShell.run(writeLock, Output.MAX, 15_000L);
        boolean playOk = runPlayStoreLock(ctx, spec.packageName(), true, ver.versionCode);
        maybeAutoBackupNewVersion(ctx, spec, null);
        return new OpResult(true, playOk, "locked", playOk ? "play_locked" : "lock_file_only", null);
    }

    static boolean updateSnapshotMeta(TargetSpec spec, TargetVersionPolicy.SnapshotMeta meta) {
        if (spec == null || meta == null || !meta.isValid() || !RootShell.rootReady()) {
            return false;
        }
        String metaPath = TargetVersionPolicy.snapshotMetaPath(spec.id(), meta.snapshotId);
        String writeMeta = "printf %s " + ShellQuote.quote(TargetVersionPolicy.formatMeta(meta))
                + " > " + ShellQuote.quote(metaPath)
                + " && chmod 644 " + ShellQuote.quote(metaPath);
        RootShell.run(writeMeta, Output.MAX, 15_000L);
        return new File(metaPath).isFile();
    }

    static boolean deleteSnapshot(TargetSpec spec, String snapshotId) {
        if (spec == null || snapshotId == null || snapshotId.isEmpty() || !RootShell.rootReady()) {
            return false;
        }
        String dir = TargetVersionPolicy.snapshotDir(spec.id(), snapshotId);
        RootShell.run("rm -rf " + ShellQuote.quote(dir), Output.MAX, 15_000L);
        TargetVersionPolicy.ActiveSnapshotState active = readActiveSnapshot(spec);
        if (snapshotId.equals(active.snapshotId)) {
            clearActiveSnapshot(spec);
        }
        return !new File(dir).exists();
    }

    /**
     * Swift-Backup-grade zero-reboot one-click restore: restores split APKs and (when
     * {@code restoreData} is true) CE/DE/External app data, ownership, SELinux contexts, and
     * runtime permissions so login state and chat history come back immediately.
     */
    static OpResult restoreSnapshot(Context ctx, TargetSpec spec,
                                    TargetVersionPolicy.SnapshotMeta snap,
                                    boolean restoreData) {
        if (spec == null || snap == null || !snap.isValid()) {
            return new OpResult(false, false, "", "invalid_snapshot", null);
        }
        if (!RootShell.rootReady()) {
            return new OpResult(false, false, "", "root_required", null);
        }
        String snapDir = TargetVersionPolicy.snapshotDir(spec.id(), snap.snapshotId);
        if (!new File(snapDir).isDirectory()) {
            return new OpResult(false, false, "", "snapshot_missing", null);
        }

        String bypassPath = TargetVersionPolicy.rollbackFilePath(spec.id());
        long expiresAt = System.currentTimeMillis() + TargetVersionPolicy.ROLLBACK_BYPASS_TTL_MS;
        String bypassBody = TargetVersionPolicy.formatRollbackBypass(
                spec.packageName(), snap.versionCode, expiresAt);
        String armBypass = "mkdir -p " + ShellQuote.quote(TargetVersionPolicy.LOCK_DIR)
                + " && chmod 755 " + ShellQuote.quote(TargetVersionPolicy.LOCK_DIR)
                + " && printf %s " + ShellQuote.quote(bypassBody) + " > " + ShellQuote.quote(bypassPath)
                + " && chmod 644 " + ShellQuote.quote(bypassPath);
        RootShell.run(armBypass, Output.MAX, 10_000L);

        try {
            String cmd = TargetVersionPolicy.buildFullRestoreCommand(
                    spec.packageName(), snapDir, snap.versionCode, restoreData);
            String out = RootShell.run(cmd, Output.MAX, 180_000L);
            String okLine = findPrefixedLine(out, "CW_RESTORE_OK|");
            if (okLine == null) {
                String errLine = findPrefixedLine(out, "CW_ERR|");
                return new OpResult(false, false, "",
                        errLine != null ? errLine : trimOut(out), snap);
            }
            String[] parts = okLine.substring("CW_RESTORE_OK|".length()).split("\\|", -1);
            String mode = parts.length > 0 ? parts[0] : "restored";

            if (isUpdateLocked(spec)) {
                String updatedLock = TargetVersionPolicy.formatLock(
                        spec.packageName(), snap.versionCode, snap.versionName,
                        System.currentTimeMillis());
                String lockPath = TargetVersionPolicy.lockFilePath(spec.id());
                RootShell.run("printf %s " + ShellQuote.quote(updatedLock)
                        + " > " + ShellQuote.quote(lockPath)
                        + " && chmod 644 " + ShellQuote.quote(lockPath), Output.MAX, 10_000L);
                runPlayStoreLock(ctx, spec.packageName(), true, snap.versionCode);
            }
            if (restoreData) {
                for (TargetSpec comp : com.walter.claudewilson.model.TargetRegistry.companions(spec)) {
                    String cCmd = TargetVersionPolicy.buildCompanionRestoreOrIsolateCommand(
                            comp.id(), comp.packageName(), snapDir);
                    String cOut = RootShell.run(cCmd, Output.MAX, 60_000L);
                    if (cOut != null && cOut.contains("CW_COMP_RESTORE|" + comp.id() + "|cleared")) {
                        clearActiveSnapshot(comp);
                    }
                }
            }
            VersionInfo postVer = queryInstalledVersion(ctx, spec.packageName());
            long postLut = (postVer != null && postVer.versionCode == snap.versionCode)
                    ? postVer.lastUpdateTime : 0L;
            recordActiveSnapshot(ctx, spec, snap, restoreData && snap.hasData, postLut);
            boolean identityRestored = false;
            String restoredIso = "";
            if (restoreData && ctx != null) {
                String prevIso = "";
                try {
                    prevIso = new PersonaState(ctx).regionIso(Dashboard.activeUserId());
                } catch (Throwable ignored) {
                }
                String isoRes = restoreSnapshotIdentity(ctx, spec, snap.snapshotId, prevIso);
                if (isoRes != null) {
                    identityRestored = true;
                    restoredIso = isoRes;
                } else {
                    // Seamless silent upgrade for legacy snapshots without persona_identity.txt;
                    // skip silently if read-only sandbox clues conflict with current space region.
                    String clueIso = probeSandboxRegionClue(spec);
                    if (com.walter.claudewilson.model.PersonaSnapshotCodec
                            .shouldBackfillLegacyIdentity(prevIso, clueIso)) {
                        writeSnapshotIdentity(ctx, spec, snap.snapshotId,
                                postVer != null ? postVer.firstInstallTime : 0L);
                    }
                }
            }
            boolean browserCleaned = false;
            if (ctx != null) {
                try {
                    browserCleaned = DataClean.cleanTargetBrowsers(ctx, spec);
                } catch (Throwable ignored) {
                }
            }
            if (!restoreData) {
                StringBuilder clrGrace = new StringBuilder("rm -f ")
                        .append(ShellQuote.quote(
                                com.walter.claudewilson.model.IpGuardPolicy.restoreGracePath(spec.id())));
                for (TargetSpec comp : com.walter.claudewilson.model.TargetRegistry.companions(spec)) {
                    clrGrace.append(' ').append(ShellQuote.quote(
                            com.walter.claudewilson.model.IpGuardPolicy.restoreGracePath(comp.id())));
                }
                clrGrace.append(" 2>/dev/null || true");
                RootShell.run(clrGrace.toString(), Output.MAX, 8_000L);
            }
            if (!restoreData && ctx != null) {
                try {
                    LedgerIngestor.onTargetReinstalled(ctx, spec.id(), "0");
                } catch (Throwable ignored) {
                }
            }
            return new OpResult(true, false, mode,
                    browserCleaned ? "restored_browser_clean" : "restored", snap,
                    identityRestored, restoredIso);
        } finally {
            RootShell.run("rm -f " + ShellQuote.quote(bypassPath), Output.MAX, 10_000L);
        }
    }

    private static String probeSandboxRegionClue(TargetSpec spec) {
        if (spec == null || !RootShell.rootReady()) {
            return "";
        }
        String qCeInit = ShellQuote.quote("/proc/1/root/data/user/0/" + spec.packageName());
        String qCe = ShellQuote.quote("/data/user/0/" + spec.packageName());
        String cmd = "CE=" + qCeInit + "; [ -d \"$CE\" ] || CE=" + qCe + "; "
                + "[ -d \"$CE\" ] || exit 0; "
                + "grep -a -o 'name=\"storefrontCacheKey\">[^<]*<' \"$CE/shared_prefs/com_revenuecat_purchases_preferences.xml\" 2>/dev/null | head -n1; "
                + "grep -a -o -E 'country_code_hint[\"'\\'':= ]+[A-Za-z]{2}' \"$CE\"/files/datastore/* \"$CE\"/shared_prefs/*.xml 2>/dev/null | head -n2";
        String out = RootShell.run(cmd, 1024, 5_000L);
        return com.walter.claudewilson.model.PersonaSnapshotCodec.detectSandboxRegionIso(out);
    }

    private static void writeSnapshotIdentity(Context ctx, TargetSpec spec, String snapshotId,
                                              long firstInstallTime) {
        try {
            String user = Dashboard.activeUserId();
            PersonaState ps = new PersonaState(ctx);
            String iso = ps.regionIso(user);
            java.util.Map<String, String> stateEntries = ps.exportIdentityEntries(user);
            long effInstallTs = firstInstallTime > 0L ? firstInstallTime : ps.installTimeMs(user, spec.id());
            if (effInstallTs > 0L) {
                stateEntries.put("root_install_ts." + user + "." + spec.id(),
                        String.valueOf(effInstallTs));
            }
            java.util.Map<String, String> regFields = RegionPersona.exportFields(ctx, user, iso);
            if (stateEntries.isEmpty() && regFields.isEmpty()) {
                return;
            }
            String body = com.walter.claudewilson.model.PersonaSnapshotCodec.format(
                    user, iso, stateEntries, regFields);
            String idPath = TargetVersionPolicy.snapshotIdentityPath(spec.id(), snapshotId);
            String cmd = "printf %s " + ShellQuote.quote(body)
                    + " > " + ShellQuote.quote(idPath)
                    + " && chmod 600 " + ShellQuote.quote(idPath);
            RootShell.run(cmd, Output.MAX, 10_000L);
        } catch (Throwable ignored) {
        }
    }

    /**
     * Restores the account-bound identity layer ({@code persona_identity.txt}) saved with a full
     * snapshot and clears stale {@code .lastip} baseline files so switching back to an account's
     * prior region never triggers a false {@code IP_FLIP} kill. Returns restored ISO (may be empty)
     * when applied, or {@code null} for legacy snapshots without an identity record.
     */
    private static String restoreSnapshotIdentity(Context ctx, TargetSpec spec,
                                                  String snapshotId, String prevIso) {
        try {
            String idPath = TargetVersionPolicy.snapshotIdentityPath(spec.id(), snapshotId);
            String raw = RootShell.run(
                    "[ -f " + ShellQuote.quote(idPath) + " ] && cat " + ShellQuote.quote(idPath)
                            + " 2>/dev/null || true",
                    Output.MAX, 10_000L);
            com.walter.claudewilson.model.PersonaSnapshotCodec.Parsed parsed =
                    com.walter.claudewilson.model.PersonaSnapshotCodec.parse(raw);
            if (!parsed.valid) {
                return null;
            }
            String user = Dashboard.activeUserId();
            java.util.Map<String, String> filtered =
                    com.walter.claudewilson.model.PersonaSnapshotCodec.filterForRestore(parsed, user);
            PersonaState ps = new PersonaState(ctx);
            boolean applied = !filtered.isEmpty() && ps.restoreIdentityEntries(user, filtered);
            if (!parsed.iso.isEmpty() && !parsed.regionFields.isEmpty()) {
                RegionPersona.restoreFields(ctx, user, parsed.iso, parsed.regionFields);
                applied = true;
            }
            if (!applied) {
                return null;
            }
            // Clear stale .lastip baseline & arm short cross-region restore grace so idle polls
            // do not prematurely lock the target while the user switches VPN nodes.
            long nowMs = System.currentTimeMillis();
            String normNewIso = com.walter.claudewilson.model.IpGuardPolicy.normalizeIso(parsed.iso);
            String normPrevIso = com.walter.claudewilson.model.IpGuardPolicy.normalizeIso(prevIso);
            String graceBody = normNewIso.isEmpty() ? ""
                    : com.walter.claudewilson.model.IpGuardPolicy.formatRestoreGrace(
                            normNewIso, nowMs + com.walter.claudewilson.model.IpGuardPolicy.RESTORE_GRACE_TTL_MS);
            boolean crossRegion = !normNewIso.isEmpty() && !normNewIso.equals(normPrevIso);
            StringBuilder sh = new StringBuilder();
            sh.append("mkdir -p ").append(ShellQuote.quote(TargetVersionPolicy.LOCK_DIR))
                    .append(" && chmod 755 ").append(ShellQuote.quote(TargetVersionPolicy.LOCK_DIR)).append("; ");
            java.util.List<TargetSpec> group = new ArrayList<TargetSpec>();
            group.add(spec);
            group.addAll(com.walter.claudewilson.model.TargetRegistry.companions(spec));
            for (TargetSpec t : group) {
                sh.append("rm -f ").append(ShellQuote.quote(
                        com.walter.claudewilson.model.IpGuardPolicy.lastTargetIpPath(t.id())))
                        .append(" 2>/dev/null || true; ");
                String gPath = com.walter.claudewilson.model.IpGuardPolicy.restoreGracePath(t.id());
                if (!graceBody.isEmpty()) {
                    sh.append("printf %s ").append(ShellQuote.quote(graceBody))
                            .append(" > ").append(ShellQuote.quote(gPath))
                            .append(" && chmod 644 ").append(ShellQuote.quote(gPath)).append("; ");
                }
            }
            if (crossRegion && BodyguardStore.isLocked(ctx, spec.id())) {
                String oldReason = BodyguardStore.lockReason(ctx, spec.id());
                if (oldReason.isEmpty()
                        || com.walter.claudewilson.model.IpGuardPolicy.isIpFlipSignal(oldReason)) {
                    for (TargetSpec t : group) {
                        sh.append("rm -f ")
                                .append(ShellQuote.quote(TargetVersionPolicy.LOCK_DIR + "/" + t.id() + ".lock"))
                                .append(' ')
                                .append(ShellQuote.quote(com.walter.claudewilson.model.IpGuardPolicy.lockReasonPath(t.id())))
                                .append(" && printf %s ").append(ShellQuote.quote(String.valueOf(nowMs)))
                                .append(" > ").append(ShellQuote.quote(TargetVersionPolicy.LOCK_DIR + "/" + t.id() + ".unlock"))
                                .append(" && chmod 644 ").append(ShellQuote.quote(TargetVersionPolicy.LOCK_DIR + "/" + t.id() + ".unlock"))
                                .append("; ");
                    }
                    BodyguardStore.setLockedGroup(ctx, spec, false);
                }
            }
            RootShell.run(sh.toString(), Output.MAX, 10_000L);
            return parsed.iso;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean runPlayStoreLock(Context ctx, String targetPkg, boolean lock,
                                            long lockedVersionCode) {
        String selfApk = resolveSelfApk(ctx);
        if (selfApk.isEmpty()) {
            return false;
        }
        String action = lock ? "lock" : "unlock";
        String cmd = "VDB=/proc/1/root/data/data/com.android.vending/databases; "
                + "[ -d \"$VDB\" ] || VDB=/data/data/com.android.vending/databases; "
                + "if [ -d \"$VDB\" ]; then "
                + "  am force-stop com.android.vending >/dev/null 2>&1 || true; "
                + "  VOWN=$(stat -c '%u:%g' \"$VDB\" 2>/dev/null || true); "
                + "  if command -v nsenter >/dev/null 2>&1; then "
                + "    nsenter -t 1 -m -- app_process -Djava.class.path=" + ShellQuote.quote(selfApk)
                + " /system/bin com.walter.claudewilson.PlayStoreLockHelper "
                + action + " " + ShellQuote.quote(targetPkg) + " " + Math.max(0L, lockedVersionCode)
                + " </dev/null 2>&1; "
                + "  else "
                + "    app_process -Djava.class.path=" + ShellQuote.quote(selfApk)
                + " /system/bin com.walter.claudewilson.PlayStoreLockHelper "
                + action + " " + ShellQuote.quote(targetPkg) + " " + Math.max(0L, lockedVersionCode)
                + " </dev/null 2>&1; "
                + "  fi; "
                + "  if [ -n \"$VOWN\" ]; then "
                + "    chown -R \"$VOWN\" \"$VDB\"/localappstate.db* "
                + "      \"$VDB\"/auto_update.db* "
                + "      \"$VDB\"/install_queue.db* "
                + "      \"$VDB\"/installer_data_v2.db* 2>/dev/null || true; "
                + "  fi; "
                + "  nsenter -t 1 -m -- restorecon -F /data/data/com.android.vending/databases/localappstate.db* "
                + "    /data/data/com.android.vending/databases/auto_update.db* "
                + "    /data/data/com.android.vending/databases/install_queue.db* "
                + "    /data/data/com.android.vending/databases/installer_data_v2.db* 2>/dev/null "
                + "  || restorecon -F \"$VDB\"/localappstate.db* "
                + "    \"$VDB\"/auto_update.db* "
                + "    \"$VDB\"/install_queue.db* "
                + "    \"$VDB\"/installer_data_v2.db* 2>/dev/null || true; "
                + "fi";
        String out = RootShell.run(cmd, Output.MAX, 20_000L);
        return out != null && out.contains("CW_PLAYLOCK|" + (lock ? "locked" : "unlocked"));
    }

    private static String resolveSelfApk(Context ctx) {
        if (ctx != null) {
            try {
                String p = ctx.getApplicationInfo().sourceDir;
                if (p != null && !p.isEmpty()) {
                    return p;
                }
            } catch (Throwable ignored) {
            }
        }
        String out = RootShell.run("pm path com.walter.claudewilson | head -n1 | cut -d: -f2",
                Output.MAX, 8_000L);
        return out == null ? "" : out.trim();
    }

    static final class VersionInfo {
        final String versionName;
        final long versionCode;
        final long lastUpdateTime;
        final long firstInstallTime;

        VersionInfo(String versionName, long versionCode, long lastUpdateTime) {
            this(versionName, versionCode, lastUpdateTime, 0L);
        }

        VersionInfo(String versionName, long versionCode, long lastUpdateTime,
                    long firstInstallTime) {
            this.versionName = versionName == null ? "" : versionName;
            this.versionCode = versionCode;
            this.lastUpdateTime = lastUpdateTime;
            this.firstInstallTime = Math.max(0L, firstInstallTime);
        }
    }

    static VersionInfo queryInstalledVersion(Context ctx, String pkg) {
        if (pkg == null || pkg.isEmpty()) {
            return null;
        }
        if (ctx != null) {
            try {
                PackageInfo pi = ctx.getPackageManager().getPackageInfo(pkg, 0);
                if (pi != null) {
                    return new VersionInfo(
                            pi.versionName == null ? "" : pi.versionName,
                            pi.getLongVersionCode(),
                            pi.lastUpdateTime,
                            pi.firstInstallTime);
                }
            } catch (PackageManager.NameNotFoundException ignored) {
                return null;
            } catch (Throwable ignored) {
            }
        }
        if (RootShell.shellReady()) {
            String out = RootShell.run(
                    "dumpsys package " + ShellQuote.quote(pkg)
                            + " 2>/dev/null | grep -E 'versionCode=|versionName=' | head -n 4",
                    Output.MAX, 10_000L);
            long vc = 0L;
            String vn = "";
            if (out != null) {
                for (String line : out.split("\\r?\\n")) {
                    int idx = line.indexOf("versionCode=");
                    if (idx >= 0 && vc <= 0L) {
                        String rest = line.substring(idx + "versionCode=".length()).trim();
                        int sp = rest.indexOf(' ');
                        vc = parseLong(sp > 0 ? rest.substring(0, sp) : rest);
                    }
                    int nIdx = line.indexOf("versionName=");
                    if (nIdx >= 0 && vn.isEmpty()) {
                        vn = line.substring(nIdx + "versionName=".length()).trim();
                    }
                }
            }
            if (vc > 0L) {
                return new VersionInfo(vn, vc, 0L);
            }
        }
        return null;
    }

    private static boolean hasAnyApk(File dir) {
        File sub = new File(dir, "apks");
        if (sub.isDirectory() && hasApkInDir(sub)) {
            return true;
        }
        return hasApkInDir(dir);
    }

    private static boolean hasApkInDir(File dir) {
        File[] files = dir.listFiles();
        if (files == null) {
            return false;
        }
        for (File f : files) {
            if (f.isFile() && f.getName().endsWith(".apk") && f.length() > 0L) {
                return true;
            }
        }
        return false;
    }

    private static String readTextFile(String path) {
        File f = new File(path);
        if (!f.isFile() || f.length() <= 0L || f.length() > 8192L) {
            return "";
        }
        FileInputStream in = null;
        try {
            in = new FileInputStream(f);
            byte[] buf = new byte[(int) f.length()];
            int n = in.read(buf);
            return n > 0 ? new String(buf, 0, n, StandardCharsets.UTF_8) : "";
        } catch (Throwable ignored) {
            return "";
        } finally {
            if (in != null) {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static String findPrefixedLine(String raw, String prefix) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        for (String line : raw.split("\\r?\\n")) {
            String t = line.trim();
            if (t.startsWith(prefix)) {
                return t;
            }
        }
        return null;
    }

    private static String trimOut(String raw) {
        if (raw == null) return "empty";
        String s = raw.trim();
        return s.length() > 160 ? s.substring(0, 160) : s;
    }

    private static long parseLong(String s) {
        if (s == null) return 0L;
        try {
            return Long.parseLong(s.trim());
        } catch (Throwable ignored) {
            return 0L;
        }
    }
}
