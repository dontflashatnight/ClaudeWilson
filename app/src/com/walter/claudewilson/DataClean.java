package com.walter.claudewilson;

import android.content.Context;

import com.walter.claudewilson.model.ShellQuote;
import com.walter.claudewilson.model.TargetSpec;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Inspects and wipes on-device target data across all installed users:
 * <ol>
 *   <li>Private sandbox: CE ({@code /data/user/$U/$PKG}), DE ({@code /data/user_de/$U/$PKG}),
 *       Keystore2 namespace (reset by {@code pm clear}), external app dirs, and expired
 *       {@code /data/local/tmp/claudewilson/backup/$PKG} files.</li>
 *   <li>Optional domain-scoped Chromium browser session cookies (via {@link Bridge}
 *       {@code cookies-clean}, strictly limited to {@link TargetSpec#cookieDomains()}).</li>
 *   <li>Process RAM stop + {@code netd} DNS cache flush.</li>
 * </ol>
 *
 * <p>GMS, Play, and non-target browser sites are never wiped.
 */
final class DataClean {
    private static List<String> browserPackagesFor(Context context) {
        List<String> discovered = context == null
                ? Collections.<String>emptyList()
                : RootActions.discoverCompanionBrowsers(context);
        return com.walter.claudewilson.model.DataCleanPolicy.mergeBrowserPackages(discovered);
    }

    private static void appendBrowserList(StringBuilder b, List<String> browsers) {
        for (int i = 0; i < browsers.size(); i++) {
            if (i > 0) b.append(' ');
            b.append(browsers.get(i));
        }
    }

    private static void appendChromiumRelDirs(StringBuilder b) {
        String[] rels = com.walter.claudewilson.model.DataCleanPolicy.CHROMIUM_PROFILE_REL_DIRS;
        for (int i = 0; i < rels.length; i++) {
            if (i > 0) b.append(' ');
            b.append(rels[i]);
        }
    }

    private DataClean() {}

    static final class CookieHit {
        final String host;
        final String name;

        CookieHit(String host, String name) {
            this.host = host;
            this.name = name;
        }
    }

    static final class Snapshot {
        final String pkg;
        final String displayName;
        final boolean scanned;
        final boolean rootMode;
        final List<Integer> users;
        final long ceBytes;
        final long deBytes;
        final long extBytes;
        final int extFiles;
        final int legacyResidueCount;
        final int cwBackupCount;
        final boolean browserChecked;
        final String browserPkg;
        final List<CookieHit> browserCookies;
        final List<CookieHit> webStorageHits;
        final int rebirthStateHits;
        final boolean chromeRunning;
        final boolean targetRunning;
        final int accountAuthCount;
        final boolean hasBlockStoreMarker;
        final boolean allowBackup;
        final boolean backupManagerEnabled;
        final boolean ssaidHooked;

        Snapshot(String pkg, String displayName, boolean scanned, boolean rootMode,
                 List<Integer> users, long ceBytes, long deBytes, long extBytes, int extFiles,
                 int legacyResidueCount, int cwBackupCount, boolean browserChecked,
                 String browserPkg, List<CookieHit> browserCookies, List<CookieHit> webStorageHits,
                 int rebirthStateHits, boolean chromeRunning,
                 boolean targetRunning, int accountAuthCount, boolean hasBlockStoreMarker,
                 boolean allowBackup, boolean backupManagerEnabled, boolean ssaidHooked) {
            this.pkg = pkg;
            this.displayName = displayName;
            this.scanned = scanned;
            this.rootMode = rootMode;
            this.users = Collections.unmodifiableList(users);
            this.ceBytes = Math.max(0L, ceBytes);
            this.deBytes = Math.max(0L, deBytes);
            this.extBytes = Math.max(0L, extBytes);
            this.extFiles = Math.max(0, extFiles);
            this.legacyResidueCount = Math.max(0, legacyResidueCount);
            this.cwBackupCount = Math.max(0, cwBackupCount);
            this.browserChecked = browserChecked;
            this.browserPkg = browserPkg == null ? "" : browserPkg;
            this.browserCookies = Collections.unmodifiableList(browserCookies);
            this.webStorageHits = webStorageHits == null
                    ? Collections.<CookieHit>emptyList()
                    : Collections.unmodifiableList(webStorageHits);
            this.rebirthStateHits = Math.max(0, rebirthStateHits);
            this.chromeRunning = chromeRunning;
            this.targetRunning = targetRunning;
            this.accountAuthCount = Math.max(0, accountAuthCount);
            this.hasBlockStoreMarker = hasBlockStoreMarker;
            this.allowBackup = allowBackup;
            this.backupManagerEnabled = backupManagerEnabled;
            this.ssaidHooked = ssaidHooked;
        }

        long totalSandboxBytes() {
            return ceBytes + deBytes + extBytes;
        }

        boolean hasSandboxData() {
            return ceBytes > 4096L || deBytes > 4096L || extFiles > 0
                    || legacyResidueCount > 0 || cwBackupCount > 0 || rebirthStateHits > 0;
        }

        int cookieCount() {
            return browserCookies.size();
        }

        int webStorageCount() {
            return webStorageHits.size();
        }

        int totalBrowserHits() {
            return browserCookies.size() + webStorageHits.size();
        }

        int boundaryCount() {
            int n = 0;
            if (accountAuthCount > 0) n++;
            if (hasBlockStoreMarker) n++;
            if (!ssaidHooked) n++;
            if (allowBackup && backupManagerEnabled) n++;
            return n;
        }

        boolean isClean() {
            return scanned && !hasSandboxData() && totalBrowserHits() == 0 && !targetRunning;
        }
    }

    static String formatBytes(long bytes) {
        if (bytes <= 0L) return "0 B";
        if (bytes < 1024L) return bytes + " B";
        if (bytes < 1024L * 1024L) {
            return String.format(Locale.US, "%d KB", Math.max(1L, bytes / 1024L));
        }
        return String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0));
    }

    /** Deep read-only inspection of sandbox, external residue, browser cookies, and boundaries. */
    static Snapshot inspect(Context context, TargetSpec target, boolean ssaidHooked) {
        String pkg = target.packageName();
        boolean root = RootShell.rootReady();
        if (!ShellQuote.packageName(pkg) || !RootShell.shellReady()) {
            return new Snapshot(pkg, target.displayName(), false, root,
                    Collections.<Integer>emptyList(), 0L, 0L, 0L, 0, 0, 0,
                    false, "", Collections.<CookieHit>emptyList(), Collections.<CookieHit>emptyList(),
                    0, false, false, 0, false, false, false, ssaidHooked);
        }

        String selfPkg = context == null ? "" : context.getApplicationContext().getPackageName();
        String domainsCsv = joinDomains(target.cookieDomains());

        StringBuilder b = new StringBuilder();
        b.append("R=/proc/1/root; [ -d \"$R/data/user\" ] || R=\"\"; ");
        b.append("USERS=$(pm list users 2>/dev/null | sed -n 's/.*UserInfo{\\([0-9]*\\):.*/\\1/p'); ");
        b.append("CE=0; DE=0; EXT=0; EXTF=0; LEG=0; BLK=0; ");
        b.append("for U in $USERS; do ");
        b.append("pm list packages --user \"$U\" 2>/dev/null | grep -q \"^package:").append(pkg).append("$\" || continue; ");
        b.append("echo \"USER $U\"; ");
        if (root) {
            b.append("CF=$(find \"$R/data/user/$U/").append(pkg).append("\" -mindepth 1 ! -type d 2>/dev/null | wc -l); ");
            b.append("if [ \"${CF:-0}\" -gt 0 ]; then C=$(du -sk \"$R/data/user/$U/").append(pkg).append("\" 2>/dev/null | awk '{print $1}'); [ -n \"$C\" ] && CE=$((CE + C * 1024)); fi; ");
            b.append("DF=$(find \"$R/data/user_de/$U/").append(pkg).append("\" -mindepth 1 ! -type d 2>/dev/null | wc -l); ");
            b.append("if [ \"${DF:-0}\" -gt 0 ]; then D=$(du -sk \"$R/data/user_de/$U/").append(pkg).append("\" 2>/dev/null | awk '{print $1}'); [ -n \"$D\" ] && DE=$((DE + D * 1024)); fi; ");
            b.append("if ls \"$R/data/user/$U/").append(pkg).append("/no_backup/\"*block_store* >/dev/null 2>&1; then BLK=1; fi; ");
        }
        b.append("for EP in /storage/emulated/$U/Android/data/").append(pkg)
                .append(" /storage/emulated/$U/Android/obb/").append(pkg)
                .append(" /storage/emulated/$U/Android/media/").append(pkg).append("; do ");
        b.append("if [ -e \"$EP\" ]; then ");
        b.append("E=$(du -sk \"$EP\" 2>/dev/null | awk '{print $1}'); [ -n \"$E\" ] && EXT=$((EXT + E * 1024)); ");
        b.append("F=$(find \"$EP\" -type f 2>/dev/null | wc -l); EXTF=$((EXTF + F)); ");
        b.append("L=$(find \"$EP\" -type f -name 'cw-hookcheck*.txt' 2>/dev/null | wc -l); LEG=$((LEG + L)); ");
        b.append("fi; done; ");
        b.append("done; ");

        b.append("BAK=0; ");
        b.append("if [ -d /data/local/tmp/claudewilson/backup/").append(pkg).append(" ]; then ");
        b.append("BAK=$(find /data/local/tmp/claudewilson/backup/").append(pkg).append(" -type f 2>/dev/null | wc -l); fi; ");

        b.append("RUN=0; pidof ").append(pkg).append(" >/dev/null 2>&1 && RUN=1; ");
        for (TargetSpec comp : com.walter.claudewilson.model.TargetRegistry.companions(target)) {
            String cpkg = comp.packageName();
            if (!ShellQuote.packageName(cpkg)) continue;
            b.append("pidof ").append(cpkg).append(" >/dev/null 2>&1 && RUN=1; ");
            b.append("for U in $USERS; do ");
            b.append("pm list packages --user \"$U\" 2>/dev/null | grep -q \"^package:").append(cpkg).append("$\" || continue; ");
            if (root) {
                b.append("CCF=$(find \"$R/data/user/$U/").append(cpkg).append("\" -mindepth 1 ! -type d 2>/dev/null | wc -l); ");
                b.append("if [ \"${CCF:-0}\" -gt 0 ]; then CC=$(du -sk \"$R/data/user/$U/").append(cpkg).append("\" 2>/dev/null | awk '{print $1}'); [ -n \"$CC\" ] && [ \"$CC\" -gt 4 ] && CE=$((CE + CC * 1024)); fi; ");
                b.append("CDF=$(find \"$R/data/user_de/$U/").append(cpkg).append("\" -mindepth 1 ! -type d 2>/dev/null | wc -l); ");
                b.append("if [ \"${CDF:-0}\" -gt 0 ]; then CD=$(du -sk \"$R/data/user_de/$U/").append(cpkg).append("\" 2>/dev/null | awk '{print $1}'); [ -n \"$CD\" ] && [ \"$CD\" -gt 4 ] && DE=$((DE + CD * 1024)); fi; ");
                b.append("if ls \"$R/data/user/$U/").append(cpkg).append("/no_backup/\"*block_store* >/dev/null 2>&1; then BLK=1; fi; ");
            }
            b.append("for EP in /storage/emulated/$U/Android/data/").append(cpkg)
                    .append(" /storage/emulated/$U/Android/obb/").append(cpkg)
                    .append(" /storage/emulated/$U/Android/media/").append(cpkg).append("; do ");
            b.append("if [ -e \"$EP\" ]; then ");
            b.append("CE2=$(du -sk \"$EP\" 2>/dev/null | awk '{print $1}'); [ -n \"$CE2\" ] && EXT=$((EXT + CE2 * 1024)); ");
            b.append("CF=$(find \"$EP\" -type f 2>/dev/null | wc -l); EXTF=$((EXTF + CF)); ");
            b.append("fi; done; done; ");
            b.append("if [ -d /data/local/tmp/claudewilson/backup/").append(cpkg).append(" ]; then ");
            b.append("CB=$(find /data/local/tmp/claudewilson/backup/").append(cpkg).append(" -type f 2>/dev/null | wc -l); BAK=$((BAK + CB)); fi; ");
        }
        List<String> browsers = browserPackagesFor(context);
        b.append("CRUN=0; for B in ");
        appendBrowserList(b, browsers);
        b.append("; do pidof \"$B\" >/dev/null 2>&1 && CRUN=1 && break; done; ");
        b.append("RB=0; ");
        for (String tid : targetGroupIds(target)) {
            b.append("[ -s /data/local/tmp/claudewilson/telem/").append(tid).append(".log ] && RB=$((RB + 1)); ");
            b.append("[ -f /data/local/tmp/claudewilson/lock/").append(tid).append(".lastip ] && RB=$((RB + 1)); ");
            b.append("[ -f /data/local/tmp/claudewilson/lock/").append(tid).append(".lock ] && RB=$((RB + 1)); ");
        }
        b.append("ABK=0; dumpsys package ").append(pkg).append(" 2>/dev/null | grep -q 'ALLOW_BACKUP' && ABK=1; ");
        b.append("BMGR=0; bmgr enabled 2>/dev/null | grep -qi 'enabled$' && BMGR=1; ");
        b.append("ACCT=$(dumpsys account 2>/dev/null | grep -c '").append(pkg).append(",'); ");
        b.append("echo \"STATS ce=$CE de=$DE ext=$EXT extf=$EXTF leg=$LEG bak=$BAK rb=$RB run=$RUN crun=$CRUN blk=$BLK abk=$ABK bmgr=$BMGR acct=$ACCT\"; ");

        if (root && !domainsCsv.isEmpty() && ShellQuote.packageName(selfPkg)) {
            b.append("NS=\"\"; command -v nsenter >/dev/null 2>&1 && NS=\"nsenter -t 1 -m --\"; ");
            b.append("APK=$(pm path ").append(selfPkg).append(" 2>/dev/null | head -n 1 | cut -d: -f2); ");
            b.append("if [ -n \"$APK\" ]; then ");
            b.append("for B in ");
            appendBrowserList(b, browsers);
            b.append("; do ");
            b.append("[ -d \"$R/data/user/0/$B\" ] || continue; ");
            b.append("HIT_B=0; ");
            b.append("for REL in ");
            appendChromiumRelDirs(b);
            b.append("; do ");
            b.append("PROF_CHK=\"$R/data/user/0/$B/$REL\"; ");
            b.append("PROF_REAL=\"/data/user/0/$B/$REL\"; ");
            b.append("[ -d \"$PROF_CHK\" ] || continue; ");
            b.append("DB_CHK=\"\"; DB_REAL=\"\"; ");
            b.append("if [ -f \"$PROF_CHK/Cookies\" ]; then DB_CHK=\"$PROF_CHK/Cookies\"; DB_REAL=\"$PROF_REAL/Cookies\"; ");
            b.append("elif [ -f \"$PROF_CHK/Network/Cookies\" ]; then DB_CHK=\"$PROF_CHK/Network/Cookies\"; DB_REAL=\"$PROF_REAL/Network/Cookies\"; fi; ");
            b.append("if [ -n \"$DB_CHK\" ] || [ -d \"$PROF_CHK/IndexedDB\" ] || [ -f \"$PROF_CHK/WebStorage/QuotaManager\" ]; then ");
            b.append("if [ \"$HIT_B\" = \"0\" ]; then echo \"BROWSER_DB $B\"; HIT_B=1; fi; ");
            b.append("[ -n \"$DB_CHK\" ] && $NS app_process -Djava.class.path=$APK /system/bin com.walter.claudewilson.Bridge cookies-scan \"$DB_REAL\" '")
                    .append(domainsCsv).append("' 2>/dev/null; ");
            b.append("$NS app_process -Djava.class.path=$APK /system/bin com.walter.claudewilson.Bridge webstorage-scan \"$PROF_REAL\" '")
                    .append(domainsCsv).append("' 2>/dev/null; ");
            b.append("fi; done; ");
            b.append("if [ -d \"$R/data/user/0/$B/files/mozilla\" ]; then ");
            b.append("for GP in \"$R/data/user/0/$B/files/mozilla/\"*; do ");
            b.append("[ -d \"$GP\" ] || continue; ");
            b.append("GPN=\"${GP##*/}\"; G_REAL=\"/data/user/0/$B/files/mozilla/$GPN\"; ");
            b.append("if [ -f \"$GP/cookies.sqlite\" ] || [ -d \"$GP/storage/default\" ]; then ");
            b.append("if [ \"$HIT_B\" = \"0\" ]; then echo \"BROWSER_DB $B\"; HIT_B=1; fi; ");
            b.append("[ -f \"$GP/cookies.sqlite\" ] && $NS app_process -Djava.class.path=$APK /system/bin com.walter.claudewilson.Bridge gecko-cookies-scan \"$G_REAL/cookies.sqlite\" '")
                    .append(domainsCsv).append("' 2>/dev/null; ");
            b.append("[ -d \"$GP/storage/default\" ] && $NS app_process -Djava.class.path=$APK /system/bin com.walter.claudewilson.Bridge gecko-storage-scan \"$G_REAL\" '")
                    .append(domainsCsv).append("' 2>/dev/null; ");
            b.append("fi; done; fi; ");
            b.append("done; fi; ");
        }
        b.append("echo DONE");

        String out = RootShell.run(b.toString(), 32768, 12000L);
        return parseSnapshot(pkg, target.displayName(), root, ssaidHooked, out);
    }

    private static Snapshot parseSnapshot(String pkg, String displayName, boolean root,
                                          boolean ssaidHooked, String out) {
        if (out == null || !out.contains("DONE")) {
            return new Snapshot(pkg, displayName, false, root, Collections.<Integer>emptyList(),
                    0L, 0L, 0L, 0, 0, 0, false, "", Collections.<CookieHit>emptyList(),
                    Collections.<CookieHit>emptyList(), 0, false, false, 0, false, false, false, ssaidHooked);
        }
        Set<Integer> userSet = new LinkedHashSet<Integer>();
        long ce = 0L, de = 0L, ext = 0L;
        int extf = 0, leg = 0, bak = 0, rb = 0, acct = 0;
        boolean run = false, crun = false, blk = false, abk = false, bmgr = false;
        boolean browserChecked = false;
        String browserPkg = "";
        List<CookieHit> cookies = new ArrayList<CookieHit>();
        List<CookieHit> webStorage = new ArrayList<CookieHit>();

        for (String rawLine : out.split("\\n")) {
            String line = rawLine.trim();
            if (line.startsWith("USER ")) {
                try {
                    userSet.add(Integer.parseInt(line.substring(5).trim()));
                } catch (NumberFormatException ignored) {
                }
            } else if (line.startsWith("STATS ")) {
                for (String tok : line.substring(6).split(" ")) {
                    int eq = tok.indexOf('=');
                    if (eq <= 0) continue;
                    String k = tok.substring(0, eq);
                    String v = tok.substring(eq + 1);
                    if ("ce".equals(k)) ce = parseLong(v);
                    else if ("de".equals(k)) de = parseLong(v);
                    else if ("ext".equals(k)) ext = parseLong(v);
                    else if ("extf".equals(k)) extf = (int) parseLong(v);
                    else if ("leg".equals(k)) leg = (int) parseLong(v);
                    else if ("bak".equals(k)) bak = (int) parseLong(v);
                    else if ("rb".equals(k)) rb = (int) parseLong(v);
                    else if ("run".equals(k)) run = "1".equals(v);
                    else if ("crun".equals(k)) crun = "1".equals(v);
                    else if ("blk".equals(k)) blk = "1".equals(v);
                    else if ("abk".equals(k)) abk = "1".equals(v);
                    else if ("bmgr".equals(k)) bmgr = "1".equals(v);
                    else if ("acct".equals(k)) acct = (int) parseLong(v);
                }
            } else if (line.startsWith("BROWSER_DB ")) {
                browserChecked = true;
                String bp = line.substring(11).trim();
                if (!bp.isEmpty()) {
                    if (browserPkg.isEmpty()) {
                        browserPkg = bp;
                    } else if (!("," + browserPkg + ",").contains("," + bp + ",")) {
                        browserPkg = browserPkg + "," + bp;
                    }
                }
            } else if (line.startsWith("COOKIE\t")) {
                String[] parts = line.split("\t", 3);
                if (parts.length == 3) {
                    cookies.add(new CookieHit(parts[1], parts[2]));
                }
            } else if (line.startsWith("WEBSTORAGE\t")) {
                String[] parts = line.split("\t", 3);
                if (parts.length == 3) {
                    webStorage.add(new CookieHit(parts[1], parts[2]));
                }
            }
        }
        return new Snapshot(pkg, displayName, true, root, new ArrayList<Integer>(userSet),
                ce, de, ext, extf, leg, bak, browserChecked, browserPkg, cookies, webStorage,
                rb, crun, run, acct, blk, abk, bmgr, ssaidHooked);
    }

    /** Full scoped cleanup script: multi-user sandbox + external + backup + netd DNS + optional domain cookies. */
    static String cleanCommand(Context context, TargetSpec target, boolean cleanBrowser) {
        String pkg = target.packageName();
        boolean root = RootShell.rootReady();
        String selfPkg = context == null ? "" : context.getApplicationContext().getPackageName();
        String domainsCsv = joinDomains(target.cookieDomains());

        StringBuilder b = new StringBuilder();
        b.append("R=/proc/1/root; [ -d \"$R/data/user\" ] || R=\"\"; ");
        b.append("for U in $(pm list users 2>/dev/null | sed -n 's/.*UserInfo{\\([0-9]*\\):.*/\\1/p'); do ");
        b.append("pm list packages --user \"$U\" 2>/dev/null | grep -q \"^package:").append(pkg).append("$\" || continue; ");
        b.append("am force-stop --user \"$U\" ").append(pkg).append(" >/dev/null 2>&1; ");
        b.append("CO=$(pm clear --user \"$U\" ").append(pkg).append(" 2>&1); RC=$?; ");
        b.append("case \"$CO\" in *Success*) ;; *) RC=1 ;; esac; ");
        b.append("echo \"CLEAR pkg=").append(pkg).append(" user=$U rc=$RC out=$(printf '%s' \"$CO\" | head -n 1 | tr ' ' '_')\"; ");
        b.append("am force-stop --user \"$U\" ").append(pkg).append(" >/dev/null 2>&1; ");
        b.append("for P in /storage/emulated/$U/Android/data/").append(pkg)
                .append(" /storage/emulated/$U/Android/obb/").append(pkg)
                .append(" /storage/emulated/$U/Android/media/").append(pkg)
                .append(" /sdcard/Android/data/").append(pkg).append("; do rm -rf \"$P\"; done; ");
        if (root) {
            b.append("rm -rf \"$R/data/user/$U/").append(pkg)
                    .append("/no_backup/\"*block_store* 2>/dev/null || true; ");
            b.append("CE=$(find \"$R/data/user/$U/").append(pkg)
                    .append("\" -mindepth 1 ! -type d 2>/dev/null | wc -l); ");
            b.append("DE=$(find \"$R/data/user_de/$U/").append(pkg)
                    .append("\" -mindepth 1 ! -type d 2>/dev/null | wc -l); ");
            b.append("echo \"KEYSTORE_CLEAR user=$U rc=$RC\"; ");
        } else {
            b.append("CE=0; DE=0; [ \"$RC\" -eq 0 ] || CE=1; ");
        }
        b.append("EX=$(find /storage/emulated/$U/Android/data/").append(pkg)
                .append(" /storage/emulated/$U/Android/obb/").append(pkg)
                .append(" /storage/emulated/$U/Android/media/").append(pkg)
                .append(" -mindepth 1 2>/dev/null | wc -l); ");
        b.append("echo \"INTERNAL user=$U ce=$CE de=$DE ext=$EX\"; ");
        b.append("done; ");

        // Remove expired TargetDataEdit backup files and active-snapshot marker for this target
        b.append("rm -rf /data/local/tmp/claudewilson/backup/").append(pkg)
                .append(' ').append(ShellQuote.quote(
                        com.walter.claudewilson.model.TargetVersionPolicy.activeSnapshotFilePath(target.id())))
                .append(" 2>/dev/null || true; ");

        // Also wipe companion vendor packages (e.g., Claude Duet alongside Claude) when installed
        for (TargetSpec comp : com.walter.claudewilson.model.TargetRegistry.companions(target)) {
            String cpkg = comp.packageName();
            if (!ShellQuote.packageName(cpkg)) continue;
            b.append("for U in $(pm list users 2>/dev/null | sed -n 's/.*UserInfo{\\([0-9]*\\):.*/\\1/p'); do ");
            b.append("pm list packages --user \"$U\" 2>/dev/null | grep -q \"^package:").append(cpkg).append("$\" || continue; ");
            b.append("am force-stop --user \"$U\" ").append(cpkg).append(" >/dev/null 2>&1; ");
            b.append("pm clear --user \"$U\" ").append(cpkg).append(" >/dev/null 2>&1 || true; ");
            b.append("am force-stop --user \"$U\" ").append(cpkg).append(" >/dev/null 2>&1; ");
            b.append("for P in /storage/emulated/$U/Android/data/").append(cpkg)
                    .append(" /storage/emulated/$U/Android/obb/").append(cpkg)
                    .append(" /storage/emulated/$U/Android/media/").append(cpkg)
                    .append(" /sdcard/Android/data/").append(cpkg).append("; do rm -rf \"$P\"; done; ");
            if (root) {
                b.append("rm -rf \"$R/data/user/$U/").append(cpkg)
                        .append("/no_backup/\"*block_store* \"$R/data/user/$U/").append(cpkg)
                        .append("/files/datastores/\"*_aibo.preferences_pb* 2>/dev/null || true; ");
                b.append("CCE=$(find \"$R/data/user/$U/").append(cpkg)
                        .append("/shared_prefs\" \"$R/data/user/$U/").append(cpkg)
                        .append("/files/datastores\" -type f 2>/dev/null | wc -l); ");
                b.append("echo \"COMPANION_CLEAN pkg=").append(cpkg).append(" user=$U rem=$CCE\"; ");
            }
            b.append("done; rm -rf /data/local/tmp/claudewilson/backup/").append(cpkg)
                    .append(' ').append(ShellQuote.quote(
                            com.walter.claudewilson.model.TargetVersionPolicy.activeSnapshotFilePath(comp.id())))
                    .append(" 2>/dev/null || true; ");
        }

        // Flush netd DNS RAM cache, stop CredentialManager One-Tap chooser, and reset rebirth
        // telemetry spools + IP guard baselines/locks for primary + companion targets.
        if (root) {
            b.append("ndc resolver flushdefaultif >/dev/null 2>&1 || true; ");
            b.append("am force-stop ").append(RootShell.CREDENTIAL_MANAGER_PKG).append(" >/dev/null 2>&1 || true; ");
            b.append("NOW_MS=$(date +%s 2>/dev/null); [ -n \"$NOW_MS\" ] && NOW_MS=\"${NOW_MS}000\" || NOW_MS=9999999999999; ");
            b.append("RB_REM=0; ");
            for (String tid : targetGroupIds(target)) {
                // Truncate telemetry spool in-place so inode/UID/SELinux context remain intact
                b.append("[ -f /data/local/tmp/claudewilson/telem/").append(tid).append(".log ] && : > /data/local/tmp/claudewilson/telem/").append(tid).append(".log; ");
                b.append("rm -f /data/local/tmp/claudewilson/lock/").append(tid).append(".lastip ")
                        .append("/data/local/tmp/claudewilson/lock/").append(tid).append(".lock ")
                        .append("/data/local/tmp/claudewilson/lock/").append(tid).append(".lockreason ")
                        .append("/data/local/tmp/claudewilson/lock/").append(tid).append(".restoregrace ")
                        .append("/data/local/tmp/claudewilson/lock/").append(tid).append(".netevent 2>/dev/null || true; ");
                b.append("mkdir -p /data/local/tmp/claudewilson/lock && printf '%s' \"$NOW_MS\" > /data/local/tmp/claudewilson/lock/")
                        .append(tid).append(".unlock && chmod 644 /data/local/tmp/claudewilson/lock/")
                        .append(tid).append(".unlock 2>/dev/null || true; ");
                b.append("[ -s /data/local/tmp/claudewilson/telem/").append(tid).append(".log ] && RB_REM=$((RB_REM + 1)); ");
                b.append("[ -f /data/local/tmp/claudewilson/lock/").append(tid).append(".lastip ] && RB_REM=$((RB_REM + 1)); ");
                b.append("[ -f /data/local/tmp/claudewilson/lock/").append(tid).append(".lock ] && RB_REM=$((RB_REM + 1)); ");
            }
            b.append("echo \"REBIRTH_STATE REBIRTH_STATE_REMAIN=$RB_REM\"; ");
        }

        // Domain-scoped multi-browser cookie + IndexedDB/WebStorage/Gecko cleanup (Chromium,
        // Samsung Internet, Opera, WebView, and Firefox/Gecko; dynamically includes default &
        // installed Custom Tabs/ACTION_VIEW browsers).
        if (cleanBrowser && root && !domainsCsv.isEmpty() && ShellQuote.packageName(selfPkg)) {
            appendBrowserCleanScript(b, context, selfPkg, domainsCsv);
        }
        b.append("echo DONE");
        return b.toString();
    }

    /**
     * Standalone surgical browser-only cleanup script scoped strictly to {@code target.cookieDomains()}.
     * Used on snapshot restore (Plan B) so switching account snapshots cannot inherit another
     * account's residual browser OAuth cookies, while leaving all non-target websites untouched.
     */
    static String browserCleanCommand(Context context, TargetSpec target) {
        if (target == null || !RootShell.rootReady()) {
            return "";
        }
        String selfPkg = context == null ? "" : context.getApplicationContext().getPackageName();
        String domainsCsv = joinDomains(target.cookieDomains());
        if (domainsCsv.isEmpty() || !ShellQuote.packageName(selfPkg)) {
            return "";
        }
        StringBuilder b = new StringBuilder();
        b.append("R=/proc/1/root; [ -d \"$R/data/user\" ] || R=\"\"; ");
        appendBrowserCleanScript(b, context, selfPkg, domainsCsv);
        b.append("echo DONE");
        return b.toString();
    }

    /** Runs surgical domain-scoped browser cleanup and returns true iff verified zero residue. */
    static boolean cleanTargetBrowsers(Context context, TargetSpec target) {
        String cmd = browserCleanCommand(context, target);
        if (cmd.isEmpty()) {
            return false;
        }
        String out = RootShell.run(cmd, 32768, 25_000L);
        return com.walter.claudewilson.model.DataCleanPolicy.verifyBrowserCleanOutput(out);
    }

    private static void appendBrowserCleanScript(StringBuilder b, Context context,
                                                 String selfPkg, String domainsCsv) {
        List<String> browsers = browserPackagesFor(context);
        b.append("NS=\"\"; command -v nsenter >/dev/null 2>&1 && NS=\"nsenter -t 1 -m --\"; ");
        b.append("APK=$(pm path ").append(selfPkg).append(" 2>/dev/null | head -n 1 | cut -d: -f2); ");
        b.append("if [ -n \"$APK\" ]; then ");
        b.append("for U in $(pm list users 2>/dev/null | sed -n 's/.*UserInfo{\\([0-9]*\\):.*/\\1/p'); do ");
        b.append("for B in ");
        appendBrowserList(b, browsers);
        b.append("; do ");
        b.append("[ -d \"$R/data/user/$U/$B\" ] || continue; ");
        b.append("STOPPED=0; ");
        b.append("for REL in ");
        appendChromiumRelDirs(b);
        b.append("; do ");
        b.append("PROF_CHK=\"$R/data/user/$U/$B/$REL\"; ");
        b.append("PROF_REAL=\"/data/user/$U/$B/$REL\"; ");
        b.append("[ -d \"$PROF_CHK\" ] || continue; ");
        b.append("DB_CHK=\"\"; DB_REAL=\"\"; ");
        b.append("if [ -f \"$PROF_CHK/Cookies\" ]; then DB_CHK=\"$PROF_CHK/Cookies\"; DB_REAL=\"$PROF_REAL/Cookies\"; ");
        b.append("elif [ -f \"$PROF_CHK/Network/Cookies\" ]; then DB_CHK=\"$PROF_CHK/Network/Cookies\"; DB_REAL=\"$PROF_REAL/Network/Cookies\"; fi; ");
        b.append("[ -n \"$DB_CHK\" ] || [ -d \"$PROF_CHK/IndexedDB\" ] || [ -f \"$PROF_CHK/WebStorage/QuotaManager\" ] || continue; ");
        b.append("if [ \"$STOPPED\" = \"0\" ]; then am force-stop --user \"$U\" \"$B\" >/dev/null 2>&1; sleep 0.25; STOPPED=1; fi; ");
        b.append("if [ -n \"$DB_CHK\" ]; then ");
        b.append("UG=$(stat -c '%u:%g' \"$DB_CHK\" 2>/dev/null); ");
        b.append("SC=$(ls -Z \"$DB_CHK\" 2>/dev/null | awk '{print $1}'); ");
        b.append("BO=$($NS app_process -Djava.class.path=$APK /system/bin com.walter.claudewilson.Bridge cookies-clean \"$DB_REAL\" '")
                .append(domainsCsv).append("' 2>&1); ");
        b.append("[ -n \"$UG\" ] && $NS sh -c 'chown \"$1\" \"$2\"* 2>/dev/null; chmod 600 \"$2\"* 2>/dev/null; [ -n \"$3\" ] && chcon \"$3\" \"$2\"* 2>/dev/null' _ \"$UG\" \"$DB_REAL\" \"$SC\"; ");
        b.append("echo \"BROWSER_CLEAN user=$U pkg=$B $(printf '%s' \"$BO\" | grep 'COOKIES_DELETED=' | head -n 1)\"; ");
        b.append("fi; ");
        b.append("QM_CHK=\"$PROF_CHK/WebStorage/QuotaManager\"; ");
        b.append("QM_REAL=\"$PROF_REAL/WebStorage/QuotaManager\"; ");
        b.append("Q_UG=$(stat -c '%u:%g' \"$QM_CHK\" 2>/dev/null); ");
        b.append("Q_SC=$(ls -Z \"$QM_CHK\" 2>/dev/null | awk '{print $1}'); ");
        b.append("WO=$($NS app_process -Djava.class.path=$APK /system/bin com.walter.claudewilson.Bridge webstorage-clean \"$PROF_REAL\" '")
                .append(domainsCsv).append("' 2>&1); ");
        b.append("[ -n \"$Q_UG\" ] && [ -f \"$QM_CHK\" ] && $NS sh -c 'chown \"$1\" \"$2\"* 2>/dev/null; chmod 600 \"$2\"* 2>/dev/null; [ -n \"$3\" ] && chcon \"$3\" \"$2\"* 2>/dev/null' _ \"$Q_UG\" \"$QM_REAL\" \"$Q_SC\"; ");
        b.append("echo \"WEBSTORAGE_CLEAN user=$U pkg=$B $(printf '%s' \"$WO\" | grep 'WEB_STORAGE_DELETED=' | head -n 1)\"; ");
        b.append("done; ");
        b.append("if [ -d \"$R/data/user/$U/$B/files/mozilla\" ]; then ");
        b.append("for GP in \"$R/data/user/$U/$B/files/mozilla/\"*; do ");
        b.append("[ -d \"$GP\" ] || continue; ");
        b.append("GPN=\"${GP##*/}\"; G_REAL=\"/data/user/$U/$B/files/mozilla/$GPN\"; ");
        b.append("[ -f \"$GP/cookies.sqlite\" ] || [ -d \"$GP/storage/default\" ] || continue; ");
        b.append("if [ \"$STOPPED\" = \"0\" ]; then am force-stop --user \"$U\" \"$B\" >/dev/null 2>&1; sleep 0.25; STOPPED=1; fi; ");
        b.append("if [ -f \"$GP/cookies.sqlite\" ]; then ");
        b.append("UG=$(stat -c '%u:%g' \"$GP/cookies.sqlite\" 2>/dev/null); ");
        b.append("SC=$(ls -Z \"$GP/cookies.sqlite\" 2>/dev/null | awk '{print $1}'); ");
        b.append("BO=$($NS app_process -Djava.class.path=$APK /system/bin com.walter.claudewilson.Bridge gecko-cookies-clean \"$G_REAL/cookies.sqlite\" '")
                .append(domainsCsv).append("' 2>&1); ");
        b.append("[ -n \"$UG\" ] && $NS sh -c 'chown \"$1\" \"$2\"* 2>/dev/null; chmod 600 \"$2\"* 2>/dev/null; [ -n \"$3\" ] && chcon \"$3\" \"$2\"* 2>/dev/null' _ \"$UG\" \"$G_REAL/cookies.sqlite\" \"$SC\"; ");
        b.append("echo \"BROWSER_CLEAN user=$U pkg=$B $(printf '%s' \"$BO\" | grep 'COOKIES_DELETED=' | head -n 1)\"; ");
        b.append("fi; ");
        b.append("if [ -d \"$GP/storage/default\" ]; then ");
        b.append("WO=$($NS app_process -Djava.class.path=$APK /system/bin com.walter.claudewilson.Bridge gecko-storage-clean \"$G_REAL\" '")
                .append(domainsCsv).append("' 2>&1); ");
        b.append("echo \"WEBSTORAGE_CLEAN user=$U pkg=$B $(printf '%s' \"$WO\" | grep 'WEB_STORAGE_DELETED=' | head -n 1)\"; ");
        b.append("fi; done; fi; ");
        b.append("done; done; fi; ");
    }

    /** Lists every user-installed location that will be wiped, so the dialog is a scan. */
    static String probe(String pkg) {
        boolean root = RootShell.rootReady();
        StringBuilder b = new StringBuilder();
        b.append("for U in $(pm list users 2>/dev/null | sed -n 's/.*UserInfo{\\([0-9]*\\):.*/\\1/p'); do ");
        b.append("pm list packages --user \"$U\" 2>/dev/null | grep -q \"^package:").append(pkg).append("$\" || continue; ");
        if (root) {
            b.append("for P in /data/user/$U/").append(pkg)
                    .append(" /data/user_de/$U/").append(pkg)
                    .append(" /storage/emulated/$U/Android/data/").append(pkg)
                    .append(" /storage/emulated/$U/Android/obb/").append(pkg)
                    .append(" /storage/emulated/$U/Android/media/").append(pkg)
                    .append("; do [ -e \"$P\" ] && echo HIT \"$P\"; done; ");
        } else {
            b.append("echo HIT \"/data/user/$U/").append(pkg).append("\"; ");
            b.append("for P in /storage/emulated/$U/Android/data/").append(pkg)
                    .append(" /storage/emulated/$U/Android/obb/").append(pkg)
                    .append(" /storage/emulated/$U/Android/media/").append(pkg)
                    .append("; do [ -e \"$P\" ] && echo HIT \"$P\"; done; ");
        }
        b.append("done; echo DONE");
        return root ? RootShell.wrapRoot(b.toString()) : b.toString();
    }

    static List<String> hits(String out) {
        List<String> list = new ArrayList<String>();
        if (out == null) return list;
        for (String line : out.split("\\n")) {
            if (line.startsWith("HIT ")) list.add(line.substring(4).trim());
        }
        return list;
    }

    /** Backwards-compatible multi-user clear command used by {@link TargetIdentityReset}. */
    static String command(String target, String browser) {
        boolean root = RootShell.rootReady();
        StringBuilder b = new StringBuilder();
        b.append("for U in $(pm list users 2>/dev/null | sed -n 's/.*UserInfo{\\([0-9]*\\):.*/\\1/p'); do ");
        b.append("pm list packages --user \"$U\" 2>/dev/null | grep -q \"^package:").append(target).append("$\" || continue; ");
        b.append("am force-stop --user \"$U\" ").append(target).append(" >/dev/null 2>&1; ");
        b.append("CO=$(pm clear --user \"$U\" ").append(target).append(" 2>&1); RC=$?; ");
        b.append("case \"$CO\" in *Success*) ;; *) RC=1 ;; esac; ");
        b.append("echo \"CLEAR pkg=").append(target).append(" user=$U rc=$RC out=$(printf '%s' \"$CO\" | head -n 1 | tr ' ' '_')\"; ");
        b.append("am force-stop --user \"$U\" ").append(target).append(" >/dev/null 2>&1; ");
        b.append("for P in /storage/emulated/$U/Android/data/").append(target)
                .append(" /storage/emulated/$U/Android/obb/").append(target)
                .append(" /storage/emulated/$U/Android/media/").append(target)
                .append(" /sdcard/Android/data/").append(target).append("; do rm -rf \"$P\"; done; ");
        if (root) {
            b.append("CE=$(find /data/user/$U/").append(target)
                    .append(" -mindepth 1 ! -type d 2>/dev/null | wc -l); ");
            b.append("DE=$(find /data/user_de/$U/").append(target)
                    .append(" -mindepth 1 ! -type d 2>/dev/null | wc -l); ");
        } else {
            b.append("CE=0; DE=0; [ \"$RC\" -eq 0 ] || CE=1; ");
        }
        b.append("EX=$(find /storage/emulated/$U/Android/data/").append(target)
                .append(" /storage/emulated/$U/Android/obb/").append(target)
                .append(" /storage/emulated/$U/Android/media/").append(target)
                .append(" -mindepth 1 2>/dev/null | wc -l); ");
        b.append("echo \"INTERNAL user=$U ce=$CE de=$DE ext=$EX\"; ");
        b.append("done; echo DONE");
        String script = b.toString();
        return root ? RootShell.wrapRoot(script) : script;
    }

    /** True only when every installed user cleared cleanly and zero browser/rebirth residue remains. */
    static boolean ok(String out) {
        return com.walter.claudewilson.model.DataCleanPolicy.verifyCleanOutput(out);
    }

    private static List<String> targetGroupIds(TargetSpec target) {
        List<String> ids = new ArrayList<String>();
        if (target != null && target.id() != null && target.id().matches("[a-z0-9_-]+")) {
            ids.add(target.id());
        }
        if (target != null) {
            for (TargetSpec comp : com.walter.claudewilson.model.TargetRegistry.companions(target)) {
                if (comp != null && comp.id() != null && comp.id().matches("[a-z0-9_-]+")
                        && !ids.contains(comp.id())) {
                    ids.add(comp.id());
                }
            }
        }
        return ids;
    }

    private static String joinDomains(List<String> domains) {
        if (domains == null || domains.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (String d : domains) {
            if (d == null || d.isEmpty()) continue;
            if (sb.length() > 0) sb.append(',');
            sb.append(d);
        }
        return sb.toString();
    }

    private static long parseLong(String s) {
        try {
            return Long.parseLong(s.trim());
        } catch (Throwable t) {
            return 0L;
        }
    }
}
