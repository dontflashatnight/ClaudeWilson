package com.walter.claudewilson;

/**
 * Stable app_process entry point. All commands run with the spawning shell/root
 * uid, outside the app process. Keep this class name and the CLI protocol stable.
 */
public final class Bridge {
    private Bridge() {}

    public static void main(String[] args) {
        int rc = 0;
        try {
            if (args == null || args.length == 0) {
                System.out.println("usage: Bridge <net|hw|cc|ccclear|ccget|subname|brand|simop|methods>");
                rc = 1;
            } else if ("net".equals(args[0])) {
                ShellNetworkProbe.netProbe(args.length > 1 ? args[1] : "");
            } else if ("egress".equals(args[0])) {
                ShellNetworkProbe.egressQuick(args.length > 1 ? args[1] : "");
            } else if ("guard".equals(args[0])) {
                IpGuardDaemon.runMain();
            } else if ("hw".equals(args[0])) {
                String[] t = Regions.hwTag();
                System.out.println("PRODUCT=" + android.os.Build.PRODUCT
                        + " DEVICE=" + android.os.Build.DEVICE
                        + " MODEL=" + android.os.Build.MODEL
                        + " BRAND=" + android.os.Build.BRAND
                        + " FINGERPRINT=" + android.os.Build.FINGERPRINT);
                System.out.println("hwTag=" + t[0] + " iso=" + t[1]);
            } else if ("exitinfo".equals(args[0])) {
                dumpExitInfo(args.length > 1 ? args[1] : "", args.length > 2 ? args[2] : "0");
            } else if ("cookies-scan".equals(args[0])) {
                cookiesOp(false, args.length > 1 ? args[1] : "", args.length > 2 ? args[2] : "");
            } else if ("cookies-clean".equals(args[0])) {
                cookiesOp(true, args.length > 1 ? args[1] : "", args.length > 2 ? args[2] : "");
            } else if ("webstorage-scan".equals(args[0])) {
                webStorageOp(false, args.length > 1 ? args[1] : "", args.length > 2 ? args[2] : "");
            } else if ("webstorage-clean".equals(args[0])) {
                webStorageOp(true, args.length > 1 ? args[1] : "", args.length > 2 ? args[2] : "");
            } else if ("gecko-cookies-scan".equals(args[0])) {
                geckoCookiesOp(false, args.length > 1 ? args[1] : "", args.length > 2 ? args[2] : "");
            } else if ("gecko-cookies-clean".equals(args[0])) {
                geckoCookiesOp(true, args.length > 1 ? args[1] : "", args.length > 2 ? args[2] : "");
            } else if ("gecko-storage-scan".equals(args[0])) {
                geckoStorageOp(false, args.length > 1 ? args[1] : "", args.length > 2 ? args[2] : "");
            } else if ("gecko-storage-clean".equals(args[0])) {
                geckoStorageOp(true, args.length > 1 ? args[1] : "", args.length > 2 ? args[2] : "");
            } else if ("teesim-merge".equals(args[0])) {
                teesimMerge(args);
            } else if ("cancel-notif".equals(args[0])) {
                cancelShellNotif(args.length > 1 ? args[1] : "");
            } else {
                // carrier_config is bound lazily inside CarrierCommands only when
                // cc / ccclear / ccget needs it, so net, hw, and subname work on
                // Wi-Fi-only devices and ROMs that restrict carrier_config.
                CarrierCommands.run(args);
            }
        } catch (Throwable t) {
            t.printStackTrace();
            rc = 1;
        }
        // Returning from main is not enough: probes pull in connectivity/okhttp
        // internals that leave a non-daemon worker behind, and DestroyJavaVM then
        // waits on it forever. halt the VM so the shell always sees the exit.
        System.exit(rc);
    }

    /** Internal fast egress probe entry for {@link IpGuardDaemon} (keeps ShellNetworkProbe owned by Bridge). */
    static void configureDaemonProbeNetworking() {
        ShellNetworkProbe.disablePersistentConnections();
    }

    static void resetProbeNetworkState() {
        ShellNetworkProbe.resetNetworkState();
    }

    static String[] probeEgressFast() {
        return probeEgressFast("");
    }

    static String[] probeEgressFast(String targetId) {
        return ShellNetworkProbe.egressQuickRace(4000L, targetId);
    }

    /**
     * Reads Android 11+ ApplicationExitInfo processStateSummary bytes directly from
     * IActivityManager (outside target directories, zero file residue).
     */
    private static void dumpExitInfo(String pkg, String userArg) throws Exception {
        if (pkg == null || pkg.isEmpty()) {
            return;
        }
        int userId = 0;
        try {
            userId = Integer.parseInt(userArg);
        } catch (NumberFormatException ignored) {
        }
        Object am = android.app.ActivityManager.class.getMethod("getService").invoke(null);
        if (am == null) {
            return;
        }
        java.lang.reflect.Method query = am.getClass().getMethod(
                "getHistoricalProcessExitReasons",
                String.class, int.class, int.class, int.class);
        Object slice = query.invoke(am, pkg, 0, 16, userId);
        if (slice == null) {
            return;
        }
        Object listObj = slice.getClass().getMethod("getList").invoke(slice);
        if (!(listObj instanceof java.util.List)) {
            return;
        }
        java.util.List<?> list = (java.util.List<?>) listObj;
        for (Object item : list) {
            if (!(item instanceof android.app.ApplicationExitInfo)) {
                continue;
            }
            android.app.ApplicationExitInfo info = (android.app.ApplicationExitInfo) item;
            byte[] state = info.getProcessStateSummary();
            if (state == null || state.length == 0) {
                continue;
            }
            String utf8 = new String(state, java.nio.charset.StandardCharsets.UTF_8)
                    .replace('\n', ' ').replace('\r', ' ');
            if (utf8.startsWith("CWBG1|")) {
                System.out.println(info.getTimestamp() + "\t" + utf8);
            }
        }
    }

    /**
     * Cancels a shell-posted notification ({@code cmd notification post}, pkg {@code com.android.shell},
     * id {@code 2020}) by tag. Must be invoked as shell (uid 2000) so NotificationManagerService accepts it.
     */
    private static void cancelShellNotif(String tag) {
        if (tag == null || tag.trim().isEmpty()) {
            return;
        }
        try {
            Class<?> sm = Class.forName("android.os.ServiceManager");
            android.os.IBinder binder = (android.os.IBinder) sm.getMethod("getService", String.class)
                    .invoke(null, "notification");
            if (binder == null) {
                return;
            }
            Class<?> stub = Class.forName("android.app.INotificationManager$Stub");
            Object nm = stub.getMethod("asInterface", android.os.IBinder.class).invoke(null, binder);
            if (nm == null) {
                return;
            }
            try {
                nm.getClass().getMethod("cancelNotificationWithTag",
                        String.class, String.class, String.class, int.class, int.class)
                        .invoke(nm, "com.android.shell", "com.android.shell", tag.trim(), 2020, 0);
            } catch (NoSuchMethodException e) {
                nm.getClass().getMethod("cancelNotificationWithTag",
                        String.class, String.class, int.class, int.class)
                        .invoke(nm, "com.android.shell", tag.trim(), 2020, 0);
            }
        } catch (Throwable ignored) {
        }
    }

    /**
     * Domain-scoped inspection or deletion against a Chromium Cookies SQLite database.
     * Never reads or prints cookie values; only host_key and cookie name are inspected.
     */
    private static void cookiesOp(boolean delete, String dbPath, String domainsCsv) {
        if (dbPath == null || dbPath.isEmpty() || domainsCsv == null || domainsCsv.isEmpty()) {
            return;
        }
        java.io.File f = new java.io.File(dbPath);
        if (!f.isFile() || !f.canRead()) {
            return;
        }
        java.util.List<String> domains =
                com.walter.claudewilson.model.DataCleanPolicy.parseDomainsCsv(domainsCsv);
        if (domains.isEmpty()) {
            return;
        }
        android.database.sqlite.SQLiteDatabase db = null;
        try {
            int flags = (delete ? android.database.sqlite.SQLiteDatabase.OPEN_READWRITE
                    : android.database.sqlite.SQLiteDatabase.OPEN_READONLY)
                    | android.database.sqlite.SQLiteDatabase.NO_LOCALIZED_COLLATORS;
            db = openDatabaseWithRetry(dbPath, flags, 3);
            boolean hasTopFrameKey = hasTableColumn(db, "cookies", "top_frame_site_key");
            String sql = hasTopFrameKey
                    ? "SELECT rowid, host_key, name, top_frame_site_key FROM cookies ORDER BY host_key, name"
                    : "SELECT rowid, host_key, name, '' FROM cookies ORDER BY host_key, name";
            java.util.List<String> matchedRowIds = new java.util.ArrayList<String>();
            int total = 0;
            android.database.Cursor c = db.rawQuery(sql, null);
            try {
                while (c.moveToNext()) {
                    long rowId = c.getLong(0);
                    String host = c.getString(1);
                    String name = c.getString(2);
                    String topFrame = c.getString(3);
                    if (host == null || name == null) {
                        continue;
                    }
                    boolean hit = com.walter.claudewilson.model.DataCleanPolicy.hostMatchesAny(host, domains)
                            || (hasTopFrameKey && topFrame != null && !topFrame.isEmpty()
                            && com.walter.claudewilson.model.DataCleanPolicy.matchesStorageKey(topFrame, domains));
                    if (!hit) {
                        continue;
                    }
                    total++;
                    if (!delete) {
                        System.out.println("COOKIE\t" + host.replace('\t', ' ')
                                + "\t" + name.replace('\t', ' '));
                    } else {
                        matchedRowIds.add(String.valueOf(rowId));
                    }
                }
            } finally {
                c.close();
            }
            if (!delete) {
                System.out.println("COOKIES_TOTAL=" + total);
            } else {
                int deleted = 0;
                if (!matchedRowIds.isEmpty()) {
                    db.beginTransaction();
                    try {
                        for (String rid : matchedRowIds) {
                            deleted += db.delete("cookies", "rowid = ?", new String[]{rid});
                        }
                        db.setTransactionSuccessful();
                    } finally {
                        db.endTransaction();
                    }
                }
                int remain = 0;
                android.database.Cursor vc = db.rawQuery(sql, null);
                try {
                    while (vc.moveToNext()) {
                        String host = vc.getString(1);
                        String topFrame = vc.getString(3);
                        boolean hit = com.walter.claudewilson.model.DataCleanPolicy.hostMatchesAny(host, domains)
                                || (hasTopFrameKey && topFrame != null && !topFrame.isEmpty()
                                && com.walter.claudewilson.model.DataCleanPolicy.matchesStorageKey(topFrame, domains));
                        if (hit) {
                            remain++;
                        }
                    }
                } finally {
                    vc.close();
                }
                System.out.println("COOKIES_DELETED=" + deleted + " COOKIES_REMAIN=" + remain);
            }
        } catch (Throwable err) {
            if (delete) {
                System.out.println("COOKIES_DELETED=0 COOKIES_REMAIN=1 ERR=" + err.getClass().getSimpleName());
            }
        } finally {
            if (db != null) {
                try {
                    db.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /** Opens a SQLite DB with busy_timeout and bounded retry for post-force-stop WAL lock drain. */
    private static android.database.sqlite.SQLiteDatabase openDatabaseWithRetry(
            String dbPath, int flags, int maxAttempts) throws Exception {
        Exception lastErr = null;
        int attempts = Math.max(1, maxAttempts);
        for (int i = 0; i < attempts; i++) {
            try {
                android.database.sqlite.SQLiteDatabase db =
                        android.database.sqlite.SQLiteDatabase.openDatabase(dbPath, null, flags);
                try {
                    android.database.Cursor pr = db.rawQuery("PRAGMA busy_timeout = 2000", null);
                    if (pr != null) pr.close();
                } catch (Throwable ignored) {
                }
                return db;
            } catch (Exception e) {
                lastErr = e;
                if (i + 1 < attempts) {
                    try {
                        Thread.sleep(200L);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        throw e;
                    }
                }
            }
        }
        throw lastErr != null ? lastErr : new java.io.IOException("openDatabase failed: " + dbPath);
    }

    private static boolean hasTableColumn(android.database.sqlite.SQLiteDatabase db,
                                          String table, String column) {
        android.database.Cursor c = null;
        try {
            c = db.rawQuery("PRAGMA table_info(" + table + ")", null);
            while (c.moveToNext()) {
                if (column.equalsIgnoreCase(c.getString(1))) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (c != null) {
                try {
                    c.close();
                } catch (Throwable ignored) {
                }
            }
        }
        return false;
    }

    /**
     * Domain-scoped scan or delete against Firefox/Gecko {@code cookies.sqlite}
     * ({@code moz_cookies} table), matching both direct {@code host} and Total Cookie Protection
     * {@code originAttributes} {@code partitionKey=(https,<domain>)}.
     */
    private static void geckoCookiesOp(boolean delete, String dbPath, String domainsCsv) {
        if (dbPath == null || dbPath.isEmpty() || domainsCsv == null || domainsCsv.isEmpty()) {
            return;
        }
        java.io.File f = new java.io.File(dbPath);
        if (!f.isFile() || !f.canRead()) {
            return;
        }
        java.util.List<String> domains =
                com.walter.claudewilson.model.DataCleanPolicy.parseDomainsCsv(domainsCsv);
        if (domains.isEmpty()) {
            return;
        }
        android.database.sqlite.SQLiteDatabase db = null;
        try {
            int flags = (delete ? android.database.sqlite.SQLiteDatabase.OPEN_READWRITE
                    : android.database.sqlite.SQLiteDatabase.OPEN_READONLY)
                    | android.database.sqlite.SQLiteDatabase.NO_LOCALIZED_COLLATORS;
            db = openDatabaseWithRetry(dbPath, flags, 3);
            boolean hasOa = hasTableColumn(db, "moz_cookies", "originAttributes");
            String sql = hasOa
                    ? "SELECT id, host, name, originAttributes FROM moz_cookies ORDER BY host, name"
                    : "SELECT id, host, name, '' FROM moz_cookies ORDER BY host, name";
            java.util.List<String> matchedIds = new java.util.ArrayList<String>();
            int total = 0;
            android.database.Cursor c = db.rawQuery(sql, null);
            try {
                while (c.moveToNext()) {
                    long id = c.getLong(0);
                    String host = c.getString(1);
                    String name = c.getString(2);
                    String oa = c.getString(3);
                    if (host == null || name == null) {
                        continue;
                    }
                    if (!com.walter.claudewilson.model.DataCleanPolicy.matchesGeckoCookieRow(host, oa, domains)) {
                        continue;
                    }
                    total++;
                    if (!delete) {
                        System.out.println("COOKIE\t" + host.replace('\t', ' ')
                                + "\t" + name.replace('\t', ' '));
                    } else {
                        matchedIds.add(String.valueOf(id));
                    }
                }
            } finally {
                c.close();
            }
            if (!delete) {
                System.out.println("COOKIES_TOTAL=" + total);
            } else {
                int deleted = 0;
                if (!matchedIds.isEmpty()) {
                    db.beginTransaction();
                    try {
                        for (String mid : matchedIds) {
                            deleted += db.delete("moz_cookies", "id = ?", new String[]{mid});
                        }
                        db.setTransactionSuccessful();
                    } finally {
                        db.endTransaction();
                    }
                }
                int remain = 0;
                android.database.Cursor vc = db.rawQuery(sql, null);
                try {
                    while (vc.moveToNext()) {
                        String host = vc.getString(1);
                        String oa = vc.getString(3);
                        if (com.walter.claudewilson.model.DataCleanPolicy.matchesGeckoCookieRow(host, oa, domains)) {
                            remain++;
                        }
                    }
                } finally {
                    vc.close();
                }
                System.out.println("COOKIES_DELETED=" + deleted + " COOKIES_REMAIN=" + remain);
            }
        } catch (Throwable err) {
            if (delete) {
                System.out.println("COOKIES_DELETED=0 COOKIES_REMAIN=1 ERR=" + err.getClass().getSimpleName());
            }
        } finally {
            if (db != null) {
                try {
                    db.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /**
     * Domain-scoped scan or delete against Firefox/Gecko {@code storage/default/*} origin
     * directories (covers IndexedDB, LocalStorage/LSNG, and Cache API including partitioned keys).
     */
    private static void geckoStorageOp(boolean delete, String profileDirPath, String domainsCsv) {
        if (profileDirPath == null || profileDirPath.isEmpty()
                || domainsCsv == null || domainsCsv.isEmpty()) {
            return;
        }
        java.util.List<String> domains =
                com.walter.claudewilson.model.DataCleanPolicy.parseDomainsCsv(domainsCsv);
        if (domains.isEmpty()) {
            return;
        }
        java.io.File defaultDir = new java.io.File(new java.io.File(profileDirPath, "storage"), "default");
        java.io.File[] entries = defaultDir.isDirectory() ? defaultDir.listFiles() : null;
        int matched = 0;
        int deleted = 0;
        int remain = 0;
        if (entries != null) {
            for (java.io.File entry : entries) {
                if (entry == null) continue;
                String name = entry.getName();
                if (!com.walter.claudewilson.model.DataCleanPolicy.matchesGeckoStorageDir(name, domains)) {
                    continue;
                }
                matched++;
                if (!delete) {
                    System.out.println("WEBSTORAGE\tGeckoStorage\t" + name.replace('\t', ' '));
                } else {
                    deleteRecursively(entry);
                    if (entry.exists()) {
                        remain++;
                    } else {
                        deleted++;
                    }
                }
            }
        }
        if (!delete) {
            System.out.println("WEB_STORAGE_TOTAL=" + matched);
        } else {
            System.out.println("WEB_STORAGE_DELETED=" + deleted + " WEB_STORAGE_REMAIN=" + remain);
        }
    }

    /**
     * Domain-scoped inspection or deletion against Chromium {@code IndexedDB} origin directories
     * and {@code WebStorage/QuotaManager} storage buckets inside {@code app_chrome/Default}.
     * Non-matching websites are never touched.
     */
    private static void webStorageOp(boolean delete, String profileDirPath, String domainsCsv) {
        if (profileDirPath == null || profileDirPath.isEmpty()
                || domainsCsv == null || domainsCsv.isEmpty()) {
            return;
        }
        java.util.List<String> domains =
                com.walter.claudewilson.model.DataCleanPolicy.parseDomainsCsv(domainsCsv);
        if (domains.isEmpty()) {
            return;
        }
        java.io.File profileDir = new java.io.File(profileDirPath);
        if (!profileDir.isDirectory()) {
            return;
        }
        int matched = 0;
        int deleted = 0;
        int remain = 0;

        // 1. Domain-scoped IndexedDB origin directories (https_<domain>_0.indexeddb.{leveldb,blob})
        java.io.File idbDir = new java.io.File(profileDir, "IndexedDB");
        java.io.File[] idbEntries = idbDir.isDirectory() ? idbDir.listFiles() : null;
        if (idbEntries != null) {
            for (java.io.File entry : idbEntries) {
                if (entry == null) continue;
                String name = entry.getName();
                if (!com.walter.claudewilson.model.DataCleanPolicy.matchesIndexedDbDir(name, domains)) {
                    continue;
                }
                matched++;
                if (!delete) {
                    System.out.println("WEBSTORAGE\tIndexedDB\t" + name.replace('\t', ' '));
                } else {
                    deleteRecursively(entry);
                    if (entry.exists()) {
                        remain++;
                    } else {
                        deleted++;
                    }
                }
            }
        }

        // 2. Domain-scoped Chromium WebStorage buckets (QuotaManager SQLite + WebStorage/<bucket_id>)
        java.io.File wsDir = new java.io.File(profileDir, "WebStorage");
        java.io.File qmFile = new java.io.File(wsDir, "QuotaManager");
        if (qmFile.isFile() && qmFile.canRead()) {
            android.database.sqlite.SQLiteDatabase db = null;
            try {
                int flags = (delete ? android.database.sqlite.SQLiteDatabase.OPEN_READWRITE
                        : android.database.sqlite.SQLiteDatabase.OPEN_READONLY)
                        | android.database.sqlite.SQLiteDatabase.NO_LOCALIZED_COLLATORS;
                db = openDatabaseWithRetry(qmFile.getAbsolutePath(), flags, 3);
                java.util.List<String> matchedIds = new java.util.ArrayList<String>();
                java.util.List<String> matchedKeys = new java.util.ArrayList<String>();
                android.database.Cursor c = db.rawQuery("SELECT id, storage_key FROM buckets", null);
                try {
                    while (c.moveToNext()) {
                        String id = c.getString(0);
                        String sk = c.getString(1);
                        if (id != null && sk != null
                                && com.walter.claudewilson.model.DataCleanPolicy.matchesStorageKey(sk, domains)) {
                            matchedIds.add(id);
                            matchedKeys.add(sk);
                        }
                    }
                } finally {
                    c.close();
                }
                matched += matchedIds.size();
                if (!delete) {
                    for (int i = 0; i < matchedIds.size(); i++) {
                        System.out.println("WEBSTORAGE\tWebStorage\t"
                                + matchedKeys.get(i).replace('\t', ' '));
                    }
                } else if (!matchedIds.isEmpty()) {
                    db.beginTransaction();
                    try {
                        for (String id : matchedIds) {
                            db.delete("buckets", "id = ?", new String[]{id});
                        }
                        db.setTransactionSuccessful();
                    } finally {
                        db.endTransaction();
                    }
                    for (String id : matchedIds) {
                        if (id.matches("\\d+")) {
                            java.io.File bDir = new java.io.File(wsDir, id);
                            if (bDir.exists()) {
                                deleteRecursively(bDir);
                            }
                            if (bDir.exists()) {
                                remain++;
                            } else {
                                deleted++;
                            }
                        } else {
                            deleted++;
                        }
                    }
                    // Verify zero remaining matching rows in QuotaManager buckets table
                    android.database.Cursor vc = db.rawQuery("SELECT storage_key FROM buckets", null);
                    try {
                        while (vc.moveToNext()) {
                            String sk = vc.getString(0);
                            if (sk != null
                                    && com.walter.claudewilson.model.DataCleanPolicy.matchesStorageKey(sk, domains)) {
                                remain++;
                            }
                        }
                    } finally {
                        vc.close();
                    }
                }
            } catch (Throwable ignored) {
            } finally {
                if (db != null) {
                    try {
                        db.close();
                    } catch (Throwable ignored) {
                    }
                }
            }
        }

        if (!delete) {
            System.out.println("WEB_STORAGE_TOTAL=" + matched);
        } else {
            System.out.println("WEB_STORAGE_DELETED=" + deleted + " WEB_STORAGE_REMAIN=" + remain);
        }
    }

    private static void teesimMerge(String[] args) throws Exception {
        if (args.length < 10) {
            return;
        }
        java.io.File cfgFile = new java.io.File(args[1]);
        String existing = "";
        if (cfgFile.isFile() && cfgFile.canRead()) {
            byte[] raw = new byte[(int) Math.min(cfgFile.length(), 262144L)];
            java.io.FileInputStream fis = new java.io.FileInputStream(cfgFile);
            try {
                int off = 0;
                while (off < raw.length) {
                    int n = fis.read(raw, off, raw.length - off);
                    if (n <= 0) break;
                    off += n;
                }
                existing = new String(raw, 0, off, java.nio.charset.StandardCharsets.UTF_8);
            } finally {
                fis.close();
            }
        }
        java.util.List<String> apps = new java.util.ArrayList<String>();
        for (String p : args[9].split(",")) {
            String t = p == null ? "" : p.trim();
            if (!t.isEmpty()) apps.add(t);
        }
        String merged = com.walter.claudewilson.model.TrickyStorePolicy.mergeTeesimConfigJson(
                existing, args[2], args[3], args[4], args[5], args[6], args[7], args[8], apps);
        java.io.File tmp = new java.io.File(cfgFile.getAbsolutePath() + ".cwtmp");
        java.io.FileOutputStream fos = new java.io.FileOutputStream(tmp);
        try {
            fos.write(merged.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            fos.flush();
        } finally {
            fos.close();
        }
        tmp.setReadable(true, true);
        tmp.setWritable(true, true);
        if (!tmp.renameTo(cfgFile)) {
            java.io.FileOutputStream fos2 = new java.io.FileOutputStream(cfgFile);
            try {
                fos2.write(merged.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                fos2.flush();
            } finally {
                fos2.close();
            }
            tmp.delete();
        }
        System.out.println("TEESIM_MERGE=ok");
    }

    private static void deleteRecursively(java.io.File target) {
        if (target == null || !target.exists()) return;
        if (target.isDirectory()) {
            java.io.File[] children = target.listFiles();
            if (children != null) {
                for (java.io.File c : children) {
                    deleteRecursively(c);
                }
            }
        }
        target.delete();
    }
}
