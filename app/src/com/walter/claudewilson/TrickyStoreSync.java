package com.walter.claudewilson;

import com.walter.claudewilson.model.ShellQuote;
import com.walter.claudewilson.model.TargetRegistry;
import com.walter.claudewilson.model.TargetSpec;
import com.walter.claudewilson.model.TrickyStorePolicy;

import java.util.ArrayList;
import java.util.List;

/**
 * Offline root-shell bridge for community Keystore2 attestation modules ({@code TrickyStore} /
 * {@code TEESimulator}) and companion RKP auto-renewal modules ({@code RKP-Mfr-Auto-Match} /
 * {@code rkp-mini}).
 *
 * <p>Strictly zero network access: never downloads or ships {@code keybox.xml}. Only when
 * {@code /data/adb/tricky_store} already exists on the device does it back up the user's original
 * {@code spoof_build_vars} / {@code target.txt} once, atomically sync the spoofed device's 5
 * attestation-ID fields ({@code BRAND}, {@code MANUFACTURER}, {@code DEVICE}, {@code PRODUCT},
 * {@code MODEL}) plus {@code FINGERPRINT}/{@code SECURITY_PATCH}, and ensure leaf-generation
 * ({@code !}) entries for {@code com.anthropic.claude} and {@code com.google.android.gms}.
 * Reverting to the native device restores the exact pre-sync backup with zero residue.
 */
final class TrickyStoreSync {
    static final String BACKUP_DIR = "/data/local/tmp/claudewilson/tricky_backup";
    static final String KEYBOX_BACKUP_DIR = "/data/adb/claudewilson/keybox_backup";

    private TrickyStoreSync() {}

    /** Builds the atomic root script to sync spoof_build_vars &amp; target.txt for a spoofed model. */
    static String syncScript(String[] dv, List<String> extraPackages) {
        return syncScript(dv, Targets.current(), extraPackages);
    }

    /**
     * Active-target scoped sync script:
     * <ul>
     *   <li>Aligns {@code RELEASE}/{@code FINGERPRINT}/{@code osVersion} to host Android release
     *       to prevent SDK inversion;</li>
     *   <li>Scopes {@code target.txt} and TEESimulator {@code apps} to the active target space
     *       (primary + companions + GMS + Play Store) instead of polluting unrelated spaces;</li>
     *   <li>Non-destructively merges {@code /data/adb/teesim/config.json} via {@code Bridge teesim-merge}
     *       so user custom profiles, serials, and non-target apps are preserved.</li>
     * </ul>
     */
    static String syncScript(String[] dv, TargetSpec activeTarget, List<String> extraPackages) {
        if (dv == null || dv.length < 14) {
            return "echo TRICKY_SYNC=invalid";
        }
        String manufacturer = cleanVal(dv[1]);
        String brand = cleanVal(dv[2]);
        String model = cleanVal(dv[3]);
        String device = cleanVal(dv[4]);
        String product = cleanVal(dv[5]);
        String hostRelease = "";
        try {
            hostRelease = android.os.Build.VERSION.RELEASE;
        } catch (Throwable ignored) {
        }
        String release = TrickyStorePolicy.resolveAttestationRelease(cleanVal(dv[11]), hostRelease);
        String fingerprint = TrickyStorePolicy.alignFingerprintRelease(cleanVal(dv[8]), release);
        String buildId = cleanVal(dv[9]);
        String incremental = cleanVal(dv[10]);
        String patch = cleanVal(dv[13]);

        List<String> pkgs = TrickyStorePolicy.activeAttestationPackages(activeTarget, extraPackages);

        StringBuilder s = new StringBuilder();
        s.append("SYNCED=''; BK='").append(BACKUP_DIR).append("'; ");
        s.append("if [ -d /data/adb/tricky_store ]; then TD=/data/adb/tricky_store; mkdir -p \"$BK\"; ");
        s.append("if [ ! -f \"$BK/saved.flag\" ]; then ");
        s.append("if [ -f \"$TD/spoof_build_vars\" ]; then cp -p \"$TD/spoof_build_vars\" \"$BK/spoof_build_vars.orig\"; ");
        s.append("else echo 1 > \"$BK/spoof_build_vars.none\"; fi; ");
        s.append("if [ -f \"$TD/target.txt\" ]; then cp -p \"$TD/target.txt\" \"$BK/target.txt.orig\"; ");
        s.append("else echo 1 > \"$BK/target.txt.none\"; fi; ");
        s.append("if [ -f \"$TD/security_patch.txt\" ]; then cp -p \"$TD/security_patch.txt\" \"$BK/security_patch.txt.orig\"; ");
        s.append("else echo 1 > \"$BK/security_patch.txt.none\"; fi; ");
        s.append("printf '%s\\n' \"$TD\" > \"$BK/dir.txt\"; ");
        s.append("echo 1 > \"$BK/saved.flag\"; ");
        s.append("fi; ");

        // Atomic write spoof_build_vars
        s.append("cat > \"$TD/spoof_build_vars.cwtmp\" <<'CW_TRICKY_EOF'\n");
        if (!manufacturer.isEmpty()) s.append("MANUFACTURER=").append(manufacturer).append('\n');
        if (!model.isEmpty()) s.append("MODEL=").append(model).append('\n');
        if (!fingerprint.isEmpty()) s.append("FINGERPRINT=").append(fingerprint).append('\n');
        if (!brand.isEmpty()) s.append("BRAND=").append(brand).append('\n');
        if (!product.isEmpty()) s.append("PRODUCT=").append(product).append('\n');
        if (!device.isEmpty()) s.append("DEVICE=").append(device).append('\n');
        if (!release.isEmpty()) s.append("RELEASE=").append(release).append('\n');
        if (!buildId.isEmpty()) s.append("ID=").append(buildId).append('\n');
        if (!incremental.isEmpty()) s.append("INCREMENTAL=").append(incremental).append('\n');
        if (!patch.isEmpty()) s.append("SECURITY_PATCH=").append(patch).append('\n');
        s.append("TYPE=user\nTAGS=release-keys\n");
        s.append("CW_TRICKY_EOF\n");
        s.append("chmod 600 \"$TD/spoof_build_vars.cwtmp\" && mv \"$TD/spoof_build_vars.cwtmp\" \"$TD/spoof_build_vars\"; ");
        if (!patch.isEmpty()) {
            s.append("printf 'all=%s\\n' ").append(ShellQuote.quote(patch))
                    .append(" > \"$TD/security_patch.txt.cwtmp\" && chmod 644 \"$TD/security_patch.txt.cwtmp\" && mv \"$TD/security_patch.txt.cwtmp\" \"$TD/security_patch.txt\"; ");
        }

        // Ensure leaf-generate (!) lines in target.txt for the active target group without dropping
        // user custom packages, while removing inactive registered targets to prevent cross-target bleed.
        s.append("TF=\"$TD/target.txt\"; ");
        s.append("if [ -f \"$TF\" ]; then tr -d '\\r' < \"$TF\" > \"$TF.cwtmp\"; else : > \"$TF.cwtmp\"; fi; ");
        for (TargetSpec allSpec : TargetRegistry.all()) {
            String regPkg = allSpec.packageName();
            if (!pkgs.contains(regPkg) && ShellQuote.packageName(regPkg)) {
                s.append("awk -v p='").append(regPkg)
                        .append("' '{gsub(/\\r/,\"\"); s=$0; sub(/[!? \\t].*$/,\"\",s); if (s != p) print $0}' \"$TF.cwtmp\" > \"$TF.cwtmp2\" || true; ");
                s.append("mv \"$TF.cwtmp2\" \"$TF.cwtmp\"; ");
            }
        }
        for (String pkg : pkgs) {
            s.append("awk -v p='").append(pkg)
                    .append("' '{gsub(/\\r/,\"\"); s=$0; sub(/[!? \\t].*$/,\"\",s); if (s != p) print $0}' \"$TF.cwtmp\" > \"$TF.cwtmp2\" || true; ");
            s.append("mv \"$TF.cwtmp2\" \"$TF.cwtmp\"; ");
            s.append("printf '%s!\\n' '").append(pkg).append("' >> \"$TF.cwtmp\"; ");
        }
        s.append("chmod 600 \"$TF.cwtmp\" && mv \"$TF.cwtmp\" \"$TF\"; ");
        s.append("SYNCED=\"${SYNCED}tricky_store,\"; fi; ");

        // JingMatrix TEESimulator v4.0+ JSON schema (/data/adb/teesim/config.json):
        // non-destructive merge via Bridge teesim-merge preserving user profiles, serials & extra apps.
        s.append("if [ -d /data/adb/teesim ]; then mkdir -p \"$BK\"; ");
        s.append("if [ ! -f \"$BK/teesim.saved\" ]; then ");
        s.append("if [ -f /data/adb/teesim/config.json ]; then cp -p /data/adb/teesim/config.json \"$BK/teesim_config.json.orig\"; ");
        s.append("else echo 1 > \"$BK/teesim_config.json.none\"; fi; ");
        s.append("echo 1 > \"$BK/teesim.saved\"; ");
        s.append("fi; ");
        String patchVal = patch.isEmpty() ? "today" : patch;
        StringBuilder appsCsv = new StringBuilder();
        for (int i = 0; i < pkgs.size(); i++) {
            if (i > 0) appsCsv.append(',');
            appsCsv.append(pkgs.get(i));
        }
        String fallbackJson = TrickyStorePolicy.mergeTeesimConfigJson(
                "", brand, device, product, manufacturer, model, patchVal, release, pkgs);
        s.append("APK=$(pm path com.walter.claudewilson 2>/dev/null | head -n 1 | cut -d: -f2); ");
        s.append("MERGED=0; ");
        s.append("if [ -n \"$APK\" ] && app_process -Djava.class.path=\"$APK\" /system/bin com.walter.claudewilson.Bridge teesim-merge ")
                .append("/data/adb/teesim/config.json ")
                .append(ShellQuote.quote(brand)).append(' ')
                .append(ShellQuote.quote(device)).append(' ')
                .append(ShellQuote.quote(product)).append(' ')
                .append(ShellQuote.quote(manufacturer)).append(' ')
                .append(ShellQuote.quote(model)).append(' ')
                .append(ShellQuote.quote(patchVal)).append(' ')
                .append(ShellQuote.quote(release)).append(' ')
                .append(ShellQuote.quote(appsCsv.toString()))
                .append(" 2>/dev/null | grep -q 'TEESIM_MERGE=ok'; then MERGED=1; fi; ");
        s.append("if [ \"$MERGED\" != \"1\" ]; then ");
        s.append("cat > /data/adb/teesim/config.json.cwtmp <<'CW_TEESIM_EOF'\n");
        s.append(fallbackJson);
        s.append("CW_TEESIM_EOF\n");
        s.append("chmod 600 /data/adb/teesim/config.json.cwtmp && mv /data/adb/teesim/config.json.cwtmp /data/adb/teesim/config.json; ");
        s.append("fi; ");
        s.append("chmod 600 /data/adb/teesim/config.json 2>/dev/null || true; ");
        s.append("SYNCED=\"${SYNCED}teesim,\"; fi; ");
        s.append("if [ -z \"$SYNCED\" ]; then echo TRICKY_SYNC=absent; else echo \"TRICKY_SYNC=ok targets=$SYNCED model=")
                .append(model).append("\"; fi");
        return s.toString();
    }

    /** Restores original TrickyStore &amp; TEESimulator configs backed up prior to model spoofing. */
    static String restoreScript() {
        StringBuilder s = new StringBuilder();
        s.append("BK='").append(BACKUP_DIR).append("'; ");
        s.append("if [ ! -f \"$BK/saved.flag\" ] && [ ! -f \"$BK/teesim.saved\" ]; then echo TRICKY_RESTORE=none; exit 0; fi; ");
        s.append("if [ -f \"$BK/saved.flag\" ]; then ");
        s.append("TD=$(cat \"$BK/dir.txt\" 2>/dev/null); ");
        s.append("[ -n \"$TD\" ] && [ -d \"$TD\" ] || TD=/data/adb/tricky_store; ");
        s.append("if [ -d \"$TD\" ]; then ");
        s.append("if [ -f \"$BK/spoof_build_vars.orig\" ]; then cp -p \"$BK/spoof_build_vars.orig\" \"$TD/spoof_build_vars\"; ");
        s.append("elif [ -f \"$BK/spoof_build_vars.none\" ]; then rm -f \"$TD/spoof_build_vars\"; fi; ");
        s.append("if [ -f \"$BK/target.txt.orig\" ]; then cp -p \"$BK/target.txt.orig\" \"$TD/target.txt\"; ");
        s.append("elif [ -f \"$BK/target.txt.none\" ]; then rm -f \"$TD/target.txt\"; fi; ");
        s.append("if [ -f \"$BK/security_patch.txt.orig\" ]; then cp -p \"$BK/security_patch.txt.orig\" \"$TD/security_patch.txt\"; ");
        s.append("elif [ -f \"$BK/security_patch.txt.none\" ]; then rm -f \"$TD/security_patch.txt\"; fi; ");
        s.append("fi; fi; ");
        s.append("if [ -f \"$BK/teesim.saved\" ] && [ -d /data/adb/teesim ]; then ");
        s.append("if [ -f \"$BK/teesim_config.json.orig\" ]; then cp -p \"$BK/teesim_config.json.orig\" /data/adb/teesim/config.json; ");
        s.append("elif [ -f \"$BK/teesim_config.json.none\" ]; then rm -f /data/adb/teesim/config.json; fi; ");
        s.append("fi; ");
        s.append("rm -rf \"$BK\"; ");
        s.append("echo \"TRICKY_RESTORE=ok\"");
        return s.toString();
    }

    /**
     * Builds the atomic root script to deploy a locally validated {@code keybox.xml} from
     * {@code stagingPath} into every installed Keystore2 attestation module directory
     * ({@code /data/adb/teesim}, {@code /data/adb/tricky_store}, {@code /data/adb/omk}).
     * Always deletes {@code stagingPath} so private keys never linger in temp storage.
     */
    static String importKeyboxScript(String stagingPath) {
        if (stagingPath == null || stagingPath.trim().isEmpty()) {
            return "echo KEYBOX_IMPORT=invalid_path";
        }
        String qSrc = ShellQuote.quote(stagingPath.trim());
        StringBuilder s = new StringBuilder();
        s.append("SRC=").append(qSrc).append("; KB_BK='").append(KEYBOX_BACKUP_DIR).append("'; ");
        s.append("if [ ! -s \"$SRC\" ]; then rm -f \"$SRC\"; echo KEYBOX_IMPORT=missing_src; exit 0; fi; ");
        s.append("TARGETS=''; ");
        s.append("for D in /data/adb/teesim /data/adb/tricky_store /data/adb/omk; do ");
        s.append("if [ -d \"$D\" ]; then ");
        s.append("NAME=$(basename \"$D\"); mkdir -p \"$KB_BK\" && chmod 700 \"$KB_BK\" 2>/dev/null || true; ");
        s.append("if [ -f \"$D/keybox.xml\" ]; then ");
        s.append("[ -f \"$KB_BK/${NAME}_keybox.xml.orig\" ] || (cp -p \"$D/keybox.xml\" \"$KB_BK/${NAME}_keybox.xml.orig\" && chmod 600 \"$KB_BK/${NAME}_keybox.xml.orig\") 2>/dev/null || true; ");
        s.append("(cp -p \"$D/keybox.xml\" \"$KB_BK/${NAME}_keybox.xml.prev\" && chmod 600 \"$KB_BK/${NAME}_keybox.xml.prev\") 2>/dev/null || true; fi; ");
        s.append("cp \"$SRC\" \"$D/keybox.xml.cwtmp\" && chmod 600 \"$D/keybox.xml.cwtmp\" && mv \"$D/keybox.xml.cwtmp\" \"$D/keybox.xml\"; ");
        s.append("if [ -f \"$D/real_keybox.xml\" ]; then ");
        s.append("[ -f \"$KB_BK/${NAME}_real_keybox.xml.orig\" ] || (cp -p \"$D/real_keybox.xml\" \"$KB_BK/${NAME}_real_keybox.xml.orig\" && chmod 600 \"$KB_BK/${NAME}_real_keybox.xml.orig\") 2>/dev/null || true; ");
        s.append("(cp -p \"$D/real_keybox.xml\" \"$KB_BK/${NAME}_real_keybox.xml.prev\" && chmod 600 \"$KB_BK/${NAME}_real_keybox.xml.prev\") 2>/dev/null || true; ");
        s.append("cp \"$SRC\" \"$D/real_keybox.xml.cwtmp\" && chmod 600 \"$D/real_keybox.xml.cwtmp\" && mv \"$D/real_keybox.xml.cwtmp\" \"$D/real_keybox.xml\"; fi; ");
        s.append("TARGETS=\"${TARGETS}${NAME},\"; ");
        s.append("fi; done; ");
        s.append("rm -f \"$SRC\"; ");
        s.append("if [ -z \"$TARGETS\" ]; then echo KEYBOX_IMPORT=no_module; ");
        s.append("else echo \"KEYBOX_IMPORT=ok targets=$TARGETS\"; fi");
        return s.toString();
    }

    static String importKeyboxFromXml(android.content.Context ctx, String xmlContent) {
        if (ctx == null || xmlContent == null || xmlContent.trim().isEmpty()) {
            return "KEYBOX_IMPORT=invalid_src";
        }
        if (!RootShell.rootReady()) {
            return "KEYBOX_IMPORT=no_root";
        }
        java.io.File stage = new java.io.File(ctx.getCacheDir(), "cw_kb_import.tmp");
        try {
            java.io.FileOutputStream fos = new java.io.FileOutputStream(stage);
            try {
                fos.write(xmlContent.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                fos.flush();
            } finally {
                fos.close();
            }
            stage.setReadable(true, true);
            stage.setWritable(true, true);
            String out = RootShell.runCapture(importKeyboxScript(stage.getAbsolutePath()));
            return out == null ? "" : out.trim();
        } catch (Throwable t) {
            return "KEYBOX_IMPORT=err:" + t.getClass().getSimpleName();
        } finally {
            try { stage.delete(); } catch (Throwable ignored) {}
        }
    }

    static void syncSync(final String[] dv) {
        if (dv == null || !RootShell.rootReady()) return;
        final List<String> extras = new ArrayList<String>();
        TargetSpec cur = Targets.current();
        if (cur != null && cur.hooksEnabled()) {
            extras.add(cur.packageName());
        }
        try {
            RootShell.runCapture(syncScript(dv, extras));
        } catch (Throwable ignored) {
        }
    }

    static void syncAsync(final String[] dv) {
        syncAsync(dv, null);
    }

    static void syncAsync(final String[] dv, final Runnable onDone) {
        if (dv == null || !RootShell.rootReady()) return;
        new Thread(() -> {
            syncSync(dv);
            if (onDone != null) {
                try { onDone.run(); } catch (Throwable ignored) {}
            }
        }, "tricky-sync").start();
    }

    static void restoreAsync() {
        restoreAsync(null);
    }

    static void restoreAsync(final Runnable onDone) {
        if (!RootShell.rootReady()) return;
        new Thread(() -> {
            try {
                RootShell.runCapture(restoreScript());
            } catch (Throwable ignored) {
            }
            if (onDone != null) {
                try { onDone.run(); } catch (Throwable ignored) {}
            }
        }, "tricky-restore").start();
    }

    private static String cleanVal(String v) {
        if (v == null) return "";
        return v.replace('\r', ' ').replace('\n', ' ').trim();
    }

    private static String jsonEscape(String v) {
        if (v == null) return "";
        return v.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
