package com.walter.claudewilson;

import android.app.Activity;
import android.content.pm.PackageManager;
import android.os.Bundle;

/** Lifecycle and runtime permissions only. */
public final class MainActivity extends Activity {
    private static final int REQ_IMPORT_KEYBOX = 4109;
    private static final String[] PERMISSIONS = {
            android.Manifest.permission.READ_PHONE_STATE};
    private static final String ACTION_SERVICE_STATE = "android.intent.action.SERVICE_STATE";
    private static final String ACTION_SIM_STATE_CHANGED = "android.intent.action.SIM_STATE_CHANGED";
    private Dashboard dashboard;
    private RootShell.Subscription rootSubscription;
    private android.content.BroadcastReceiver radio;
    private android.content.BroadcastReceiver bodyguardReceiver;
    private android.os.FileObserver lockDirObserver;
    private android.net.ConnectivityManager.NetworkCallback networkCallback;
    private final android.os.Handler refreshHandler =
            new android.os.Handler(android.os.Looper.getMainLooper());
    private boolean firstResume = true;
    private final Runnable delayedTargetRefresh = () -> {
        if (dashboard != null) {
            dashboard.syncBodyguardOnResume();
            dashboard.startScan(true);
        }
    };
    private final Runnable debouncedBodyguardSync = () -> {
        if (dashboard != null) {
            dashboard.syncBodyguardOnResume();
        }
    };

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        installCrashLog();
        dashboard = new Dashboard(this);
        dashboard.show();
        watchRadio();
        watchBodyguardPush();
        watchNetworks();
        rootSubscription = RootShell.observe(
                granted -> ScreenUpdates.post(screen -> screen.onRootPermission(granted)),
                // Whole screen, not just the region card: the root state is exactly what a
                // root-manager grant or revocation invalidates.
                () -> ScreenUpdates.post(Dashboard::refresh));
        if (missingPermissions()) requestPermissions(PERMISSIONS, 7);
        else dashboard.rescan();
    }

    /**
     * Keeps the visited-network row alive across radio events.
     *
     * <p>{@code gsm.operator.*} mirrors the modem: airplane mode off, a re-registration or a SIM
     * change rewrites it with the real PLMN. Listening here means the persona trio is put back
     * without the user having to tap the region again.
     */
    private void watchRadio() {
        radio = new android.content.BroadcastReceiver() {
            @Override public void onReceive(android.content.Context context,
                                            android.content.Intent intent) {
                if (intent == null) {
                    return;
                }
                String action = intent.getAction();
                if (!android.content.Intent.ACTION_AIRPLANE_MODE_CHANGED.equals(action)
                        && !ACTION_SERVICE_STATE.equals(action)
                        && !android.telephony.SubscriptionManager
                                .ACTION_DEFAULT_SUBSCRIPTION_CHANGED.equals(action)
                        && !ACTION_SIM_STATE_CHANGED.equals(action)) {
                    return;
                }
                boolean force = android.telephony.SubscriptionManager
                        .ACTION_DEFAULT_SUBSCRIPTION_CHANGED.equals(action)
                        || ACTION_SIM_STATE_CHANGED.equals(action);
                ScreenUpdates.post(screen -> screen.radioChanged(force));
            }
        };
        android.content.IntentFilter filter = new android.content.IntentFilter();
        filter.addAction(android.content.Intent.ACTION_AIRPLANE_MODE_CHANGED);
        filter.addAction(ACTION_SERVICE_STATE);
        filter.addAction(android.telephony.SubscriptionManager.ACTION_DEFAULT_SUBSCRIPTION_CHANGED);
        filter.addAction(ACTION_SIM_STATE_CHANGED);
        // Protected broadcasts from PHONE_UID (1001) are dropped on Android 13 when registered
        // with RECEIVER_NOT_EXPORTED; RECEIVER_EXPORTED + strict action whitelist in onReceive
        // preserves delivery across Android 13-17 while ignoring unexpected actions.
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            registerReceiver(radio, filter, android.content.Context.RECEIVER_EXPORTED);
        } else {
            registerReceiver(radio, filter);
        }
    }

    /**
     * Listens for live Bodyguard state pushes from {@link IpGuardDaemon} (directed root broadcast)
     * plus kernel inotify writes under {@link com.walter.claudewilson.model.IpGuardPolicy#LOCK_DIR}
     * so Lock Banner and incident history repaint immediately without manual pull-to-refresh.
     */
    private void watchBodyguardPush() {
        bodyguardReceiver = new android.content.BroadcastReceiver() {
            @Override public void onReceive(android.content.Context context,
                                            android.content.Intent intent) {
                if (intent == null
                        || !IpGuardDaemon.ACTION_BODYGUARD_CHANGED.equals(intent.getAction())) {
                    return;
                }
                refreshHandler.removeCallbacks(debouncedBodyguardSync);
                refreshHandler.post(debouncedBodyguardSync);
            }
        };
        android.content.IntentFilter bgFilter =
                new android.content.IntentFilter(IpGuardDaemon.ACTION_BODYGUARD_CHANGED);
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            registerReceiver(bodyguardReceiver, bgFilter, android.content.Context.RECEIVER_EXPORTED);
        } else {
            registerReceiver(bodyguardReceiver, bgFilter);
        }
        try {
            java.io.File lockDir = new java.io.File(
                    com.walter.claudewilson.model.IpGuardPolicy.LOCK_DIR);
            if (lockDir.isDirectory()) {
                int mask = android.os.FileObserver.CLOSE_WRITE
                        | android.os.FileObserver.MOVED_TO
                        | android.os.FileObserver.DELETE;
                lockDirObserver = new android.os.FileObserver(lockDir, mask) {
                    @Override public void onEvent(int event, String path) {
                        if (path == null) {
                            return;
                        }
                        if (path.endsWith(".lock") || path.endsWith(".unlock")
                                || path.endsWith(".netevent")) {
                            refreshHandler.removeCallbacks(debouncedBodyguardSync);
                            refreshHandler.postDelayed(debouncedBodyguardSync, 100L);
                        }
                    }
                };
                lockDirObserver.startWatching();
            }
        } catch (Throwable ignored) {
        }
    }

    /** Re-enforces persistent IPv6 suppression across Wi-Fi / cellular / VPN / ethernet changes. */
    private void watchNetworks() {
        try {
            android.net.ConnectivityManager cm = (android.net.ConnectivityManager)
                    getSystemService(android.content.Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                return;
            }
            android.net.NetworkRequest req = new android.net.NetworkRequest.Builder().build();
            networkCallback = new android.net.ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(android.net.Network network) {
                    ScreenUpdates.post(Dashboard::networkChanged);
                }

                @Override public void onLinkPropertiesChanged(android.net.Network network,
                                                              android.net.LinkProperties lp) {
                    ScreenUpdates.post(Dashboard::networkChanged);
                }

                @Override public void onLost(android.net.Network network) {
                    ScreenUpdates.post(Dashboard::networkChanged);
                }
            };
            cm.registerNetworkCallback(req, networkCallback);
        } catch (Throwable ignored) {
        }
    }

    /**
     * Leaves a stack trace in {@code files/last-crash.txt}. The platform crash buffer is not
     * reliable on every OEM build (a crash here produced no logcat entry at all), so the app keeps
     * its own record; it is overwritten on every crash and never leaves the private dir.
     */
    private void installCrashLog() {
        final Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((thread, error) -> {
            try {
                java.io.PrintWriter out = new java.io.PrintWriter(
                        new java.io.FileWriter(new java.io.File(getFilesDir(), "last-crash.txt"),
                                false));
                out.println(new java.util.Date() + " thread=" + thread.getName());
                error.printStackTrace(out);
                out.close();
            } catch (Throwable ignored) {
                // A failing crash logger must not mask the original crash.
            }
            if (previous != null) {
                previous.uncaughtException(thread, error);
            }
        });
    }

    private boolean missingPermissions() {
        for (String permission : PERMISSIONS)
            if (checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED)
                return true;
        return false;
    }

    @Override protected void onResume() {
        super.onResume();
        // The active data subscription can change while the app is backgrounded; bring the
        // visited-network row back immediately instead of waiting for the next service state.
        if (dashboard != null) dashboard.radioChanged(true);
        if (firstResume) {
            firstResume = false;
            return;
        }
        // Returning from the target: read its self-check now and once more after the module's
        // 2.5s self-check window. This is what turns target.* from last-launch values into the
        // current process view without a manual pull.
        refreshHandler.removeCallbacks(delayedTargetRefresh);
        dashboard.syncBodyguardOnResume();
        dashboard.startScan(true);
        refreshHandler.postDelayed(delayedTargetRefresh, 3200L);
    }

    @Override protected void onPause() {
        refreshHandler.removeCallbacks(delayedTargetRefresh);
        super.onPause();
    }

    @Override public void onConfigurationChanged(android.content.res.Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        if (dashboard != null) {
            dashboard.onConfigurationChanged();
        }
    }

    void launchKeyboxPicker() {
        try {
            android.content.Intent intent = new android.content.Intent(
                    android.content.Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(android.content.Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            intent.putExtra(android.content.Intent.EXTRA_MIME_TYPES,
                    new String[] {"text/xml", "application/xml", "text/plain", "*/*"});
            startActivityForResult(intent, REQ_IMPORT_KEYBOX);
        } catch (Throwable t) {
            android.widget.Toast.makeText(this,
                    Lang.t("无法打开系统文件选择器", "Cannot open document picker"),
                    android.widget.Toast.LENGTH_SHORT).show();
        }
    }

    @Override protected void onActivityResult(int req, int resultCode,
                                              android.content.Intent data) {
        super.onActivityResult(req, resultCode, data);
        if (req == REQ_IMPORT_KEYBOX && resultCode == RESULT_OK
                && data != null && data.getData() != null && dashboard != null) {
            dashboard.onKeyboxFilePicked(data.getData());
        }
    }

    @Override public void onRequestPermissionsResult(int req, String[] perms, int[] grants) {
        dashboard.rescan();
    }

    @Override public void dump(String prefix, java.io.FileDescriptor fd,
                               java.io.PrintWriter writer, String[] args) {
        boolean cwUi = false;
        if (args != null) {
            for (String a : args) {
                if ("cw-ui".equals(a)) {
                    cwUi = true;
                    break;
                }
            }
        }
        if (cwUi && writer != null) {
            writer.println("CW_UI_BEGIN target=" + Targets.current().id());
            java.util.List<android.view.View> roots = new java.util.ArrayList<android.view.View>();
            try {
                Class<?> wmg = Class.forName("android.view.WindowManagerGlobal");
                Object inst = wmg.getMethod("getInstance").invoke(null);
                java.lang.reflect.Field f = wmg.getDeclaredField("mViews");
                f.setAccessible(true);
                Object views = f.get(inst);
                if (views instanceof java.util.List) {
                    for (Object o : (java.util.List<?>) views) {
                        if (o instanceof android.view.View) {
                            roots.add((android.view.View) o);
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
            if (roots.isEmpty() && getWindow() != null && getWindow().getDecorView() != null) {
                roots.add(getWindow().getDecorView());
            }
            for (int i = 0; i < roots.size(); i++) {
                dumpUiView(writer, roots.get(i), i);
            }
            writer.println("CW_UI_END");
            return;
        }
        super.dump(prefix, fd, writer, args);
    }

    private static void dumpUiView(java.io.PrintWriter w, android.view.View v, int winIdx) {
        if (v == null || v.getVisibility() != android.view.View.VISIBLE) {
            return;
        }
        if (v instanceof android.widget.TextView) {
            CharSequence cs = ((android.widget.TextView) v).getText();
            if (cs != null) {
                String t = cs.toString().replace('\n', ' ').replace('\r', ' ').trim();
                if (!t.isEmpty()) {
                    int[] loc = new int[2];
                    v.getLocationOnScreen(loc);
                    int x1 = loc[0];
                    int y1 = loc[1];
                    int x2 = x1 + v.getWidth();
                    int y2 = y1 + v.getHeight();
                    if (x2 > x1 && y2 > y1) {
                        w.println("CW_UI_NODE\t" + winIdx + "\t[" + x1 + "," + y1 + "]["
                                + x2 + "," + y2 + "]\t" + v.isClickable() + "\t" + t);
                    }
                }
            }
        }
        if (v instanceof android.view.ViewGroup) {
            android.view.ViewGroup vg = (android.view.ViewGroup) v;
            for (int i = 0; i < vg.getChildCount(); i++) {
                dumpUiView(w, vg.getChildAt(i), winIdx);
            }
        }
    }

    @Override protected void onDestroy() {
        if (networkCallback != null) {
            try {
                android.net.ConnectivityManager cm = (android.net.ConnectivityManager)
                        getSystemService(android.content.Context.CONNECTIVITY_SERVICE);
                if (cm != null) cm.unregisterNetworkCallback(networkCallback);
            } catch (Throwable ignored) {}
            networkCallback = null;
        }
        if (radio != null) {
            try { unregisterReceiver(radio); } catch (Throwable ignored) {}
            radio = null;
        }
        if (bodyguardReceiver != null) {
            try { unregisterReceiver(bodyguardReceiver); } catch (Throwable ignored) {}
            bodyguardReceiver = null;
        }
        if (lockDirObserver != null) {
            try { lockDirObserver.stopWatching(); } catch (Throwable ignored) {}
            lockDirObserver = null;
        }
        refreshHandler.removeCallbacks(debouncedBodyguardSync);
        if (rootSubscription != null) rootSubscription.close();
        if (dashboard != null) dashboard.close();
        super.onDestroy();
    }
}
