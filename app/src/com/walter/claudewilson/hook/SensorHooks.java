package com.walter.claudewilson.hook;

import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Map;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * Replaces sensor values in the target process. VirtualRegion only captured sensors for route
 * recording; this port keeps the same environment concept and rewrites the values handed to the
 * target's listener, so accelerometer/gyro/magnetometer/light/pressure stay consistent with a
 * device resting on a desk.
 */
final class SensorHooks {
    static volatile String status = "not-run";
    static final java.util.concurrent.atomic.AtomicInteger events =
            new java.util.concurrent.atomic.AtomicInteger();

    private static final Map<Object, Object> PROXIES =
            Collections.synchronizedMap(new IdentityHashMap<Object, Object>());
    private static final com.walter.claudewilson.model.CryptoSignalNoise NOISE =
            com.walter.claudewilson.model.CryptoSignalNoise.ephemeral();

    private SensorHooks() {
    }

    static void install(ClassLoader loader, HookConfig config) {
        if (!config.sensorsEnabled) {
            status = "off";
            return;
        }
        try {
            Class<?> manager = XposedHelpers.findClass("android.hardware.SensorManager", loader);
            final Class<?> listenerClass = XposedHelpers.findClass(
                    "android.hardware.SensorEventListener", loader);
            final Class<?> listener2Class = XposedHelpers.findClassIfExists(
                    "android.hardware.SensorEventListener2", loader);
            XposedBridge.hookAllMethods(manager, "registerListener", new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam param) {
                    SensorEventListener listener = null;
                    for (Object arg : param.args) {
                        if (arg instanceof SensorEventListener) {
                            listener = (SensorEventListener) arg;
                            break;
                        }
                    }
                    if (listener == null) {
                        return;
                    }
                    Object proxy;
                    synchronized (PROXIES) {
                        proxy = PROXIES.get(listener);
                        if (proxy == null) {
                            proxy = proxy(listener, listenerClass, listener2Class, config);
                            PROXIES.put(listener, proxy);
                        }
                    }
                    for (int i = 0; i < param.args.length; i++) {
                        if (param.args[i] == listener) {
                            param.args[i] = proxy;
                        }
                    }
                }
            });
            XposedBridge.hookAllMethods(manager, "unregisterListener", new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam param) {
                    // 1-arg unregisterListener(listener) detaches all sensors; 2-arg
                    // unregisterListener(listener, sensor) keeps the shared proxy alive for remaining sensors.
                    boolean unregisterAll = param.args != null && param.args.length == 1;
                    for (int i = 0; i < param.args.length; i++) {
                        Object orig = param.args[i];
                        if (!(orig instanceof SensorEventListener)) continue;
                        Object proxy;
                        synchronized (PROXIES) {
                            proxy = unregisterAll ? PROXIES.remove(orig) : PROXIES.get(orig);
                        }
                        if (proxy != null) {
                            param.args[i] = proxy;
                        }
                    }
                }
            });
            hookSensorListIdentity(manager, config);
            status = "ok";
            if (HookEntry.debugLog) {
                XposedBridge.log("ClaudeWilsonHook sensors status=ok");
            }
        } catch (Throwable t) {
            status = "error:" + t.getClass().getSimpleName();
            XposedBridge.log("ClaudeWilsonHook sensors: " + t);
        }
    }

    private static void hookSensorListIdentity(Class<?> manager, final HookConfig config) {
        if (config == null || !HookContext.isModelSpoofed(config)) {
            return;
        }
        final com.walter.claudewilson.model.PersonaSynth.SensorHardwareProfile profile =
                com.walter.claudewilson.model.PersonaSynth.sensorProfileForModel(
                        config.build.get("BRAND"),
                        config.build.get("MODEL"),
                        config.build.get("SOC_MODEL"));
        if (profile == null) {
            return;
        }
        try {
            XposedBridge.hookAllMethods(Sensor.class, "getVendor", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam param) {
                    if (param.thisObject instanceof Sensor && profile.vendor != null
                            && !profile.vendor.isEmpty()) {
                        param.setResult(profile.vendor);
                    }
                }
            });
            XposedBridge.hookAllMethods(Sensor.class, "getName", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam param) {
                    if (!(param.thisObject instanceof Sensor)) return;
                    String newName = mappedSensorName(((Sensor) param.thisObject).getType(), profile);
                    if (newName != null) {
                        param.setResult(newName);
                    }
                }
            });
        } catch (Throwable t) {
            XposedBridge.log("ClaudeWilsonHook sensorIdentity: " + t);
        }
    }

    private static String mappedSensorName(
            int type, com.walter.claudewilson.model.PersonaSynth.SensorHardwareProfile p) {
        switch (type) {
            case Sensor.TYPE_ACCELEROMETER:
            case Sensor.TYPE_ACCELEROMETER_UNCALIBRATED:
                return p.accelName;
            case Sensor.TYPE_GYROSCOPE:
            case Sensor.TYPE_GYROSCOPE_UNCALIBRATED:
                return p.gyroName;
            case Sensor.TYPE_MAGNETIC_FIELD:
            case Sensor.TYPE_MAGNETIC_FIELD_UNCALIBRATED:
                return p.magName;
            case Sensor.TYPE_LIGHT:
                return p.lightName;
            case Sensor.TYPE_PROXIMITY:
                return p.proxName;
            case Sensor.TYPE_PRESSURE:
                return p.pressureName;
            case Sensor.TYPE_GRAVITY:
                return p.gravityName;
            case Sensor.TYPE_ROTATION_VECTOR:
            case Sensor.TYPE_GAME_ROTATION_VECTOR:
                return p.rotVecName;
            default:
                return null;
        }
    }

    private static Object proxy(SensorEventListener listener, Class<?> listenerClass,
            Class<?> listener2Class, HookConfig config) {
        Class<?>[] ifaces = (listener2Class != null && listener2Class.isInstance(listener))
                ? new Class<?>[]{listener2Class}
                : new Class<?>[]{listenerClass};
        return Proxy.newProxyInstance(
                listenerClass.getClassLoader() == null
                        ? SensorHooks.class.getClassLoader() : listenerClass.getClassLoader(),
                ifaces,
                new Handler(listener, config));
    }

    private static final class Handler implements InvocationHandler {
        private final SensorEventListener delegate;
        private final HookConfig config;

        Handler(SensorEventListener delegate, HookConfig config) {
            this.delegate = delegate;
            this.config = config;
        }

        @Override public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            if ("onSensorChanged".equals(method.getName()) && args != null && args.length > 0
                    && args[0] instanceof SensorEvent) {
                SensorEvent event = (SensorEvent) args[0];
                if (event.sensor != null && event.values != null && event.values.length > 0) {
                    int written = NOISE.synthesizeSensorValues(
                            event.sensor.getType(),
                            config.sensorAccel, config.sensorGyro, config.sensorMag,
                            config.sensorLight, config.sensorPressure, config.sensorProximity,
                            event.timestamp, event.values);
                    if (written > 0) {
                        events.incrementAndGet();
                    }
                }
            }
            try {
                return method.invoke(delegate, args);
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw e.getCause();
            }
        }
    }
}
