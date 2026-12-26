package com.walter.claudewilson.model;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Cryptographically non-invertible, forward-secure dynamic signal generator for runtime sensor,
 * Wi-Fi, BLE, and GPS micro-variations.
 *
 * <p>Security properties:
 * <ul>
 *   <li><b>Non-invertible PRF</b>: Smooth low-frequency drift points are derived from keyed
 *       SHA-256 ({@code SHA-256(key32 || 0x00 || domain || 0x00 || tick_be64 || channel_be32)})
 *       rather than invertible LCG or SplitMix64 arithmetic.</li>
 *   <li><b>Session-ephemeral CSPRNG key</b>: Production instances draw a 256-bit key from OS
 *       {@link SecureRandom} ({@code /dev/urandom} / {@code getrandom}) that is never written to
 *       disk and never derived from account salts, preventing cross-session linking or seed
 *       recovery from observed streams.</li>
 *   <li><b>Forward secrecy (ratcheting)</b>: High-frequency MEMS/RF stream state ratchets its
 *       256-bit key every 64 SHA-256 blocks via one-way rekeying so later memory inspection
 *       cannot rewind past samples.</li>
 * </ul>
 *
 * <p>Strictly pure Java: zero {@code android.*} imports and ASCII-only strings.
 */
public final class CryptoSignalNoise {
    private static final int KEY_BYTES = 32;
    private static final int REKEY_INTERVAL_BLOCKS = 64;

    // Standard Android Sensor.TYPE_* numeric constants (kept pure-Java without android.* imports).
    public static final int TYPE_ACCELEROMETER = 1;
    public static final int TYPE_MAGNETIC_FIELD = 2;
    public static final int TYPE_GYROSCOPE = 4;
    public static final int TYPE_LIGHT = 5;
    public static final int TYPE_PRESSURE = 6;
    public static final int TYPE_PROXIMITY = 8;
    public static final int TYPE_GRAVITY = 9;
    public static final int TYPE_LINEAR_ACCELERATION = 10;
    public static final int TYPE_ROTATION_VECTOR = 11;
    public static final int TYPE_RELATIVE_HUMIDITY = 12;
    public static final int TYPE_AMBIENT_TEMPERATURE = 13;
    public static final int TYPE_MAGNETIC_FIELD_UNCALIBRATED = 14;
    public static final int TYPE_GAME_ROTATION_VECTOR = 15;
    public static final int TYPE_GYROSCOPE_UNCALIBRATED = 16;
    public static final int TYPE_ACCELEROMETER_UNCALIBRATED = 35;

    private static final int[] SPEED_2G = new int[]{72, 86, 130, 144};
    private static final int[] SPEED_5G = new int[]{433, 585, 650, 780, 866};
    private static final int[] SPEED_6G = new int[]{1200, 1441, 1729, 2161, 2401};

    private static final byte[] TAG_BLOCK = new byte[]{'b', 'l', 'k', 0};
    private static final byte[] TAG_REKEY = new byte[]{'r', 'k', 'y', 0};
    private static final ThreadLocal<MessageDigest> SHA256_LOCAL = new ThreadLocal<MessageDigest>() {
        @Override protected MessageDigest initialValue() {
            try {
                return MessageDigest.getInstance("SHA-256");
            } catch (Exception e) {
                throw new IllegalStateException("SHA-256 unavailable", e);
            }
        }
    };

    private final byte[] prfKey;
    private final Object streamLock = new Object();
    private byte[] streamKey;
    private long streamCounter;
    private byte[] blockBuf;
    private int blockOffset = KEY_BYTES;

    private CryptoSignalNoise(byte[] key32) {
        this.prfKey = normalizeKey(key32);
        this.streamKey = deriveKey("cw-stream-init-v1", this.prfKey, 0L);
    }

    /** Creates an instance backed by a fresh 256-bit OS CSPRNG key held only in RAM. */
    public static CryptoSignalNoise ephemeral() {
        return new CryptoSignalNoise(randomKey32());
    }

    /** Creates an instance from a caller-supplied key (for deterministic host tests). */
    public static CryptoSignalNoise fromKey(byte[] key) {
        return new CryptoSignalNoise(key);
    }

    /** Generates a fresh 32-byte (256-bit) cryptographically random key. */
    public static byte[] randomKey32() {
        byte[] k = new byte[KEY_BYTES];
        new SecureRandom().nextBytes(k);
        return k;
    }

    /** Derives a one-way 256-bit domain key from an optional seed and optional ephemeral key. */
    public static byte[] deriveKey(String domain, byte[] baseKey, long seed) {
        MessageDigest md = sha256();
        md.update(domain.getBytes(StandardCharsets.UTF_8));
        md.update((byte) 0);
        if (baseKey != null && baseKey.length > 0) {
            md.update(baseKey);
        }
        md.update((byte) 0);
        putLong(md, seed);
        return md.digest();
    }

    /**
     * One-way keyed SHA-256 PRF mapping {@code (key32, domain, tick, channel)} into {@code [-1, 1)}.
     */
    public static double keyedUnit(byte[] key32, String domain, long tick, int channel) {
        MessageDigest md = sha256();
        md.update(key32);
        md.update((byte) 0);
        md.update(domain.getBytes(StandardCharsets.UTF_8));
        md.update((byte) 0);
        putLong(md, tick);
        putInt(md, channel);
        byte[] d = md.digest();
        long bits = 0L;
        for (int i = 0; i < 8; i++) {
            bits = (bits << 8) | (d[i] & 0xFFL);
        }
        double unit01 = (bits >>> 11) * 0x1.0p-53d;
        return unit01 * 2.0d - 1.0d;
    }

    /**
     * Smooth cubic-Hermite interpolated value in {@code [-1, 1)} built strictly over one-way
     * keyed SHA-256 control points.
     */
    public static double smoothUnit(byte[] key32, String domain,
                                    long timeNanos, long periodNanos, int channel) {
        long p = Math.max(1L, periodNanos);
        long t = Math.max(0L, timeNanos);
        long block = t / p;
        double phase = (double) (t % p) / (double) p;
        double smooth = phase * phase * (3.0d - 2.0d * phase);
        double v0 = keyedUnit(key32, domain, block, channel);
        double v1 = keyedUnit(key32, domain, block + 1L, channel);
        return v0 + (v1 - v0) * smooth;
    }

    /** Forward-secure CSPRNG uniform signed float in {@code [-1.0f, 1.0f)}. */
    public float nextUniformSigned() {
        int raw = nextUint32();
        float unit01 = (raw >>> 8) * 0x1.0p-24f;
        return unit01 * 2.0f - 1.0f;
    }

    /**
     * Bell-shaped (Irwin-Hall 4-sample) bounded near-Gaussian noise in {@code [-1.0f, 1.0f]}
     * with mean 0 and {@code sigma ~= 0.289}. Avoids uniform box kurtosis and unbounded outliers.
     */
    public float nextGaussianApprox() {
        float sum = nextUniformSigned() + nextUniformSigned()
                + nextUniformSigned() + nextUniformSigned();
        return sum * 0.25f;
    }

    /** Explicitly ratchets the streaming key forward (one-way forward secrecy). */
    public void rekey() {
        synchronized (streamLock) {
            ratchetLocked();
        }
    }

    private int nextUint32() {
        synchronized (streamLock) {
            if (blockBuf == null || blockOffset + 4 > blockBuf.length) {
                if (streamCounter > 0L && (streamCounter % REKEY_INTERVAL_BLOCKS) == 0L) {
                    ratchetLocked();
                }
                MessageDigest md = sha256();
                md.update(streamKey);
                md.update(TAG_BLOCK);
                putLong(md, streamCounter++);
                blockBuf = md.digest();
                blockOffset = 0;
            }
            int v = ((blockBuf[blockOffset] & 0xFF) << 24)
                    | ((blockBuf[blockOffset + 1] & 0xFF) << 16)
                    | ((blockBuf[blockOffset + 2] & 0xFF) << 8)
                    | (blockBuf[blockOffset + 3] & 0xFF);
            blockOffset += 4;
            return v;
        }
    }

    private void ratchetLocked() {
        MessageDigest md = sha256();
        md.update(streamKey);
        md.update(TAG_REKEY);
        putLong(md, streamCounter);
        byte[] next = md.digest();
        Arrays.fill(streamKey, (byte) 0);
        streamKey = next;
        blockOffset = KEY_BYTES;
    }

    /**
     * Synthesizes physics-consistent, non-invertible MEMS sensor values into {@code out}.
     * Returns the number of float channels written, or {@code 0} for unhandled sensor types.
     */
    public int synthesizeSensorValues(int sensorType,
                                      float[] baseAccel, float[] baseGyro, float[] baseMag,
                                      float baseLight, float basePressure, float baseProximity,
                                      long timestampNanos, float[] out) {
        if (out == null || out.length == 0) {
            return 0;
        }
        long ts = timestampNanos > 0L ? timestampNanos : System.nanoTime();
        float ax = finiteOr(baseAccel, 0, 0.02f);
        float ay = finiteOr(baseAccel, 1, -0.01f);
        float az = finiteOr(baseAccel, 2, 9.81f);

        // Shared 4-second smooth micro-tilt so accelerometer & gravity stay physically coupled.
        float tiltX = (float) smoothUnit(prfKey, "sens-tilt", ts, 4_000_000_000L, 0) * 0.006f;
        float tiltY = (float) smoothUnit(prfKey, "sens-tilt", ts, 4_000_000_000L, 1) * 0.006f;
        float tiltZ = (float) smoothUnit(prfKey, "sens-tilt", ts, 4_000_000_000L, 2) * 0.004f;

        switch (sensorType) {
            case TYPE_ACCELEROMETER:
            case TYPE_ACCELEROMETER_UNCALIBRATED: {
                if (out.length < 3) return 0;
                out[0] = ax + tiltX + nextGaussianApprox() * 0.024f;
                out[1] = ay + tiltY + nextGaussianApprox() * 0.024f;
                out[2] = az + tiltZ + nextGaussianApprox() * 0.024f;
                if (sensorType == TYPE_ACCELEROMETER_UNCALIBRATED && out.length >= 6) {
                    out[3] = tiltX * 0.25f;
                    out[4] = tiltY * 0.25f;
                    out[5] = tiltZ * 0.25f;
                    return 6;
                }
                return 3;
            }
            case TYPE_GRAVITY: {
                if (out.length < 3) return 0;
                out[0] = ax + tiltX + nextGaussianApprox() * 0.003f;
                out[1] = ay + tiltY + nextGaussianApprox() * 0.003f;
                out[2] = az + tiltZ + nextGaussianApprox() * 0.003f;
                return 3;
            }
            case TYPE_LINEAR_ACCELERATION: {
                if (out.length < 3) return 0;
                out[0] = nextGaussianApprox() * 0.018f;
                out[1] = nextGaussianApprox() * 0.018f;
                out[2] = nextGaussianApprox() * 0.018f;
                return 3;
            }
            case TYPE_GYROSCOPE:
            case TYPE_GYROSCOPE_UNCALIBRATED: {
                if (out.length < 3) return 0;
                float gx = finiteOr(baseGyro, 0, 0.001f);
                float gy = finiteOr(baseGyro, 1, -0.002f);
                float gz = finiteOr(baseGyro, 2, 0.001f);
                float bx = (float) smoothUnit(prfKey, "sens-gyro", ts, 6_000_000_000L, 0) * 0.0005f;
                float by = (float) smoothUnit(prfKey, "sens-gyro", ts, 6_000_000_000L, 1) * 0.0005f;
                float bz = (float) smoothUnit(prfKey, "sens-gyro", ts, 6_000_000_000L, 2) * 0.0005f;
                out[0] = gx + bx + nextGaussianApprox() * 0.0036f;
                out[1] = gy + by + nextGaussianApprox() * 0.0036f;
                out[2] = gz + bz + nextGaussianApprox() * 0.0036f;
                if (sensorType == TYPE_GYROSCOPE_UNCALIBRATED && out.length >= 6) {
                    out[3] = bx;
                    out[4] = by;
                    out[5] = bz;
                    return 6;
                }
                return 3;
            }
            case TYPE_MAGNETIC_FIELD:
            case TYPE_MAGNETIC_FIELD_UNCALIBRATED: {
                if (out.length < 3) return 0;
                float mx = finiteOr(baseMag, 0, 22.0f);
                float my = finiteOr(baseMag, 1, -38.0f);
                float mz = finiteOr(baseMag, 2, 30.0f);
                float dx = (float) smoothUnit(prfKey, "sens-mag", ts, 8_000_000_000L, 0) * 0.14f;
                float dy = (float) smoothUnit(prfKey, "sens-mag", ts, 8_000_000_000L, 1) * 0.14f;
                float dz = (float) smoothUnit(prfKey, "sens-mag", ts, 8_000_000_000L, 2) * 0.14f;
                out[0] = mx + dx + nextGaussianApprox() * 0.45f;
                out[1] = my + dy + nextGaussianApprox() * 0.45f;
                out[2] = mz + dz + nextGaussianApprox() * 0.45f;
                if (sensorType == TYPE_MAGNETIC_FIELD_UNCALIBRATED && out.length >= 6) {
                    out[3] = 0.0f;
                    out[4] = 0.0f;
                    out[5] = 0.0f;
                    return 6;
                }
                return 3;
            }
            case TYPE_PRESSURE: {
                float p = (Float.isFinite(basePressure) && basePressure > 0f)
                        ? basePressure : 1013.25f;
                float slow = (float) smoothUnit(prfKey, "sens-baro", ts, 30_000_000_000L, 0) * 0.04f;
                out[0] = p + slow + nextGaussianApprox() * 0.06f;
                return 1;
            }
            case TYPE_LIGHT: {
                float lux = (Float.isFinite(baseLight) && baseLight >= 0f) ? baseLight : 250f;
                float slow = (float) smoothUnit(prfKey, "sens-lux", ts, 10_000_000_000L, 0)
                        * Math.max(0.8f, lux * 0.015f);
                float fast = nextGaussianApprox() * Math.max(0.4f, lux * 0.008f);
                out[0] = Math.max(0f, lux + slow + fast);
                return 1;
            }
            case TYPE_PROXIMITY: {
                // Proximity is binary/discrete on real Android hardware; keep exact configured value.
                out[0] = Float.isFinite(baseProximity) ? baseProximity : 5.0f;
                return 1;
            }
            case TYPE_ROTATION_VECTOR:
            case TYPE_GAME_ROTATION_VECTOR: {
                if (out.length < 3) return 0;
                float qx = tiltX * 0.05f + nextGaussianApprox() * 0.0006f;
                float qy = tiltY * 0.05f + nextGaussianApprox() * 0.0006f;
                float qz = (float) smoothUnit(prfKey, "sens-rot", ts, 12_000_000_000L, 0) * 0.0012f
                        + nextGaussianApprox() * 0.0004f;
                double sq = 1.0d - (double) qx * qx - (double) qy * qy - (double) qz * qz;
                float qw = (float) Math.sqrt(Math.max(0.0d, sq));
                out[0] = qx;
                out[1] = qy;
                out[2] = qz;
                if (out.length >= 4) {
                    out[3] = qw;
                    return 4;
                }
                return 3;
            }
            case TYPE_AMBIENT_TEMPERATURE: {
                float slow = (float) smoothUnit(prfKey, "sens-temp", ts, 45_000_000_000L, 0) * 0.15f;
                out[0] = 25.0f + slow + nextGaussianApprox() * 0.05f;
                return 1;
            }
            case TYPE_RELATIVE_HUMIDITY: {
                float slow = (float) smoothUnit(prfKey, "sens-hum", ts, 45_000_000_000L, 0) * 0.4f;
                out[0] = 45.0f + slow + nextGaussianApprox() * 0.15f;
                return 1;
            }
            default:
                return 0;
        }
    }

    /** Cryptographically non-invertible dynamic Wi-Fi RSSI in {@code [-92, -28] dBm}. */
    public int dynamicWifiRssi(String bssid, int baseLevel, long elapsedNanos) {
        int ch = domainChannel(bssid);
        double slow = smoothUnit(prfKey, "wifi-rssi", elapsedNanos, 10_000_000_000L, ch) * 2.0d;
        double fast = nextGaussianApprox() * 2.5d;
        int v = (int) Math.round(baseLevel + slow + fast);
        return Math.max(-92, Math.min(-28, v));
    }

    /** Band-accurate dynamic Wi-Fi MCS link speed correlated with live RSSI. */
    public int dynamicWifiLinkSpeedMbps(String bssid, int frequencyMhz, int liveRssi, long elapsedNanos) {
        int[] table = frequencyMhz >= 5925 ? SPEED_6G
                : (frequencyMhz >= 4900 ? SPEED_5G : SPEED_2G);
        // Higher RSSI (-40 dBm) trends toward top MCS; weaker RSSI (-80 dBm) trends lower.
        double norm = Math.max(0.0d, Math.min(1.0d, (liveRssi + 84.0d) / 42.0d));
        double drift = smoothUnit(prfKey, "wifi-mcs", elapsedNanos, 12_000_000_000L,
                domainChannel(bssid) ^ 0x5A) * 0.18d;
        double pos = Math.max(0.0d, Math.min(1.0d, norm + drift));
        int idx = (int) Math.round(pos * (table.length - 1));
        return table[Math.max(0, Math.min(table.length - 1, idx))];
    }

    /** Realistic band-matched maximum link speed (Mbps) for {@code WifiInfo}. */
    public static int maxWifiLinkSpeedMbps(int frequencyMhz) {
        if (frequencyMhz >= 5925) return SPEED_6G[SPEED_6G.length - 1];
        if (frequencyMhz >= 4900) return SPEED_5G[SPEED_5G.length - 1];
        return SPEED_2G[SPEED_2G.length - 1];
    }

    /** Realistic {@code ScanResult.WIFI_STANDARD_*} (4=11n, 5=11ac, 6=11ax) for frequency. */
    public static int wifiStandardForFrequency(int frequencyMhz) {
        if (frequencyMhz >= 5925) return 6;
        if (frequencyMhz >= 4900) return 5;
        return 4;
    }

    /** Cryptographically non-invertible dynamic BLE RSSI in {@code [-98, -35] dBm}. */
    public int dynamicBleRssi(String address, int baseRssi, long elapsedNanos) {
        int ch = domainChannel(address);
        double slow = smoothUnit(prfKey, "ble-rssi", elapsedNanos, 8_000_000_000L, ch) * 1.5d;
        double fast = nextGaussianApprox() * 3.0d;
        int v = (int) Math.round(baseRssi + slow + fast);
        return Math.max(-98, Math.min(-35, v));
    }

    private static int domainChannel(String s) {
        if (s == null || s.isEmpty()) return 0;
        byte[] d = sha256().digest(s.getBytes(StandardCharsets.UTF_8));
        return ((d[0] & 0xFF) << 24) | ((d[1] & 0xFF) << 16)
                | ((d[2] & 0xFF) << 8) | (d[3] & 0xFF);
    }

    private static byte[] normalizeKey(byte[] key) {
        if (key != null && key.length == KEY_BYTES) {
            return Arrays.copyOf(key, KEY_BYTES);
        }
        return sha256().digest(key == null ? new byte[0] : key);
    }

    private static float finiteOr(float[] arr, int idx, float fallback) {
        if (arr == null || arr.length <= idx) return fallback;
        float v = arr[idx];
        return Float.isFinite(v) ? v : fallback;
    }

    private static MessageDigest sha256() {
        MessageDigest md = SHA256_LOCAL.get();
        md.reset();
        return md;
    }

    private static void putLong(MessageDigest md, long v) {
        md.update((byte) (v >>> 56));
        md.update((byte) (v >>> 48));
        md.update((byte) (v >>> 40));
        md.update((byte) (v >>> 32));
        md.update((byte) (v >>> 24));
        md.update((byte) (v >>> 16));
        md.update((byte) (v >>> 8));
        md.update((byte) v);
    }

    private static void putInt(MessageDigest md, int v) {
        md.update((byte) (v >>> 24));
        md.update((byte) (v >>> 16));
        md.update((byte) (v >>> 8));
        md.update((byte) v);
    }
}
