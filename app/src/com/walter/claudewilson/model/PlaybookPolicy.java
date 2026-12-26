package com.walter.claudewilson.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Pure state-machine for the 3-mode top Scenario Playbook (New Account / Existing Account /
 * Banned Rebirth). Evaluates live network, backup, cleanup, device/keybox, persona, and
 * bodyguard facts into an ordered stepper where the layout itself conveys the exact sequence.
 *
 * <p>Zero Android imports, zero CJK strings.
 */
public final class PlaybookPolicy {

    public enum Mode {
        NEW_ACCOUNT("new"),
        EXISTING_ACCOUNT("existing"),
        BANNED_REBIRTH("rebirth");

        public final String wireId;

        Mode(String wireId) {
            this.wireId = wireId;
        }

        public static Mode parse(String raw) {
            if (raw == null) return NEW_ACCOUNT;
            String s = raw.trim().toLowerCase(Locale.ROOT);
            for (Mode m : values()) {
                if (m.wireId.equals(s) || m.name().toLowerCase(Locale.ROOT).equals(s)) {
                    return m;
                }
            }
            return NEW_ACCOUNT;
        }
    }

    public enum StepId {
        PROBE_EXIT,
        CHANGE_EXIT_IP,
        BACKUP_CURRENT,
        CLEAN_AND_ROTATE,
        SPOOF_DEVICE_KEY,
        ALIGN_PERSONA,
        ARM_BODYGUARD
    }

    public enum StepStatus {
        DONE,
        SKIPPED,
        CURRENT,
        PENDING,
        BLOCKED
    }

    public static final class Step {
        public final StepId id;
        public final int index;
        public final StepStatus status;
        public final String tag;

        public Step(StepId id, int index, StepStatus status, String tag) {
            this.id = id;
            this.index = index;
            this.status = status;
            this.tag = tag == null ? "" : tag;
        }
    }

    public static final class Input {
        public final Mode mode;
        public final boolean egressProbed;
        public final String egressIso;
        public final String egressIp;
        public final boolean egressRestricted;
        public final String priorResetIp;
        public final boolean hasSnapshot;
        public final boolean cleanScanned;
        public final boolean cleanReady;
        public final boolean hasPersona;
        public final String regionIso;
        public final int personaMismatches;
        public final boolean domesticHost;
        public final boolean modelSpoofed;
        public final boolean keyboxHealthy;
        public final boolean bodyguardBlockKill;
        public final boolean skipDeviceKey;

        public Input(Mode mode, boolean egressProbed, String egressIso, String egressIp,
                     boolean egressRestricted, String priorResetIp, boolean hasSnapshot,
                     boolean cleanScanned, boolean cleanReady, boolean hasPersona,
                     String regionIso, int personaMismatches, boolean domesticHost,
                     boolean modelSpoofed, boolean keyboxHealthy, boolean bodyguardBlockKill) {
            this(mode, egressProbed, egressIso, egressIp, egressRestricted, priorResetIp,
                    hasSnapshot, cleanScanned, cleanReady, hasPersona, regionIso,
                    personaMismatches, domesticHost, modelSpoofed, keyboxHealthy,
                    bodyguardBlockKill, false);
        }

        public Input(Mode mode, boolean egressProbed, String egressIso, String egressIp,
                     boolean egressRestricted, String priorResetIp, boolean hasSnapshot,
                     boolean cleanScanned, boolean cleanReady, boolean hasPersona,
                     String regionIso, int personaMismatches, boolean domesticHost,
                     boolean modelSpoofed, boolean keyboxHealthy, boolean bodyguardBlockKill,
                     boolean skipDeviceKey) {
            this.mode = mode == null ? Mode.NEW_ACCOUNT : mode;
            this.egressProbed = egressProbed;
            this.egressIso = normIso(egressIso);
            this.egressIp = egressIp == null ? "" : egressIp.trim();
            this.egressRestricted = egressRestricted;
            this.priorResetIp = priorResetIp == null ? "" : priorResetIp.trim();
            this.hasSnapshot = hasSnapshot;
            this.cleanScanned = cleanScanned;
            this.cleanReady = cleanReady;
            this.hasPersona = hasPersona;
            this.regionIso = normIso(regionIso);
            this.personaMismatches = Math.max(0, personaMismatches);
            this.domesticHost = domesticHost;
            this.modelSpoofed = modelSpoofed;
            this.keyboxHealthy = keyboxHealthy;
            this.bodyguardBlockKill = bodyguardBlockKill;
            this.skipDeviceKey = skipDeviceKey;
        }
    }

    public static final class Result {
        public final Mode mode;
        public final List<Step> steps;
        public final int doneCount;
        public final int totalCount;
        public final Step currentStep;
        public final boolean allDone;
        public final boolean forbidClean;

        Result(Mode mode, List<Step> steps, int doneCount, Step currentStep, boolean forbidClean) {
            this.mode = mode;
            this.steps = Collections.unmodifiableList(steps);
            this.doneCount = doneCount;
            this.totalCount = steps.size();
            this.currentStep = currentStep;
            this.allDone = doneCount == steps.size();
            this.forbidClean = forbidClean;
        }
    }

    private static final class RawStep {
        final StepId id;
        final boolean satisfied;
        final boolean skipped;
        final boolean blocked;
        final String tag;

        RawStep(StepId id, boolean satisfied, boolean blocked, String tag) {
            this(id, satisfied, false, blocked, tag);
        }

        RawStep(StepId id, boolean satisfied, boolean skipped, boolean blocked, String tag) {
            this.id = id;
            this.satisfied = satisfied;
            this.skipped = skipped;
            this.blocked = blocked;
            this.tag = tag == null ? "" : tag;
        }
    }

    private PlaybookPolicy() {
    }

    /** Returns the canonical ordered step list for {@code mode} (pure shortcut presentation). */
    public static List<StepId> stepsFor(Mode mode) {
        Mode m = mode == null ? Mode.NEW_ACCOUNT : mode;
        List<StepId> out = new ArrayList<StepId>(5);
        if (m == Mode.EXISTING_ACCOUNT) {
            out.add(StepId.BACKUP_CURRENT);
            out.add(StepId.ALIGN_PERSONA);
            out.add(StepId.ARM_BODYGUARD);
        } else if (m == Mode.BANNED_REBIRTH) {
            out.add(StepId.CLEAN_AND_ROTATE);
            out.add(StepId.CHANGE_EXIT_IP);
            out.add(StepId.SPOOF_DEVICE_KEY);
            out.add(StepId.ALIGN_PERSONA);
            out.add(StepId.ARM_BODYGUARD);
        } else {
            out.add(StepId.PROBE_EXIT);
            out.add(StepId.ALIGN_PERSONA);
            out.add(StepId.SPOOF_DEVICE_KEY);
            out.add(StepId.ARM_BODYGUARD);
        }
        return Collections.unmodifiableList(out);
    }

    public static Result evaluate(Input in) {
        if (in == null) {
            return new Result(Mode.NEW_ACCOUNT, Collections.<Step>emptyList(), 0, null, false);
        }
        boolean exitValid = in.egressProbed && !in.egressRestricted;
        boolean exitIpSame = in.egressProbed && !in.egressIp.isEmpty()
                && !in.priorResetIp.isEmpty() && in.egressIp.equals(in.priorResetIp);
        boolean personaAligned = in.hasPersona && in.personaMismatches == 0
                && (!in.egressProbed || in.egressRestricted || in.egressIso.isEmpty()
                || in.egressIso.equalsIgnoreCase(in.regionIso));
        String personaTag = "";
        if (!in.hasPersona) {
            personaTag = "";
        } else if (in.personaMismatches > 0) {
            personaTag = "DRIFT:" + in.personaMismatches;
        } else if (in.egressProbed && !in.egressRestricted && !in.egressIso.isEmpty()
                && !in.egressIso.equalsIgnoreCase(in.regionIso)) {
            personaTag = in.egressIso + "->" + in.regionIso;
        }

        List<RawStep> raw = new ArrayList<RawStep>(5);
        boolean forbidClean = false;

        if (in.mode == Mode.EXISTING_ACCOUNT) {
            forbidClean = true;
            raw.add(new RawStep(StepId.BACKUP_CURRENT, in.hasSnapshot, false, ""));
            raw.add(new RawStep(StepId.ALIGN_PERSONA, personaAligned, false, personaTag));
            raw.add(new RawStep(StepId.ARM_BODYGUARD, in.bodyguardBlockKill, false, ""));
        } else if (in.mode == Mode.BANNED_REBIRTH) {
            // Causal rebirth order:
            //   1. Clean old sandbox/browser/lastip & rotate software IDs FIRST (avoids drift lock
            //      when switching VPN while old banned account state still sits on disk)
            //   2. Switch to a brand-new exit IP (distinct from old tainted IP, non-restricted)
            //   3. Model & Attestation Key (honest Skip allowed)
            //   4. Align persona to new exit country
            //   5. Arm Block & Kill bodyguard
            raw.add(new RawStep(StepId.CLEAN_AND_ROTATE,
                    in.cleanScanned && in.cleanReady, false, ""));
            String exitTag = in.egressRestricted ? "RESTRICTED"
                    : exitIpSame ? "IP_SAME" : "";
            raw.add(new RawStep(StepId.CHANGE_EXIT_IP,
                    exitValid && !exitIpSame, in.egressRestricted || exitIpSame, exitTag));
            boolean deviceKeyOk = in.modelSpoofed && in.keyboxHealthy;
            String devTag = (in.modelSpoofed && !in.keyboxHealthy) ? "KEYBOX"
                    : (in.domesticHost && !in.modelSpoofed ? "DOMESTIC" : "");
            raw.add(new RawStep(StepId.SPOOF_DEVICE_KEY,
                    deviceKeyOk, !deviceKeyOk && in.skipDeviceKey,
                    in.modelSpoofed && !in.keyboxHealthy, devTag));
            raw.add(new RawStep(StepId.ALIGN_PERSONA, personaAligned, false, personaTag));
            raw.add(new RawStep(StepId.ARM_BODYGUARD, in.bodyguardBlockKill, false, ""));
        } else {
            // NEW_ACCOUNT
            String exitTag = in.egressRestricted ? "RESTRICTED" : "";
            raw.add(new RawStep(StepId.PROBE_EXIT, exitValid, in.egressRestricted, exitTag));
            raw.add(new RawStep(StepId.ALIGN_PERSONA, personaAligned, false, personaTag));
            boolean deviceKeyOk = (!in.domesticHost && !in.modelSpoofed)
                    || (in.modelSpoofed && in.keyboxHealthy);
            String devTag = (in.modelSpoofed && !in.keyboxHealthy) ? "KEYBOX"
                    : (in.domesticHost && !in.modelSpoofed ? "DOMESTIC" : "");
            raw.add(new RawStep(StepId.SPOOF_DEVICE_KEY,
                    deviceKeyOk, !deviceKeyOk && in.skipDeviceKey,
                    in.modelSpoofed && !in.keyboxHealthy, devTag));
            raw.add(new RawStep(StepId.ARM_BODYGUARD, in.bodyguardBlockKill, false, ""));
        }

        List<Step> steps = new ArrayList<Step>(raw.size());
        int done = 0;
        Step current = null;
        for (int i = 0; i < raw.size(); i++) {
            RawStep rs = raw.get(i);
            StepStatus st;
            if (rs.satisfied) {
                st = StepStatus.DONE;
                done++;
            } else if (rs.skipped) {
                st = StepStatus.SKIPPED;
                done++;
            } else if (current == null) {
                st = rs.blocked ? StepStatus.BLOCKED : StepStatus.CURRENT;
            } else {
                st = rs.blocked ? StepStatus.BLOCKED : StepStatus.PENDING;
            }
            Step built = new Step(rs.id, i + 1, st, rs.tag);
            if (current == null && st != StepStatus.DONE && st != StepStatus.SKIPPED) {
                current = built;
            }
            steps.add(built);
        }
        return new Result(in.mode, steps, done, current, forbidClean);
    }

    /**
     * Resolves which egress IP should be recorded as the previous/tainted account IP when
     * Data Clean / identity rotation executes.
     *
     * <p>Prevents the infinite "switch IP -> clean -> IP_SAME" loop: if the user already switched
     * to a fresh exit IP before cleaning (evidenced by {@code preCleanTargetDiskIp},
     * {@code prevEgressIp}, or an already-different {@code existingTaintedIp}), preserves the OLD
     * IP as tainted and never poisons {@code currentEgressIp}. When the user cleans FIRST while
     * still on the old IP, records {@code currentEgressIp} so the next step enforces an IP change.
     */
    public static String resolveTaintedIpOnClean(String currentEgressIp,
                                                 String prevEgressIp,
                                                 String existingTaintedIp,
                                                 String preCleanTargetDiskIp) {
        String cur = cleanIp(currentEgressIp);
        String prev = cleanIp(prevEgressIp);
        String exist = cleanIp(existingTaintedIp);
        String disk = extractIpBeforePipe(preCleanTargetDiskIp);
        if (!disk.isEmpty() && !disk.equals(cur)) {
            return disk;
        }
        if (!prev.isEmpty() && !prev.equals(cur)) {
            return prev;
        }
        if (!exist.isEmpty() && !exist.equals(cur)) {
            return exist;
        }
        if (!cur.isEmpty()) {
            return cur;
        }
        return !disk.isEmpty() ? disk : exist;
    }

    private static String extractIpBeforePipe(String raw) {
        if (raw == null) return "";
        String s = raw.trim();
        int pipe = s.indexOf('|');
        return pipe > 0 ? s.substring(0, pipe).trim() : s;
    }

    private static String cleanIp(String raw) {
        return raw == null ? "" : raw.trim();
    }

    private static String normIso(String iso) {
        return iso == null ? "" : iso.trim().toUpperCase(Locale.ROOT);
    }
}
