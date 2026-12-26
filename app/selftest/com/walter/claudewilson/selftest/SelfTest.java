package com.walter.claudewilson.selftest;

import com.walter.claudewilson.model.Account;
import com.walter.claudewilson.model.AppVisibilityPolicy;
import com.walter.claudewilson.model.AtomicTextFile;
import com.walter.claudewilson.model.AttestationFacts;
import com.walter.claudewilson.model.AuditedBaselines;
import com.walter.claudewilson.model.BodyguardEventCodec;
import com.walter.claudewilson.model.BodyguardPolicy;
import com.walter.claudewilson.model.IpGuardPolicy;
import com.walter.claudewilson.model.BuildValues;
import com.walter.claudewilson.model.CheckConstraint;
import com.walter.claudewilson.model.CheckItem;
import com.walter.claudewilson.model.ChatGptChecklist;
import com.walter.claudewilson.model.ClaudeChecklist;
import com.walter.claudewilson.model.CoordinateParser;
import com.walter.claudewilson.model.DataCleanPolicy;
import com.walter.claudewilson.model.DiagnosticClassifier;
import com.walter.claudewilson.model.KeyboxValidator;
import com.walter.claudewilson.model.TrickyStorePolicy;
import com.walter.claudewilson.model.NetworkFacts;
import com.walter.claudewilson.model.NetworkRules;
import com.walter.claudewilson.model.NetworkRules.UdpVerdict;
import com.walter.claudewilson.model.PlatformFacts;
import com.walter.claudewilson.model.PersonaSalt;
import com.walter.claudewilson.model.PersonaSynth;
import com.walter.claudewilson.model.TlsFacts;
import com.walter.claudewilson.model.UserSpaces;
import com.walter.claudewilson.model.Command;
import com.walter.claudewilson.model.Finding;
import com.walter.claudewilson.model.BleProfile;
import com.walter.claudewilson.model.GeoTable;
import com.walter.claudewilson.model.Layer;
import com.walter.claudewilson.model.LocationFix;
import com.walter.claudewilson.model.LocationFacts;
import com.walter.claudewilson.model.LocationPayload;
import com.walter.claudewilson.model.LocationPlan;
import com.walter.claudewilson.model.MapProjection;
import com.walter.claudewilson.model.PermissionFacts;
import com.walter.claudewilson.model.PersonaEditRules;
import com.walter.claudewilson.model.PersonaMatchEngine;
import com.walter.claudewilson.model.DiagnosticArchiveParser;
import com.walter.claudewilson.model.Ipv6Policy;
import com.walter.claudewilson.model.PreflightVerdict;
import com.walter.claudewilson.model.ProfileIdentity;
import com.walter.claudewilson.model.WifiProfile;
import com.walter.claudewilson.model.Mount;
import com.walter.claudewilson.model.Outcome;
import com.walter.claudewilson.model.Output;
import com.walter.claudewilson.model.Probe;
import com.walter.claudewilson.model.Reason;
import com.walter.claudewilson.model.RegionTags;
import com.walter.claudewilson.model.Report;
import com.walter.claudewilson.model.RiskModel;
import com.walter.claudewilson.model.RootArtifactPolicy;
import com.walter.claudewilson.model.RootScript;
import com.walter.claudewilson.model.SensorProfile;
import com.walter.claudewilson.model.ShellQuote;
import com.walter.claudewilson.model.SimPolicy;
import com.walter.claudewilson.model.SimValues;
import com.walter.claudewilson.model.Snapshot;
import com.walter.claudewilson.model.StagingDeltaState;
import com.walter.claudewilson.model.Status;
import com.walter.claudewilson.model.Tables;
import com.walter.claudewilson.model.TargetEvidence;
import com.walter.claudewilson.model.TargetRegistry;
import com.walter.claudewilson.model.TargetSpec;
import com.walter.claudewilson.model.TargetVersionPolicy;
import com.walter.claudewilson.model.TelemetryRingCodec;
import com.walter.claudewilson.model.Text;
import com.walter.claudewilson.rule.AccountsProbe;
import com.walter.claudewilson.rule.AndroidIdProbe;
import com.walter.claudewilson.rule.AttestationProbe;
import com.walter.claudewilson.rule.BiometricProbe;
import com.walter.claudewilson.rule.BuildTagsProbe;
import com.walter.claudewilson.rule.EmulatorSignatureProbe;
import com.walter.claudewilson.rule.FingerprintCoherenceProbe;
import com.walter.claudewilson.rule.GmsProbe;
import com.walter.claudewilson.rule.HiddenApiProbe;
import com.walter.claudewilson.rule.IdentitySanityProbe;
import com.walter.claudewilson.rule.IntegrityVerdictProbe;
import com.walter.claudewilson.rule.InterfaceAddressProbe;
import com.walter.claudewilson.rule.MountStateProbe;
import com.walter.claudewilson.rule.PackageSuspicionProbe;
import com.walter.claudewilson.rule.PartitionFingerprintProbe;
import com.walter.claudewilson.rule.ProbeRegistry;
import com.walter.claudewilson.rule.PropCoherenceProbe;
import com.walter.claudewilson.rule.ProxyProbe;
import com.walter.claudewilson.rule.RestrictedPropsProbe;
import com.walter.claudewilson.rule.RootPackagesProbe;
import com.walter.claudewilson.rule.SelinuxProbe;
import com.walter.claudewilson.rule.SimCoherenceProbe;
import com.walter.claudewilson.rule.StrongBoxProbe;
import com.walter.claudewilson.rule.TargetIdentityProbe;
import com.walter.claudewilson.rule.TargetInstallProbe;
import com.walter.claudewilson.rule.TargetPlayIntegrityProbe;
import com.walter.claudewilson.rule.TargetShapeProbe;
import com.walter.claudewilson.rule.TargetSuViewProbe;
import com.walter.claudewilson.rule.TargetVpnViewProbe;
import com.walter.claudewilson.rule.TlsIssuerProbe;
import com.walter.claudewilson.rule.UserCaProbe;
import com.walter.claudewilson.rule.VerifiedBootProbe;
import com.walter.claudewilson.rule.VpnTunnelProbe;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Runs the rule layer against crafted snapshots.
 *
 * <p>This file imports no Android class and the runner compiles it without {@code android.jar},
 * so the decoupling is checked by the compiler rather than asserted in a document.
 */
public final class SelfTest {

    private static final String SAMSUNG_FINGERPRINT =
            "samsung/dm3qzhw/dm3q:14/UP1A.231005.007/S928BXXU4CXK1:user/release-keys";

    private static final List<String> FAILURES = new ArrayList<String>();
    private static int checks;

    private SelfTest() {
    }

    public static void main(String[] args) {
        readOnlyMountsPass();
        writableSystemMountFails();
        injectedSourceOnSystemFails();
        unreadableMountTableIsUnknown();

        testKeysFail();
        releaseTagsPass();

        coherentFingerprintPasses();
        samsungCscSuffixIsCoherent();
        fingerprintBrandMismatchFails();
        malformedFingerprintIsUnknown();
        missingBuildIsUnknown();

        agreeingPropsPass();
        propMismatchFails();
        unreadablePropsAreUnknown();

        // su is a target self-check fact (target.su-view); the control app's own root channel is
        // not evidence about the target and is deliberately not a probe.

        packagesFlaggedOnceWithAllReasons();
        unreadablePackagesAreUnknown();
        cleanPackageCensusPasses();

        coherentSimPasses();
        noSimIsInformational();
        carrierMismatchWarns();
        unknownOperatorIsUnknown();
        registryMetadataIsComplete();

        enforcingSelinuxPasses();
        permissiveSelinuxFails();
        unreadableSelinuxIsUnknown();

        physicalIdentityIsNotAnEmulator();
        emulatorSignatureFails();

        partitionFingerprintsAgree();
        partitionFingerprintMismatchFails();
        absentPartitionFingerprintsAreUnknown();

        foreignVendorInModelWarns();
        subBrandUnderParentPasses();
        syntheticVariantKeepsIdentity();
        syntheticVariantPassesCoherence();
        pixelIncrementalStaysNumeric();
        androidIdPasses();

        listedRootPackageFails();
        unlistedPackagesPass();
        installedPackagesUnreadableIsUnknown();
        restrictedPropsCollectedEmptyPasses();
        restrictedPropsReadableWarns();
        restrictedPropsNotCollectedIsUnknown();
        targetNotCollectedIsUnknown();
        targetMissingIsInformational();
        targetFromPlayStorePasses();
        targetSideloadFails();
        hiddenApiUnreadableIsUnknown();
        hiddenApiZeroFails();
        accountsUnreadableIsUnknown();
        googleAccountDumpParses();
        googleAccountsAreListed();
        nonGoogleAccountsAreIgnored();
        noGoogleAccountsWarns();
        userSpaceNamesParse();

        lockedBootPasses();
        unlockedBootFails();
        bootPropsNotCollectedIsUnknown();
        attestationPasses();
        attestationNotCollectedIsUnknown();
        attestationFailureWarns();
        strongboxAvailablePasses();
        strongboxAbsentIsInformational();
        biometricReadyPasses();
        biometricNotEnrolledFails();
        biometricNotCollectedIsUnknown();
        genuineGmsPasses();
        replacementGmsFails();
        patchedGmsWarns();
        integrityVerdictPasses();
        integrityVerdictUnlockedFails();
        integrityVerdictIncompleteWarns();

        leakedCaFails();
        cleanTrustStorePasses();
        trustStoreUnreadableIsUnknown();
        userCaPresentFails();
        noUserCaPasses();
        vpnTransportFails();
        tunnelInterfaceFails();
        noTunnelPasses();
        networkNotCollectedIsUnknown();
        proxySetWarns();
        proxyFromVpnPasses();
        noProxyPasses();
        interfaceListIsInformational();
        unreadableInterfaceTableIsNormal();
        regionTagsSplitByVendorAndGeneric();
        shellQuoteEscapesAndValidates();
        commandBuildsFailureMarkedSteps();
        outcomeReadsMarkers();
        suCommandWrapsAndReportsStatus();
        rootScriptsStayParameterisedAndBounded();
        boundedOutputKeepsTheVerdict();

        unknownNeverAggregatesToPass();
        duplicateProbeIdsRejected();
        emptySnapshotYieldsNoPass();
        tablesParseCommentsAndPairs();
        targetRegistryIsDataDriven();
        targetConfigPathsAreDistinct();
        targetInventoryIsInformational();
        targetIntegrityBoundaryIsNeverAPass();
        targetVpnViewIsInformational();
        targetSuViewIsSeparate();
        rootArtifactPolicyIsNarrow();
        checkItemUnreadableIsUnknown();
        checkConstraintSemantics();
        riskModelConflictOutranksBoundary();
        chatGptChecklistCoversAnalysisChains();
        chatGptChecklistBuildsKnownModel();
        claudeChecklistCoversAnalysisChains();
        claudeChecklistBuildsKnownModel();
        claudeChecklistDetectsIdentitySplit();
        claudeChecklistDetectsBuildSplit();
        claudeChecklistDetectsFingerprintBuildSplit();
        claudeNextLaunchUsesPayload();
        claudeChecklistFlagsRootEvidence();
        claudeStoppedTargetIsStale();
        claudeMissingSegmentUserIsNoRecord();

        geoTableResolvesZoneAndCentre();
        geoTableSearchesAndFindsNearest();
        mapProjectionRoundTrips();
        permissionFactsDistinguishStates();
        locationFactsExposeModeAndNoCoordinates();
        wifiAndBleProfilesAreDeterministic();
        checklistsIncludePermissionRows();
        locationPayloadIsSelfContained();
        locationPlanStaysInsideItsRadius();
        coarseLocationSnapsAndDropsMotion();
        locationPlanRejectsImpossibleCoordinates();
        checklistsIncludeIpv6SpoofAndLinkFallback();
        personaSynthVaryIsIsomorphic();
        personaSynthAlignsAcrossApi33To37();
        fingerprintCoherenceDetectsCrossGenMismatches();
        propCoherenceDetectsSdkAndReleaseMismatches();
        auditedBaselinesDetectVersionDrift();
        simPolicyEnforcesRestrictedCatalogAndDualSimSafety();
        personaMatchEngineDetectsLeaksTaintAndDrift();
        bodyguardPolicyAndDiagnosticClassifierWork();
        bodyguardEventCodecBoundsAndClassifies();
        ipGuardPolicyEvaluatesAndBuildsScripts();
        personasCatalogAssetIsValidAndSelfConsistent();
        personaEditRulesAndGeoCitiesWork();
        preflightVerdictPrioritizesBlockersAndWarnings();
        ipv6PolicyDefaultsOffAndBuildsWatchdogCommands();
        diagnosticArchiveParserSplitsStagingCachesCleanly();
        coordinateParserAndRadioOverridesWork();
        personaSaltLayersAndMemoryRulesWork();
        atomicTextFilePersistsAndReplacesCleanly();
        telemetryRingAndStagingDeltaSuite();
        claude26121119DefensesWork();
        targetDomainSplitEgressRulesWork();

        report();
    }

    // ---- mount table -------------------------------------------------------------------

    private static void readOnlyMountsPass() {
        Snapshot snapshot = base()
                .mounts(Arrays.asList(
                        mount("/dev/block/dm-1", "/system", "ext4", "ro,seclabel"),
                        mount("/dev/block/dm-15", "/data", "f2fs", "rw,seclabel")), true)
                .build();
        expect("read-only system mounts", new MountStateProbe().run(snapshot),
                Status.PASS, Reason.OK);
    }

    private static void writableSystemMountFails() {
        Snapshot snapshot = base()
                .mounts(Arrays.asList(mount("/dev/block/dm-1", "/system", "ext4", "rw,seclabel")),
                        true)
                .build();
        expect("writable /system", new MountStateProbe().run(snapshot), Status.FAIL, Reason.PRESENT);
    }

    private static void injectedSourceOnSystemFails() {
        Snapshot snapshot = base()
                .mounts(Arrays.asList(mount("overlay", "/system/lib64", "overlay", "ro")), true)
                .build();
        expect("overlay on system partition", new MountStateProbe().run(snapshot),
                Status.FAIL, Reason.PRESENT);
    }

    /** The regression this whole layer exists for: no answer must not read as a good answer. */
    private static void unreadableMountTableIsUnknown() {
        Snapshot snapshot = base()
                .mounts(new ArrayList<Mount>(), false)
                .build();
        expect("unreadable mount table", new MountStateProbe().run(snapshot),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    // ---- build tags --------------------------------------------------------------------

    private static void testKeysFail() {
        Snapshot snapshot = base().buildValues(samsung().toBuilder().tags("test-keys").build()).build();
        expect("test-keys build", new BuildTagsProbe().run(snapshot), Status.FAIL, Reason.TEST_KEYS);
    }

    private static void releaseTagsPass() {
        expect("release-keys build", new BuildTagsProbe().run(base().build()),
                Status.PASS, Reason.OK);
    }

    // ---- fingerprint -------------------------------------------------------------------

    private static void coherentFingerprintPasses() {
        expect("coherent fingerprint", new FingerprintCoherenceProbe().run(base().build()),
                Status.PASS, Reason.OK);
    }

    private static void samsungCscSuffixIsCoherent() {
        String fingerprint =
                "samsung/dm3qzhw/dm3q:14/UP1A.231005.007/S928BXXU4CXK1_CSC:user/release-keys";
        Snapshot snapshot = base()
                .buildValues(samsung().toBuilder().fingerprint(fingerprint).build())
                .build();
        expect("samsung CSC suffix is not a mismatch",
                new FingerprintCoherenceProbe().run(snapshot), Status.PASS, Reason.OK);
    }

    private static void fingerprintBrandMismatchFails() {
        Snapshot snapshot = base()
                .buildValues(samsung().toBuilder().fingerprint(
                        "google/husky/husky:14/AP1A.240505.005/1234567:user/release-keys").build())
                .build();
        expect("brand rewritten in one layer", new FingerprintCoherenceProbe().run(snapshot),
                Status.FAIL, Reason.INCONSISTENT);
    }

    private static void malformedFingerprintIsUnknown() {
        Snapshot snapshot = base()
                .buildValues(samsung().toBuilder().fingerprint("not-a-fingerprint").build())
                .build();
        expect("unparseable fingerprint", new FingerprintCoherenceProbe().run(snapshot),
                Status.UNKNOWN, Reason.UNPARSEABLE);
    }

    private static void missingBuildIsUnknown() {
        Snapshot snapshot = Snapshot.builder().tables(catalog()).build();
        expect("no build data at all", new FingerprintCoherenceProbe().run(snapshot),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    // ---- framework vs native properties ------------------------------------------------

    private static void agreeingPropsPass() {
        Snapshot snapshot = base()
                .prop("ro.product.model", Text.of("SM-S928B"))
                .prop("ro.product.brand", Text.of("samsung"))
                .build();
        expect("framework and native agree", new PropCoherenceProbe().run(snapshot),
                Status.PASS, Reason.OK);
    }

    private static void propMismatchFails() {
        Snapshot snapshot = base()
                .prop("ro.product.model", Text.of("Pixel 8 Pro"))
                .build();
        expect("model rewritten in framework only", new PropCoherenceProbe().run(snapshot),
                Status.FAIL, Reason.INCONSISTENT);
    }

    private static void unreadablePropsAreUnknown() {
        Snapshot snapshot = base()
                .prop("ro.product.model", Text.unreadable())
                .prop("ro.product.brand", Text.of(""))
                .build();
        expect("no readable native properties", new PropCoherenceProbe().run(snapshot),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    // ---- package census ----------------------------------------------------------------

    private static void packagesFlaggedOnceWithAllReasons() {
        Map<String, String> labels = new LinkedHashMap<String, String>();
        labels.put("com.example.magisk.helper", "Root Master");
        Snapshot snapshot = base()
                .packages(Arrays.asList("com.example.magisk.helper", "com.example.shopping"),
                        labels, true)
                .build();
        Finding finding = new PackageSuspicionProbe().run(snapshot);
        expect("suspicious package", finding, Status.FAIL, Reason.SUSPICIOUS);
        check("suspicious package counted once", "1".equals(finding.detail().get("flagged")),
                "flagged=" + finding.detail().get("flagged"));
        check("both reasons kept", finding.detail().get("reasons").contains("name:magisk")
                        && finding.detail().get("reasons").contains("label:root"),
                finding.detail().get("reasons"));
    }

    private static void unreadablePackagesAreUnknown() {
        Snapshot snapshot = base()
                .packages(new ArrayList<String>(), new LinkedHashMap<String, String>(), false)
                .build();
        expect("package list unreadable", new PackageSuspicionProbe().run(snapshot),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    /** An empty census is a clean layer, not an unobserved one: it used to be INFO (grey). */
    private static void cleanPackageCensusPasses() {
        Snapshot snapshot = base()
                .packages(Arrays.asList("com.example.shopping", "com.example.notes"),
                        new LinkedHashMap<String, String>(), true)
                .build();
        expect("no flagged packages", new PackageSuspicionProbe().run(snapshot),
                Status.PASS, Reason.ABSENT);
    }

    // ---- sim ---------------------------------------------------------------------------

    private static void coherentSimPasses() {
        Snapshot snapshot = base()
                .sim(new SimValues(Text.of("45005"), Text.of("kr"), Text.of("kr"),
                        Text.of("SKT"), "kr", 9, 1))
                .build();
        expect("coherent sim", new SimCoherenceProbe().run(snapshot), Status.PASS, Reason.OK);
    }

    private static void noSimIsInformational() {
        Snapshot snapshot = base()
                .sim(new SimValues(Text.of(""), Text.of(""), Text.of(""), Text.of(""), "kr", 9, 0))
                .build();
        expect("no sim", new SimCoherenceProbe().run(snapshot), Status.INFO, Reason.NO_SIM);
    }

    private static void carrierMismatchWarns() {
        Snapshot snapshot = base()
                .sim(new SimValues(Text.of("45005"), Text.of("kr"), Text.of("kr"),
                        Text.of("Verizon"), "kr", 9, 1))
                .build();
        expect("carrier does not match operator", new SimCoherenceProbe().run(snapshot),
                Status.WARN, Reason.INCONSISTENT);
    }

    /**
     * An operator that neither table knows means nothing was compared. Reporting it as a clean
     * informational result would reintroduce "green because we did not look".
     */
    private static void unknownOperatorIsUnknown() {
        Snapshot snapshot = base()
                .sim(new SimValues(Text.of("99999"), Text.of("zz"), Text.of("zz"),
                        Text.of("Nowhere Telecom"), "zz", 0, 1))
                .build();
        expect("operator absent from catalog", new SimCoherenceProbe().run(snapshot),
                Status.UNKNOWN, Reason.CARRIER_UNKNOWN);
    }

    private static void registryMetadataIsComplete() {
        Set<String> ids = new LinkedHashSet<String>();
        for (Probe probe : ProbeRegistry.all()) {
            check("probe id unique: " + probe.id(), ids.add(probe.id()), "duplicate id");
            check("probe declares layer: " + probe.id(), probe.layer() != null, "null layer");
            check("probe declares field: " + probe.id(), !probe.field().isEmpty(), "empty field");
        }
    }

    // ---- selinux, emulator, partitions, identity fields, android id ---------------------

    private static void enforcingSelinuxPasses() {
        expect("enforcing", new SelinuxProbe().run(base().selinuxEnforce(Text.of("1")).build()),
                Status.PASS, Reason.OK);
    }

    private static void permissiveSelinuxFails() {
        expect("permissive", new SelinuxProbe().run(base().selinuxEnforce(Text.of("0")).build()),
                Status.FAIL, Reason.PRESENT);
    }

    private static void unreadableSelinuxIsUnknown() {
        expect("selinux switch unreadable is normal", new SelinuxProbe().run(base().build()),
                Status.PASS, Reason.UNREADABLE);
    }

    private static void physicalIdentityIsNotAnEmulator() {
        expect("physical device identity", new EmulatorSignatureProbe().run(base().build()),
                Status.PASS, Reason.ABSENT);
    }

    private static void emulatorSignatureFails() {
        Snapshot snapshot = base()
                .buildValues(samsung().toBuilder().fingerprint(
                        "google/sdk_gphone64_x86_64/emu64x:14/UP1A/1:userdebug/test-keys").build())
                .build();
        expect("emulator fingerprint", new EmulatorSignatureProbe().run(snapshot),
                Status.FAIL, Reason.SUSPICIOUS);
    }

    private static void partitionFingerprintsAgree() {
        Snapshot snapshot = base()
                .prop("ro.vendor.build.fingerprint", Text.of(SAMSUNG_FINGERPRINT))
                .build();
        expect("partition fingerprints agree", new PartitionFingerprintProbe().run(snapshot),
                Status.PASS, Reason.OK);
    }

    private static void partitionFingerprintMismatchFails() {
        Snapshot snapshot = base()
                .prop("ro.vendor.build.fingerprint", Text.of(
                        "google/husky/husky:14/AP1A.240505.005/1234567:user/release-keys"))
                .build();
        expect("partition identity differs", new PartitionFingerprintProbe().run(snapshot),
                Status.FAIL, Reason.INCONSISTENT);
    }

    private static void absentPartitionFingerprintsAreUnknown() {
        expect("no partition fingerprint readable",
                new PartitionFingerprintProbe().run(base().build()),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    private static void foreignVendorInModelWarns() {
        Snapshot snapshot = base()
                .buildValues(samsung().toBuilder().model("Pixel 8 Pro").build())
                .build();
        expect("model names another vendor", new IdentitySanityProbe().run(snapshot),
                Status.WARN, Reason.SUSPICIOUS);
    }

    /** A sub-brand in the model is not a spoof when the manufacturer is its parent. */
    private static void subBrandUnderParentPasses() {
        Snapshot snapshot = base()
                .buildValues(samsung().toBuilder()
                        .manufacturer("Xiaomi").model("Redmi Note 14").build())
                .build();
        expect("sub-brand under its parent", new IdentitySanityProbe().run(snapshot),
                Status.PASS, Reason.OK);
    }

    // ---- persona synthesis -------------------------------------------------------------

    private static final String[] SAMSUNG_ROW = {
            "Galaxy S24U", "samsung", "samsung", "SM-S928B", "e3q", "e3qxeea",
            "qcom", "kalama",
            "samsung/e3qxeea/e3q:15/AP3A.240905.015.A2/S928BXXS5AYD4:user/release-keys",
            "AP3A.240905.015.A2", "S928BXXS5AYD4", "15", "35", "2024-11-01"};

    private static BuildValues fromRow(String[] device) {
        return BuildValues.builder()
                .manufacturer(device[1])
                .brand(device[2])
                .model(device[3])
                .device(device[4])
                .product(device[5])
                .buildId(device[9])
                .incremental(device[10])
                .display(device[9] + "." + device[10])
                .fingerprint(device[8])
                .type("user")
                .tags("release-keys")
                .time(1730000000000L)
                .build();
    }

    private static void syntheticVariantKeepsIdentity() {
        String[] out = PersonaSynth.cross(SAMSUNG_ROW, 42L);
        check("brand kept", "samsung".equals(out[2]), out[2]);
        check("product kept", "e3qxeea".equals(out[5]), out[5]);
        check("incremental keeps its length", out[10].length() == SAMSUNG_ROW[10].length(),
                out[10]);
        check("incremental actually varies", !out[10].equals(SAMSUNG_ROW[10]), out[10]);
        check("build id keeps its length", out[9].length() == SAMSUNG_ROW[9].length(), out[9]);
        check("same seed, same variant", Arrays.equals(out, PersonaSynth.cross(SAMSUNG_ROW, 42L)),
                "not deterministic");
    }

    /** The whole point of the synthesis: the generated build must survive the coherence rule. */
    private static void syntheticVariantPassesCoherence() {
        String[] out = PersonaSynth.cross(SAMSUNG_ROW, 7L);
        Snapshot snapshot = base().buildValues(fromRow(out)).build();
        expect("synthesised build is self-consistent",
                new FingerprintCoherenceProbe().run(snapshot), Status.PASS, Reason.OK);
    }

    private static void pixelIncrementalStaysNumeric() {
        String[] pixel = {"Pixel 9", "Google", "google", "Pixel 9", "tokay", "tokay",
                "tokay", "tokay",
                "google/tokay/tokay:15/AP3A.241005.015/12270533:user/release-keys",
                "AP3A.241005.015", "12270533", "15", "35", "2024-10-05"};
        String[] out = PersonaSynth.cross(pixel, 3L);
        check("numeric incremental stays numeric", out[10].matches("\\d+"), out[10]);
        // The build id is not numeric on this model (AP3A.…), so only its shape is guaranteed.
        check("build id keeps its length", out[9].length() == pixel[9].length(), out[9]);
    }

    private static void androidIdPasses() {
        Snapshot snapshot = base().androidId(Text.of("fedcba9876543210")).build();
        expect("android id present", new AndroidIdProbe().run(snapshot), Status.PASS, Reason.OK);
    }

    // ---- packages, restricted props, target install, hidden api, accounts ------------------

    private static void listedRootPackageFails() {
        Snapshot snapshot = base()
                .installedPackages(Arrays.asList("com.example.magisk", "com.example.shopping"),
                        true)
                .build();
        expect("listed root package installed", new RootPackagesProbe().run(snapshot),
                Status.FAIL, Reason.PRESENT);
    }

    private static void unlistedPackagesPass() {
        Snapshot snapshot = base()
                .installedPackages(Arrays.asList("com.example.shopping"), true)
                .build();
        expect("no listed package installed", new RootPackagesProbe().run(snapshot),
                Status.PASS, Reason.ABSENT);
    }

    private static void installedPackagesUnreadableIsUnknown() {
        expect("package list unreadable", new RootPackagesProbe().run(base().build()),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    private static void restrictedPropsCollectedEmptyPasses() {
        Snapshot snapshot = base()
                .prop("ro.debuggable", Text.of(""))
                .prop("ro.secure", Text.of(""))
                .build();
        expect("restricted props observed empty", new RestrictedPropsProbe().run(snapshot),
                Status.PASS, Reason.ABSENT);
    }

    private static void restrictedPropsReadableWarns() {
        Snapshot snapshot = base()
                .prop("ro.debuggable", Text.of("0"))
                .prop("ro.secure", Text.of("1"))
                .build();
        expect("restricted props readable", new RestrictedPropsProbe().run(snapshot),
                Status.WARN, Reason.SUSPICIOUS);
    }

    private static void restrictedPropsNotCollectedIsUnknown() {
        expect("restricted props never collected",
                new RestrictedPropsProbe().run(base().build()), Status.UNKNOWN, Reason.UNREADABLE);
    }

    private static void targetNotCollectedIsUnknown() {
        expect("target state not collected", new TargetInstallProbe().run(base().build()),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    private static void targetMissingIsInformational() {
        Snapshot snapshot = base()
                .targetInstall(Text.unreadable(), Text.unreadable(), false)
                .build();
        expect("target not installed", new TargetInstallProbe().run(snapshot),
                Status.INFO, Reason.ABSENT);
    }

    private static void targetFromPlayStorePasses() {
        Snapshot snapshot = base()
                .targetInstall(Text.of("com.android.vending"), Text.of("1.2"), true)
                .build();
        expect("installed from Play", new TargetInstallProbe().run(snapshot),
                Status.PASS, Reason.OK);
    }

    private static void targetSideloadFails() {
        Snapshot snapshot = base()
                .targetInstall(Text.of("com.android.packageinstaller"), Text.of("1.2"), true)
                .build();
        expect("sideloaded target", new TargetInstallProbe().run(snapshot),
                Status.FAIL, Reason.PRESENT);
    }

    private static void hiddenApiUnreadableIsUnknown() {
        expect("hidden api flag unreadable", new HiddenApiProbe().run(base().build()),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    private static void hiddenApiZeroFails() {
        Snapshot snapshot = base().hiddenApiPolicy(Text.of("0")).build();
        expect("hidden api unrestricted", new HiddenApiProbe().run(snapshot),
                Status.FAIL, Reason.PRESENT);
    }

    private static void accountsUnreadableIsUnknown() {
        expect("accounts unreadable", new AccountsProbe().run(base().build()),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    private static void googleAccountDumpParses() {
        String dump = "User UserInfo{0:owner:4c13}:\n"
                + "  Accounts: 3\n"
                + "    Account {name=one@gmail.com, type=com.google}\n"
                + "    Account {name=WhatsApp, type=com.whatsapp}\n"
                + "    Account {name=two@gmail.com, type=com.google}\n";
        List<Account> parsed = Account.googleFromDumpsys(dump);
        check("google accounts parsed", parsed != null && parsed.size() == 2
                        && "one@gmail.com".equals(parsed.get(0).name())
                        && "two@gmail.com".equals(parsed.get(1).name()),
                String.valueOf(parsed));
        check("invalid account dump unreadable",
                Account.googleFromDumpsys("exc:no service") == null, "parsed");
    }

    private static void googleAccountsAreListed() {
        List<Account> accounts = new ArrayList<Account>();
        accounts.add(new Account("one@gmail.com", "com.google"));
        accounts.add(new Account("two@gmail.com", "com.google"));
        Snapshot snapshot = base().accounts(accounts, true).build();
        Finding finding = new AccountsProbe().run(snapshot);
        expect("google accounts", finding, Status.PASS, Reason.OK);
        check("only account names are shown",
                "one@gmail.com\ntwo@gmail.com".equals(finding.observed()),
                finding.observed());
    }

    private static void nonGoogleAccountsAreIgnored() {
        List<Account> accounts = new ArrayList<Account>();
        accounts.add(new Account("someone@gmail.com", "com.microg"));
        Snapshot snapshot = base().accounts(accounts, true).build();
        Finding finding = new AccountsProbe().run(snapshot);
        expect("non-google account ignored", finding, Status.WARN, Reason.ABSENT);
        check("non-google account not listed", finding.observed().isEmpty(),
                finding.observed());
    }

    private static void noGoogleAccountsWarns() {
        Snapshot snapshot = base().accounts(new ArrayList<Account>(), true).build();
        expect("no google accounts", new AccountsProbe().run(snapshot),
                Status.WARN, Reason.ABSENT);
    }

    private static void userSpaceNamesParse() {
        Map<String, String> names = UserSpaces.parse(
                "Users:\n"
                + "\tUserInfo{0:owner:4c13} running\n"
                + "\tUserInfo{150:Secure Folder:10061030} running\n"
                + "\tUserInfo{11:ws-12345:30}\n");
        check("owner space name", "owner".equals(names.get("0")), names.get("0"));
        check("space name with spaces",
                "Secure Folder".equals(names.get("150")), names.get("150"));
        check("clone space name", "ws-12345".equals(names.get("11")), names.get("11"));
        check("name falls back to id", names.get("9") == null, String.valueOf(names.get("9")));
        check("no user rows parsed", UserSpaces.parse("rc=1").isEmpty(), "rc=1");
    }

    // ---- platform: boot, attestation, strongbox, biometrics, gms, verdict ----------------

    private static final AttestationFacts ATTESTED = new AttestationFacts(true, true, "TEE", 0,
            true, true, 150000, 202503, "[1, 2, 704]", "b550781e", "", "");

    private static Snapshot.Builder platformBase() {
        return base().platform(new PlatformFacts(true, ATTESTED, true, 0, true, true, true,
                Text.of("41.2.29"), Text.of("24.1.5"), false));
    }

    private static Snapshot.Builder lockedBoot(Snapshot.Builder builder) {
        return builder.prop("ro.boot.flash.locked", Text.of("1"))
                .prop("ro.boot.verifiedbootstate", Text.of("green"))
                .prop("ro.boot.vbmeta.device_state", Text.of("locked"));
    }

    private static void lockedBootPasses() {
        expect("locked boot", new VerifiedBootProbe().run(lockedBoot(base()).build()),
                Status.PASS, Reason.OK);
    }

    private static void unlockedBootFails() {
        Snapshot snapshot = base()
                .prop("ro.boot.flash.locked", Text.of("0"))
                .prop("ro.boot.verifiedbootstate", Text.of("orange"))
                .build();
        expect("unlocked boot", new VerifiedBootProbe().run(snapshot),
                Status.FAIL, Reason.INCONSISTENT);
    }

    private static void bootPropsNotCollectedIsUnknown() {
        expect("boot props not collected", new VerifiedBootProbe().run(base().build()),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    private static void attestationPasses() {
        expect("attested TEE, locked", new AttestationProbe().run(platformBase().build()),
                Status.PASS, Reason.OK);
    }

    private static void attestationNotCollectedIsUnknown() {
        expect("attestation not attempted", new AttestationProbe().run(base().build()),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    private static void attestationFailureWarns() {
        Snapshot snapshot = base()
                .platform(new PlatformFacts(true, AttestationFacts.failed("boom"), true, 0, true,
                        true, true, Text.of("41"), Text.of("24"), false))
                .build();
        expect("attestation could not run", new AttestationProbe().run(snapshot),
                Status.WARN, Reason.NOT_AVAILABLE);
    }

    private static void strongboxAvailablePasses() {
        expect("strongbox present", new StrongBoxProbe().run(platformBase().build()),
                Status.PASS, Reason.OK);
    }

    private static void strongboxAbsentIsInformational() {
        Snapshot snapshot = base()
                .platform(new PlatformFacts(true, ATTESTED, false, 0, true, true, true,
                        Text.of("41"), Text.of("24"), false))
                .build();
        expect("no strongbox", new StrongBoxProbe().run(snapshot), Status.INFO, Reason.ABSENT);
    }

    private static void biometricReadyPasses() {
        expect("biometric ready", new BiometricProbe().run(platformBase().build()),
                Status.PASS, Reason.OK);
    }

    private static void biometricNotEnrolledFails() {
        Snapshot snapshot = base()
                .platform(new PlatformFacts(true, ATTESTED, true, 11, true, true, true,
                        Text.of("41"), Text.of("24"), false))
                .build();
        expect("no enrolled biometric", new BiometricProbe().run(snapshot),
                Status.FAIL, Reason.NOT_AVAILABLE);
    }

    private static void biometricNotCollectedIsUnknown() {
        expect("biometric not collected", new BiometricProbe().run(base().build()),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    private static void genuineGmsPasses() {
        expect("genuine GMS", new GmsProbe().run(platformBase().build()), Status.PASS, Reason.OK);
    }

    private static void replacementGmsFails() {
        Snapshot snapshot = base()
                .platform(new PlatformFacts(true, ATTESTED, true, 0, true, true, true,
                        Text.of("0.2.1"), Text.of("0.2.1"), false))
                .build();
        expect("reimplemented store stack", new GmsProbe().run(snapshot),
                Status.FAIL, Reason.INCONSISTENT);
    }

    private static void patchedGmsWarns() {
        Snapshot snapshot = base()
                .platform(new PlatformFacts(true, ATTESTED, true, 0, true, true, true,
                        Text.of("53.8.11"), Text.of("26.42.31"), true))
                .build();
        Finding finding = new GmsProbe().run(snapshot);
        expect("patched GMS alongside the real one", finding, Status.WARN, Reason.SUSPICIOUS);
        check("patched GMS package listed",
                "app.revanced.android.gms".equals(finding.detail().get("packages")),
                finding.detail().toString());
    }

    private static void integrityVerdictPasses() {
        expect("complete hardware chain",
                new IntegrityVerdictProbe().run(lockedBoot(platformBase()).build()),
                Status.PASS, Reason.OK);
    }

    private static void integrityVerdictUnlockedFails() {
        Snapshot snapshot = platformBase()
                .prop("ro.boot.flash.locked", Text.of("0"))
                .prop("ro.boot.verifiedbootstate", Text.of("orange"))
                .build();
        expect("unlocked boot sinks the verdict",
                new IntegrityVerdictProbe().run(snapshot), Status.FAIL, Reason.INCONSISTENT);
    }

    private static void integrityVerdictIncompleteWarns() {
        Snapshot snapshot = lockedBoot(base())
                .platform(new PlatformFacts(true, AttestationFacts.NOT_COLLECTED, true, 0, true,
                        true, true, Text.of("41"), Text.of("24"), false))
                .build();
        expect("no attestation evidence", new IntegrityVerdictProbe().run(snapshot),
                Status.WARN, Reason.INCOMPLETE);
    }

    // ---- tls and network ---------------------------------------------------------------

    private static final String LEAKED_CA = "CN=EM DV TLS CA - G3B,O=eMudhra BV,C=NL";

    private static NetworkFacts netFacts(boolean collected, boolean vpn, List<String> names,
                                         Text host, int port, boolean viaVpn, boolean readable) {
        return new NetworkFacts(collected, readable, "", vpn, names, new ArrayList<String>(), host,
                port, viaVpn);
    }

    private static void leakedCaFails() {
        Snapshot snapshot = base().tls(new TlsFacts(true, Arrays.asList(LEAKED_CA), true,
                new ArrayList<String>())).build();
        expect("leaked CA present", new TlsIssuerProbe().run(snapshot), Status.FAIL, Reason.PRESENT);
    }

    private static void cleanTrustStorePasses() {
        Snapshot snapshot = base().tls(new TlsFacts(true,
                Arrays.asList("CN=Some Other CA,O=X,C=US"), true, new ArrayList<String>())).build();
        expect("trust store clean", new TlsIssuerProbe().run(snapshot), Status.PASS, Reason.ABSENT);
    }

    private static void trustStoreUnreadableIsUnknown() {
        expect("trust store unreadable", new TlsIssuerProbe().run(base().build()),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    private static void userCaPresentFails() {
        Snapshot snapshot = base().tls(new TlsFacts(true, new ArrayList<String>(), true,
                Arrays.asList("9a5f0c0d.0"))).build();
        expect("user CA installed", new UserCaProbe().run(snapshot), Status.FAIL, Reason.PRESENT);
    }

    private static void noUserCaPasses() {
        Snapshot snapshot = base().tls(new TlsFacts(true, new ArrayList<String>(), true,
                new ArrayList<String>())).build();
        expect("no user CA", new UserCaProbe().run(snapshot), Status.PASS, Reason.ABSENT);
    }

    private static void vpnTransportFails() {
        Snapshot snapshot = base().network(netFacts(true, true, Arrays.asList("wlan0"),
                Text.of(""), -1, false, true)).build();
        expect("vpn transport", new VpnTunnelProbe().run(snapshot), Status.FAIL, Reason.PRESENT);
    }

    private static void tunnelInterfaceFails() {
        Snapshot snapshot = base().network(netFacts(true, false, Arrays.asList("wlan0", "tun0"),
                Text.of(""), -1, false, true)).build();
        expect("tunnel interface", new VpnTunnelProbe().run(snapshot), Status.FAIL, Reason.PRESENT);
    }

    private static void noTunnelPasses() {
        Snapshot snapshot = base().network(netFacts(true, false, Arrays.asList("wlan0"),
                Text.of(""), -1, false, true)).build();
        expect("no tunnel", new VpnTunnelProbe().run(snapshot), Status.PASS, Reason.ABSENT);
    }

    private static void networkNotCollectedIsUnknown() {
        expect("network not collected", new VpnTunnelProbe().run(base().build()),
                Status.UNKNOWN, Reason.UNREADABLE);
    }

    private static void proxySetWarns() {
        Snapshot snapshot = base().network(netFacts(true, false, Arrays.asList("wlan0"),
                Text.of("10.0.0.5"), 8080, false, true)).build();
        expect("proxy configured", new ProxyProbe().run(snapshot), Status.WARN, Reason.PRESENT);
    }

    private static void proxyFromVpnPasses() {
        Snapshot snapshot = base().network(netFacts(true, true, Arrays.asList("tun0"),
                Text.of("10.0.0.5"), 8080, true, true)).build();
        expect("proxy declared by vpn", new ProxyProbe().run(snapshot), Status.PASS, Reason.OK);
    }

    private static void noProxyPasses() {
        Snapshot snapshot = base().network(netFacts(true, false, Arrays.asList("wlan0"),
                Text.of(""), -1, false, true)).build();
        expect("no proxy", new ProxyProbe().run(snapshot), Status.PASS, Reason.ABSENT);
    }

    private static void interfaceListIsInformational() {
        Snapshot snapshot = base().network(netFacts(true, false, Arrays.asList("wlan0"),
                Text.of(""), -1, false, true)).build();
        expect("interface list", new InterfaceAddressProbe().run(snapshot),
                Status.INFO, Reason.ABSENT);
    }

    private static void unreadableInterfaceTableIsNormal() {
        Snapshot snapshot = base().network(netFacts(false, false,
                new ArrayList<String>(), Text.of(""), -1, false, true)).build();
        expect("interface table unreadable is normal",
                new InterfaceAddressProbe().run(snapshot), Status.PASS, Reason.UNREADABLE);
    }

    /** The region card's expected-tag line, tested without a phone (it used to be unverifiable). */
    private static void regionTagsSplitByVendorAndGeneric() {
        String[][] table = {{"DCM", "jp"}, {"KDI", "jp"}, {"_JP", "jp"}, {"XSP", "sg"}};
        String[] jp = RegionTags.split("jp", table);
        check("vendor tags for jp", "DCM/KDI".equals(jp[0]), jp[0]);
        check("generic tags for jp", "_JP".equals(jp[1]), jp[1]);
        String[] sg = RegionTags.split("sg", table);
        check("vendor only", "XSP".equals(sg[0]) && sg[1].isEmpty(), sg[0] + "|" + sg[1]);
        String[] none = RegionTags.split("zz", table);
        check("unknown region has no tags", none[0].isEmpty() && none[1].isEmpty(), none[0]);
    }

    private static void commandBuildsFailureMarkedSteps() {
        Command command = Command.sh()
                .raw("APK=/x.apk")
                .step("tz", "cmd alarm set-timezone Asia/Tokyo")
                .step("locale", "cmd locale set-app-locales a.b --locales ja-JP")
                .done("APPLY:DONE");
        String script = command.build();
        check("prefix hoisted ahead of the steps", script.startsWith("APK=/x.apk; "), script);
        check("each step marks its own failure", script.contains(" || echo FAIL:tz; "), script);
        check("done marker is last", script.endsWith("echo APPLY:DONE"), script);
        check("step names are exposed",
                Arrays.equals(command.stepNames(), new String[]{"tz", "locale"}), "names");
    }

    private static void outcomeReadsMarkers() {
        String[] steps = {"tz", "locale"};
        Outcome clean = Outcome.of("APPLY:DONE", steps);
        check("clean output is ok", clean.ok() && clean.failedSteps().isEmpty(),
                clean.summary());
        Outcome bad = Outcome.of("FAIL:locale\nAPPLY:DONE", steps);
        check("the failing step is named", !bad.ok() && bad.failedSteps().contains("locale"),
                bad.summary());
        check("timeout is a failure", !Outcome.of("timeout: no answer", steps).ok(), "ok");
        check("transport exception is a failure",
                !Outcome.of("exc:java.io.IOException", steps).ok(), "ok");
    }

    /** Quoting rules for everything that reaches a `sh -c` line (used by the Shizuku layer). */
    private static void suCommandWrapsAndReportsStatus() {
        String built = Command.su().raw("echo hi").build();
        check("su wrapper", built.startsWith("su -c '"), built);
        check("su status marker", built.endsWith("; echo SU_RC=$?"), built);
        check("payload stays single-quoted", built.contains("'echo hi; echo DONE'"), built);
        check("sh mode is unwrapped",
                Command.sh().step("x", "true").build().equals("true || echo FAIL:x; echo DONE"),
                Command.sh().step("x", "true").build());
        check("su rc zero is not a failure", !ShellQuote.failed("SU_RC=0"), "failed");
        check("su rc non-zero is a failure", ShellQuote.failed("Permission denied\nSU_RC=1"),
                "not failed");
        check("shell rc zero is not a failure", !ShellQuote.failed("rc=0"), "failed");
        check("shell rc non-zero is a failure", ShellQuote.failed("rc=1"), "not failed");
        check("shell trailing rc non-zero is a failure",
                ShellQuote.failed("mkdir: Permission denied\nrc=1"), "not failed");
        check("mid-line rc token does not masquerade as exit code",
                !ShellQuote.failed("CLEAR pkg=a.b user=0 rc=0 out=Success\nDONE"), "failed");
        check("missing marker is not a su failure", ShellQuote.suRc("plain output")
                == Integer.MIN_VALUE, "marker found");
        check("audit tag keeps the status", "su=0".equals(ShellQuote.suRcTag("APPLY:DONE\nSU_RC=0")),
                ShellQuote.suRcTag("APPLY:DONE\nSU_RC=0"));
        check("audit tag names a refusal", "su=1".equals(ShellQuote.suRcTag("SU_RC=1")),
                ShellQuote.suRcTag("SU_RC=1"));
        check("audit tag admits an absent marker",
                "su=absent".equals(ShellQuote.suRcTag("plain output")),
                ShellQuote.suRcTag("plain output"));
        check("missing command is not a refusal", ShellQuote.suMissing(127)
                        && ShellQuote.suMissing(126) && !ShellQuote.suMissing(1)
                        && !ShellQuote.suMissing(0), "126/127 must read as missing");
    }

    /** The two root payloads are the most dangerous strings in the app; assert their shape. */
    private static void rootScriptsStayParameterisedAndBounded() {
        String restore = RootScript.restoreSsaid("10", "com.example.app");
        check("restore targets the user", restore.startsWith("U=10;"), restore);
        check("restore touches the ssaid table", restore.contains("settings_ssaid.xml"), restore);
        check("restore names the package", restore.contains("com.example.app"), restore);
        check("restore keeps a file backup", restore.contains("ssaid_file_$U.abx"), restore);
        check("restore replaces atomically", restore.contains("mv $W $F"), restore);
        check("restore reports its marker", restore.contains("echo aid-restored:$O"), restore);
        String random = RootScript.randomizeSsaid("10", "com.example.app");
        check("randomize verifies by read-back", random.contains("FAIL:verify"), random);
        check("randomize records the original", random.contains("ssaid_orig_$U"), random);
        check("payload has no unescaped quote", !random.contains("'"), random);
    }

    private static void shellQuoteEscapesAndValidates() {
        check("plain token accepted", ShellQuote.safeToken("Asia/Tokyo"), "rejected");
        check("locale list accepted", ShellQuote.safeToken("en-US,zh-SG"), "rejected");
        check("semicolon rejected", !ShellQuote.safeToken("x;reboot"), "accepted");
        check("backtick rejected", !ShellQuote.safeToken("x`id`"), "accepted");
        check("space rejected in token", !ShellQuote.safeToken("LG U+"), "accepted");
        check("carrier quoted", "'LG U+'".equals(ShellQuote.quote("LG U+")),
                ShellQuote.quote("LG U+"));
        check("single quote escaped", "'a'\\''b'".equals(ShellQuote.quote("a'b")),
                ShellQuote.quote("a'b"));
        check("package name accepted", ShellQuote.packageName("com.walter.claudewilson"),
                "rejected");
        check("package name with metachar rejected", !ShellQuote.packageName("a;reboot"),
                "accepted");
        check("numeric id", ShellQuote.numeric("10") && !ShellQuote.numeric("10;x"), "mixed");
        check("failure markers", ShellQuote.failed("FAIL:timezone")
                        && ShellQuote.failed("timeout: no answer")
                        && ShellQuote.failed("refused: unsafe")
                        && !ShellQuote.failed("APPLY:DONE"), "marker mismatch");
    }

    /**
     * Bounding output must not delete the verdict.
     *
     * <p>The first real run of the status button cut off at exactly 300 characters, which was
     * before {@code SU_RC=}: the payload had run as root and the screen could not say so. These
     * checks pin both ends of the bound.
     */
    private static void boundedOutputKeepsTheVerdict() {
        String fit = "==finject==\nnone\nSU_RC=0";
        check("fitting output is untouched", fit.equals(Output.bounded(fit, 2000)), fit);
        check("null output is empty", "".equals(Output.bounded(null, 10)), "not empty");

        StringBuilder body = new StringBuilder("==selfcheck==\n");
        for (int i = 0; i < 400; i++) {
            body.append("noise ").append(i).append('\n');
        }
        String longOut = body + "FAIL:verify\nSU_RC=1";
        String bounded = Output.bounded(longOut, 200);
        check("bound is respected", bounded.length() == 200, String.valueOf(bounded.length()));
        check("head survives", bounded.startsWith("==selfcheck=="), bounded);
        check("su status survives", bounded.endsWith("SU_RC=1"), bounded);
        check("last failure marker survives", bounded.contains("FAIL:verify"), bounded);
        check("the cut is visible", bounded.contains("chars]"), bounded);
        check("surviving status is still parsed", ShellQuote.suRc(bounded) == 1, bounded);
        check("the bounded run is still a failure", ShellQuote.failed(bounded), bounded);

        check("tiny bound keeps the tail", "def".equals(Output.bounded("abcdef", 3)),
                Output.bounded("abcdef", 3));
        check("zero bound disables bounding", "abcdef".equals(Output.bounded("abcdef", 0)),
                Output.bounded("abcdef", 0));
    }

    private static void unknownNeverAggregatesToPass() {
        Report report = Report.of(Arrays.asList(
                Finding.of("a", Layer.ENV_EVIDENCE, "", Status.PASS, Reason.OK, ""),
                Finding.of("b", Layer.ENV_EVIDENCE, "", Status.UNKNOWN, Reason.UNREADABLE, "")));
        check("unknown is not a pass", report.verdict() == Status.UNKNOWN,
                "verdict=" + report.verdict());
        check("incomplete scan is reported", !report.isComplete(), "isComplete()=true");
    }

    private static void duplicateProbeIdsRejected() {
        boolean rejected = false;
        try {
            Report.of(Arrays.asList(
                    Finding.of("dup", Layer.ENV_EVIDENCE, "", Status.PASS, Reason.OK, ""),
                    Finding.of("dup", Layer.ENV_EVIDENCE, "", Status.PASS, Reason.OK, "")));
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }
        check("duplicate probe id rejected", rejected, "Report.of accepted duplicates");
    }

    /**
     * Property test: an empty snapshot has nothing observable, so it cannot fail. SELinux and the
     * interface table have explicitly-normal unreadable results; everything else stays unknown.
     */
    private static void emptySnapshotYieldsNoPass() {
        Report report = ProbeRegistry.scan(Snapshot.builder().build());
        check("empty snapshot has only normal-unreadable passes",
                report.count(Status.PASS) == 2,
                "passes=" + report.count(Status.PASS) + " " + report.findings());
        check("empty snapshot has no failure", report.count(Status.FAIL) == 0,
                "failures=" + report.count(Status.FAIL));
        check("empty snapshot leaves the rest unknown",
                report.count(Status.UNKNOWN) == report.findings().size() - 2,
                report.summary());
    }

    private static void tablesParseCommentsAndPairs() {
        Tables tables = catalog();
        check("catalog version parsed", "selftest".equals(tables.version()), tables.version());
        check("path list parsed", tables.suPaths().size() == 2, tables.suPaths().toString());
        check("mcc table parsed", "kr".equals(tables.mccToIso().get("450")),
                tables.mccToIso().toString());
        check("carrier table parsed", "skt|sktelecom".equals(tables.carrierKeywords().get("45005")),
                tables.carrierKeywords().toString());
        check("keywords lower-cased", tables.packageKeywords().contains("magisk"),
                tables.packageKeywords().toString());
    }

    private static void targetRegistryIsDataDriven() {
        TargetSpec claude = TargetRegistry.byPackage("com.anthropic.claude");
        TargetSpec duet = TargetRegistry.byPackage("com.anthropic.aibo");
        TargetSpec chatgpt = TargetRegistry.byPackage("com.openai.chatgpt");
        check("claude registry entry", claude == TargetRegistry.CLAUDE);
        check("duet registry entry", duet == TargetRegistry.DUET
                && TargetRegistry.findById("duet") == TargetRegistry.DUET
                && TargetRegistry.all().size() == 3
                && TargetRegistry.primary().size() == 2
                && TargetRegistry.companions(TargetRegistry.CLAUDE).contains(TargetRegistry.DUET)
                && TargetRegistry.primaryOf(TargetRegistry.DUET) == TargetRegistry.CLAUDE
                && !TargetRegistry.DUET.configPath().equals(TargetRegistry.CLAUDE.configPath()));
        long buildUtc = PersonaSynth.syntheticBuildDateUtc("2025-11-05");
        check("synthetic build date utc deterministic",
                buildUtc > 1700000000L && buildUtc == PersonaSynth.syntheticBuildDateUtc("2025-11-05")
                        && PersonaSynth.syntheticBuildDateUtc("invalid") == 0L);
        check("chatgpt registry entry", chatgpt == TargetRegistry.CHATGPT);
        check("unknown package is not a target",
                TargetRegistry.byPackage("com.example.unknown") == null);
        check("unknown stored id falls back to claude",
                TargetRegistry.byId("removed-target") == TargetRegistry.CLAUDE);
        check("claude can arm hooks", claude != null && claude.hooksEnabled());
        check("claude has full local identity support",
                claude != null && claude.localIdentityWrites());
        check("chatgpt has environment hooks", chatgpt != null && chatgpt.hooksEnabled()
                && chatgpt.environmentWrites());
        check("chatgpt local identity is enabled",
                chatgpt != null && chatgpt.localIdentityWrites()
                        && !chatgpt.diagnosticOnly());
        check("chatgpt market uri follows its package",
                chatgpt != null && chatgpt.marketUri().endsWith("com.openai.chatgpt"));
        boolean rejected = false;
        try {
            new TargetSpec("../escape", "com.example.app", "x", "market://x", "", 1, null);
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }
        check("invalid target id rejected", rejected);
    }

    private static void targetConfigPathsAreDistinct() {
        check("claude config path",
                "/data/local/tmp/claudewilson/claude.json"
                        .equals(TargetRegistry.CLAUDE.configPath()));
        check("chatgpt config path",
                "/data/local/tmp/claudewilson/chatgpt.json"
                        .equals(TargetRegistry.CHATGPT.configPath()));
        check("per-target config paths differ",
                !TargetRegistry.CLAUDE.configPath()
                        .equals(TargetRegistry.CHATGPT.configPath()));
        check("legacy path is claude-only",
                !TargetRegistry.CLAUDE.legacyConfigPath().isEmpty()
                        && TargetRegistry.CHATGPT.legacyConfigPath().isEmpty());
    }

    private static void targetInventoryIsInformational() {
        TargetEvidence evidence = TargetEvidence.builder()
                .collected(true).installed(true).dataRequested(true).dataReadable(true)
                .version("1.2026.300").uid("10431").source("root")
                .store("shared_prefs").identityKind("segment").identityKind("firebase")
                .filesSeen(42).build();
        Snapshot snapshot = base().targetEvidence(evidence).build();
        Finding shape = new TargetShapeProbe().run(snapshot);
        Finding identity = new TargetIdentityProbe().run(snapshot);
        check("target shape is observed", shape.status() == Status.INFO,
                "shape=" + shape);
        check("identity inventory is informational", identity.status() == Status.INFO,
                "identity=" + identity);
        check("identity inventory is not trusted as a pass", identity.status() != Status.PASS,
                "identity=" + identity);
        check("identity inventory names the boundary",
                "file-names-only".equals(identity.detail().get("boundary")),
                identity.detail().toString());
    }

    private static void targetIntegrityBoundaryIsNeverAPass() {
        TargetEvidence evidence = TargetEvidence.builder()
                .collected(true).installed(true).dataRequested(true).dataReadable(true)
                .webViewStore(true).cookieStore(true).integrityKind("playintegrity").build();
        Snapshot snapshot = base().targetEvidence(evidence).build();
        Finding play = new TargetPlayIntegrityProbe().run(snapshot);
        check("play integrity token is not claimed",
                play.status() == Status.INFO && "not-attempted".equals(
                        play.detail().get("forgery")), "play=" + play);
        check("play integrity is never a pass", play.status() != Status.PASS, "play=" + play);

        Snapshot unreadable = base().targetEvidence(TargetEvidence.builder()
                .collected(true).installed(true).dataRequested(true).dataReadable(false).build())
                .build();
        Finding unknown = new TargetPlayIntegrityProbe().run(unreadable);
        check("unreadable local stores do not become no-store",
                unknown.status() == Status.UNKNOWN, "unknown=" + unknown);
    }

    private static void targetVpnViewIsInformational() {
        NetworkFacts network = new NetworkFacts(true, true, "", true,
                Arrays.asList("wlan0", "tun0"), Arrays.asList("10.0.0.2/24"),
                Text.of("127.0.0.1"), 7890, true);
        Snapshot snapshot = base().network(network)
                .targetEvidence(TargetEvidence.builder().collected(true).installed(true).build())
                .build();
        Finding vpn = new TargetVpnViewProbe().run(snapshot);
        check("target VPN view is informational", vpn.status() == Status.INFO, "vpn=" + vpn);
        check("target VPN view names client scope",
                "client-view-only".equals(vpn.detail().get("scope")), vpn.detail().toString());
    }

    private static void targetSuViewIsSeparate() {
        Snapshot hidden = base().targetEvidence(TargetEvidence.builder()
                .collected(true).installed(true).configPresent(true)
                .suView(TargetEvidence.SU_HIDDEN).build()).build();
        expect("target su hidden", new TargetSuViewProbe().run(hidden),
                Status.PASS, Reason.OK);

        Snapshot visible = base().targetEvidence(TargetEvidence.builder()
                .collected(true).installed(true).configPresent(true)
                .suView(TargetEvidence.SU_VISIBLE).build()).build();
        expect("target su visible", new TargetSuViewProbe().run(visible),
                Status.FAIL, Reason.PRESENT);

        Snapshot stale = base().targetEvidence(TargetEvidence.builder()
                .collected(true).installed(true).configPresent(false)
                .suView(TargetEvidence.SU_HIDDEN).build()).build();
        expect("stale self-check without payload", new TargetSuViewProbe().run(stale),
                Status.INFO, Reason.NOT_AVAILABLE);

        Snapshot unknown = base().targetEvidence(TargetEvidence.builder()
                .collected(true).installed(true).configPresent(true).build()).build();
        expect("target self-check absent", new TargetSuViewProbe().run(unknown),
                Status.INFO, Reason.NOT_AVAILABLE);
    }

    private static void rootArtifactPolicyIsNarrow() {
        check("su binary hidden", RootArtifactPolicy.hidden("/system/bin/su"));
        check("ksu tree hidden", RootArtifactPolicy.hidden("/data/adb/ksu/bin/ksud"));
        check("config dir hidden", RootArtifactPolicy.hidden("/data/local/tmp/claudewilson/claude.json"));
        check("legacy config hidden", RootArtifactPolicy.hidden("/data/local/tmp/persona.json"));
        check("legacy hookcheck hidden",
                RootArtifactPolicy.hidden("/data/data/com.anthropic.claude/files/hookcheck.txt"));
        check("legacy cw-hookcheck hidden",
                RootArtifactPolicy.hidden("/sdcard/Android/data/com.anthropic.claude/files/cw-hookcheck.main.txt"));
        check("legacy cw-telemetry hidden",
                RootArtifactPolicy.hidden("/data/data/com.anthropic.claude/cache/cw-telemetry/events.jsonl"));
        check("lookalike path kept", !RootArtifactPolicy.hidden("/system/bin/su2"));
        check("ordinary path kept", !RootArtifactPolicy.hidden("/system/bin/sh"));
        check("ordinary target file kept",
                !RootArtifactPolicy.hidden("/data/data/com.anthropic.claude/files/INSTALLATION"));
        check("su command hidden", RootArtifactPolicy.isSuCommand(new String[]{"su", "-c", "id"}));
        check("which su hidden", RootArtifactPolicy.isSuCommand("which su"));
        check("absolute su hidden", RootArtifactPolicy.isSuCommand("/system/bin/su -c id"));
        check("issue is not su", !RootArtifactPolicy.isSuCommand("issue"));
        check("sudo is not su", !RootArtifactPolicy.isSuCommand("sudo -i"));
        check("control app package hidden",
                RootArtifactPolicy.hiddenPackage("com.walter.claudewilson"));
        check("magisk package hidden",
                RootArtifactPolicy.hiddenPackage("com.topjohnwu.magisk"));
        check("lsposed package hidden",
                RootArtifactPolicy.hiddenPackage("org.lsposed.manager"));
        check("shizuku package hidden",
                RootArtifactPolicy.hiddenPackage("moe.shizuku.privileged.api"));
        check("target package kept",
                !RootArtifactPolicy.hiddenPackage("com.anthropic.claude"));
        check("play store package kept",
                !RootArtifactPolicy.hiddenPackage("com.android.vending"));
    }

    // ---- risk model --------------------------------------------------------------------

    private static void checkItemUnreadableIsUnknown() {
        CheckItem spec = testItem("x");
        RiskModel model = RiskModel.evaluate(Arrays.asList(spec),
                Collections.<CheckConstraint>emptyList());
        check("unread item stays unknown",
                model.item("x").verdict() == CheckItem.Verdict.UNKNOWN,
                model.item("x").toString());
        check("unread item keeps coverage reason",
                model.item("x").coverage() == CheckItem.Coverage.UNREADABLE,
                model.item("x").coverage().name());
        CheckItem noRecord = CheckItem.spec("nr", "identity", "logs", CheckItem.Writable.NO,
                "rerun-target", false, false, null, CheckItem.Coverage.NO_RECORD);
        check("blind coverage survives unreadable",
                noRecord.unreadable().coverage() == CheckItem.Coverage.NO_RECORD,
                noRecord.unreadable().coverage().name());
        check("observed value clears blind coverage",
                noRecord.withValue("US").coverage() == CheckItem.Coverage.OBSERVED,
                noRecord.withValue("US").coverage().name());

        CheckItem stale = testItem("stale").withValue("v").stale();
        RiskModel staleModel = RiskModel.evaluate(Arrays.asList(stale),
                Collections.<CheckConstraint>emptyList());
        check("stale item stays unknown",
                staleModel.item("stale").verdict() == CheckItem.Verdict.UNKNOWN,
                staleModel.item("stale").toString());
    }

    private static void checkConstraintSemantics() {
        Map<String, CheckItem> items = new LinkedHashMap<String, CheckItem>();
        items.put("locale", writableItem("locale").withValue("zh-Hans-CN"));
        items.put("product", writableItem("product").withValue("en-GB"));
        CheckConstraint language = CheckConstraint.of("language", "locale",
                CheckConstraint.Relation.SAME_LANGUAGE, "product").evaluate(items);
        check("en-GB is not zh", language.verdict() == CheckItem.Verdict.CONFLICT,
                language.detail());

        items.put("product", writableItem("product").withValue("zh_CN_#Hans"));
        CheckConstraint sameLanguage = CheckConstraint.of("language", "locale",
                CheckConstraint.Relation.SAME_LANGUAGE, "product").evaluate(items);
        check("zh variants share a language",
                sameLanguage.verdict() == CheckItem.Verdict.CONSISTENT,
                sameLanguage.detail());

        items.put("hint", writableItem("hint").withValue("JP"));
        CheckConstraint country = CheckConstraint.of("country", "locale",
                CheckConstraint.Relation.SAME_COUNTRY, "hint").evaluate(items);
        check("JP differs from CN", country.verdict() == CheckItem.Verdict.CONFLICT,
                country.detail());

        items.put("operator", testItem("operator").withValue("52501"));
        items.put("operator2", testItem("operator2").withValue("52501"));
        CheckConstraint equals = CheckConstraint.of("operator", "operator",
                CheckConstraint.Relation.EQUALS, "operator2").evaluate(items);
        check("operator equality", equals.verdict() == CheckItem.Verdict.CONSISTENT,
                equals.detail());

        CheckConstraint missing = CheckConstraint.of("missing", "absent",
                CheckConstraint.Relation.EQUALS, "operator").evaluate(items);
        check("missing constraint side is unknown",
                missing.verdict() == CheckItem.Verdict.UNKNOWN, missing.detail());

        Map<String, CheckItem> readOnly = new LinkedHashMap<String, CheckItem>();
        readOnly.put("a", testItem("a").withValue("x"));
        readOnly.put("b", testItem("b").withValue("y"));
        CheckConstraint boundary = CheckConstraint.of("readonly", "a",
                CheckConstraint.Relation.EQUALS, "b").evaluate(readOnly);
        check("read-only mismatch is a boundary",
                boundary.verdict() == CheckItem.Verdict.BOUNDARY, boundary.detail());
    }

    private static void riskModelConflictOutranksBoundary() {
        CheckItem boundary = CheckItem.spec("boundary", "test", "src",
                CheckItem.Writable.BOUNDARY, "cannot-change", true, false, null)
                .withValue("v");
        CheckItem bad = CheckItem.spec("bad", "test", "src", CheckItem.Writable.NO,
                "", false, false, "ok").withValue("no");
        CheckItem good = testItem("good").withValue("x");
        RiskModel model = RiskModel.evaluate(Arrays.asList(boundary, bad, good),
                Collections.<CheckConstraint>emptyList());
        check("boundary stays visible",
                model.item("boundary").verdict() == CheckItem.Verdict.BOUNDARY,
                model.item("boundary").toString());
        check("expected mismatch is conflict",
                model.item("bad").verdict() == CheckItem.Verdict.CONFLICT,
                model.item("bad").toString());
        check("good item is consistent",
                model.item("good").verdict() == CheckItem.Verdict.CONSISTENT,
                model.item("good").toString());
        check("conflict outranks boundary",
                model.verdict() == CheckItem.Verdict.CONFLICT, model.summary());
        RiskModel fixed = model.withValue("bad", "ok");
        check("withValue re-evaluates constraints",
                fixed.item("bad").verdict() == CheckItem.Verdict.CONSISTENT
                        && fixed.verdict() == CheckItem.Verdict.CONSISTENT,
                fixed.summary());
    }

    private static void chatGptChecklistCoversAnalysisChains() {
        List<CheckItem> specs = ChatGptChecklist.specs();
        check("checklist is broad", specs.size() >= 40, "size=" + specs.size());
        Set<String> ids = new LinkedHashSet<String>();
        Set<String> channels = new LinkedHashSet<String>();
        Map<String, CheckItem> byId = new LinkedHashMap<String, CheckItem>();
        for (CheckItem item : specs) {
            ids.add(item.id());
            channels.add(item.channel());
            byId.put(item.id(), item);
        }
        check("check ids are unique", ids.size() == specs.size(), "ids=" + ids.size());
        check("datadog play country is no-record", byId.get("sdk.datadog.play_country")
                        .coverage() == CheckItem.Coverage.NO_RECORD,
                String.valueOf(byId.get("sdk.datadog.play_country").coverage()));
        check("hcaptcha has no local record", byId.get("integrity.hcaptcha")
                        .coverage() == CheckItem.Coverage.NO_RECORD,
                String.valueOf(byId.get("integrity.hcaptcha").coverage()));
        check("cf ray is no-record", byId.get("transport.cf_ray")
                        .coverage() == CheckItem.Coverage.NO_RECORD,
                String.valueOf(byId.get("transport.cf_ray").coverage()));
        check("chatgpt has keystore module integrity item",
                byId.containsKey("integrity.keystore_module"));
        for (String channel : Arrays.asList("identity", "account", "integrity",
                "transport", "target", "system")) {
            check("channel present: " + channel, channels.contains(channel),
                    channels.toString());
        }
        check("constraints are broad", ChatGptChecklist.constraints().size() >= 15,
                "size=" + ChatGptChecklist.constraints().size());
    }

    private static void chatGptChecklistBuildsKnownModel() {
        Snapshot snapshot = base()
                .prop("persist.sys.locale", Text.of("zh-Hans-CN"))
                .prop("ro.product.locale", Text.of("en-GB"))
                .prop("ro.csc.sales_code", Text.of("WWA"))
                .prop("gsm.sim.operator.numeric", Text.of("52501"))
                .prop("gsm.sim.operator.iso-country", Text.of("sg"))
                .prop("gsm.operator.iso-country", Text.of("sg"))
                .prop("gsm.sim.operator.alpha", Text.of("SingTel"))
                .sim(new SimValues(Text.of("52501"), Text.of("sg"), Text.of("sg"),
                        Text.of("SingTel"), "sg", 8, 1))
                .androidId(Text.of("e78869c09b9f27ab"))
                .build();

        Map<String, String> data = new LinkedHashMap<String, String>();
        data.put("device_uuid", "fcf81b72-2c3d-4a80-894b-2b33161a6c8e");
        data.put("block_seed", "fcf81b72-2c3d-4a80-894b-2b33161a6c8e");
        data.put("segment_anonymous", "affa1795-aaa7-44a5-a9f0-ec56413ca2af");
        data.put("segment_user", "ua-fcf81b72-2c3d-4a80-894b-2b33161a6c8e");
        data.put("segment_device", "0d3e6a4c-2f1b-4c7e-9a51-7b8d2e4f6a10");
        data.put("statsig_stable", "fcf81b72-2c3d-4a80-894b-2b33161a6c8e");
        data.put("statsig_locale", "zh_CN");
        data.put("sentry_installation", "ab425eeec03d48f39c2de83505f0401a");
        data.put("sentry_device", "fcf81b72-2c3d-4a80-894b-2b33161a6c8e");
        data.put("datadog_anonymous", "3439add8-8e9b-44ac-b35c-31e5b89d6f84");
        data.put("firebase_fid", "cZaffpr1T82ndAHEqwCcbG");
        data.put("firebase_country", "CN");
        data.put("firebase_locale", "zh");
        data.put("firebase_mcc", "46001");
        data.put("firebase_tz", "28800");
        data.put("firebase_fingerprint", SAMSUNG_FINGERPRINT);
        data.put("datadog_play_country", "US");
        data.put("cf_ray", "SIN");
        data.put("account_handle", "ua-fcf81b72-2c3d-4a80-894b-2b33161a6c8e");
        data.put("country_hint", "JP");
        data.put("payload_cc_hint", "CN");
        data.put("playintegrity_prefix", "fcf81b72-2c3d-4a80-894b-2b33161a6c8e");
        data.put("playintegrity_ts", "6400");
        data.put("cfuvid", "4");
        data.put("oai_sc", "1");
        data.put("conv_key", "0");
        data.put("target_state", "running");
        data.put("target_app", "1.2026.300 (2630015)");
        data.put("build_parts", "samsung|dm3q|dm3qzhw|qcom|SM-S928B");
        data.put("payload_simname", "Telstra");
        data.put("payload_build_parts", "samsung|dm3q|dm3qzhw|qcom|SM-S928B");

        Map<String, String> hook = new LinkedHashMap<String, String>();
        hook.put("armed", "1");
        hook.put("cc_hint", "cn");
        hook.put("locale", "zh_CN");
        hook.put("tz", "Asia/Shanghai");
        hook.put("simop", "52501");
        hook.put("simiso", "sg");
        hook.put("aid", "e78869c09b9f27ab");
        hook.put("model", "SM-S928B");
        hook.put("fp", SAMSUNG_FINGERPRINT);
        hook.put("su_file", "hidden");
        hook.put("su_os", "hidden");
        hook.put("su_system", "hidden");

        RiskModel model = ChatGptChecklist.build(data, hook, snapshot, "Asia/Singapore",
                "US", 10000L, true);
        check("device uuid is consistent",
                model.item("device.uuid").verdict() == CheckItem.Verdict.CONSISTENT,
                model.item("device.uuid").toString());
        // Segment's deviceId is the DRM-derived id or its random fallback, not anonymousId.
        check("segment anonymous is an observation",
                model.item("sdk.segment.anonymous").verdict() == CheckItem.Verdict.CONSISTENT,
                model.item("sdk.segment.anonymous").toString());
        check("segment device id is independent",
                model.item("sdk.segment.device").verdict() == CheckItem.Verdict.CONSISTENT,
                model.item("sdk.segment.device").toString());
        check("cookie prefix stays a boundary",
                model.item("integrity.play_prefix").verdict() == CheckItem.Verdict.BOUNDARY,
                model.item("integrity.play_prefix").toString());
        check("cookie age is read", "1h".equals(model.item("integrity.play_age").value()),
                model.item("integrity.play_age").toString());
        check("firebase MCC is a boundary",
                model.item("sdk.firebase.mcc").verdict() == CheckItem.Verdict.BOUNDARY,
                model.item("sdk.firebase.mcc").toString());
        check("firebase timezone matches",
                model.item("sdk.firebase.tz").verdict() == CheckItem.Verdict.CONSISTENT,
                model.item("sdk.firebase.tz").toString());
        check("firebase country is a boundary",
                model.item("sdk.firebase.country").verdict() == CheckItem.Verdict.BOUNDARY,
                model.item("sdk.firebase.country").toString());
        check("published hint is observed",
                "CN".equals(model.item("target.payload.cc_hint").value()),
                model.item("target.payload.cc_hint").toString());
        check("published hint participates in conflicts",
                model.item("target.payload.cc_hint").verdict() == CheckItem.Verdict.CONFLICT,
                model.item("target.payload.cc_hint").toString());
        check("product locale is a boundary",
                model.item("system.product_locale").verdict() == CheckItem.Verdict.BOUNDARY,
                model.item("system.product_locale").toString());
        check("country hint conflicts",
                model.item("target.data.country_hint").verdict()
                        == CheckItem.Verdict.CONFLICT,
                model.item("target.data.country_hint").toString());
        check("play country is a boundary",
                model.item("account.play_country").verdict() == CheckItem.Verdict.BOUNDARY,
                model.item("account.play_country").toString());
        check("target timezone is a boundary",
                model.item("target.tz").verdict() == CheckItem.Verdict.BOUNDARY,
                model.item("target.tz").toString());
        check("target carrier is observed",
                "Telstra".equals(model.item("target.carrier").value()),
                model.item("target.carrier").toString());
        check("target build parts are observed",
                "samsung|dm3q|dm3qzhw|qcom|SM-S928B"
                        .equals(model.item("target.build_parts").value()),
                model.item("target.build_parts").toString());
        check("target app version is observed",
                "1.2026.300 (2630015)".equals(model.item("target.version").value()),
                model.item("target.version").toString());
        check("target su remains hidden",
                model.item("target.su").verdict() == CheckItem.Verdict.CONSISTENT,
                model.item("target.su").toString());
        check("model verdict is conflict",
                model.verdict() == CheckItem.Verdict.CONFLICT, model.summary());

        data.put("payload_locale", "en-AU");
        data.put("payload_tz", "Australia/Brisbane");
        data.put("payload_simop", "50501");
        data.put("payload_simiso", "au");
        data.put("payload_aid", "e78869c09b9f27ab");
        data.put("payload_build", "SM-S918B|" + SAMSUNG_FINGERPRINT);
        RiskModel preview = ChatGptChecklist.build(data, new LinkedHashMap<String, String>(),
                snapshot, "Australia/Brisbane", "US", 10000L, false);
        check("chatgpt next launch locale comes from payload",
                "en-AU".equals(preview.item("target.locale").value())
                        && "next-launch".equals(preview.item("target.locale").note()),
                preview.item("target.locale").toString());
        check("chatgpt next launch build comes from payload",
                ("SM-S918B|" + SAMSUNG_FINGERPRINT)
                        .equals(preview.item("target.build").value())
                        && !preview.item("target.build").isStale(),
                preview.item("target.build").toString());
    }

    private static void claudeChecklistCoversAnalysisChains() {
        List<CheckItem> specs = ClaudeChecklist.specs();
        check("claude checklist is broad", specs.size() >= 45, "size=" + specs.size());
        Set<String> ids = new LinkedHashSet<String>();
        Set<String> channels = new LinkedHashSet<String>();
        Map<String, CheckItem> byId = new LinkedHashMap<String, CheckItem>();
        for (CheckItem item : specs) {
            ids.add(item.id());
            channels.add(item.channel());
            byId.put(item.id(), item);
        }
        check("claude ids are unique", ids.size() == specs.size(), "ids=" + ids.size());
        for (String channel : Arrays.asList("identity", "account", "integrity",
                "transport", "target", "system")) {
            check("claude channel present: " + channel, channels.contains(channel),
                    channels.toString());
        }
        check("claude trusted device has a local reader",
                byId.get("account.trusted_device").coverage()
                        != CheckItem.Coverage.NOT_COVERED,
                String.valueOf(byId.get("account.trusted_device").coverage()));
        check("claude tls has a local reader",
                byId.get("integrity.tls").coverage() != CheckItem.Coverage.NOT_COVERED,
                String.valueOf(byId.get("integrity.tls").coverage()));
        check("claude play token is server only",
                byId.get("integrity.play_token").coverage()
                        == CheckItem.Coverage.SERVER_ONLY,
                String.valueOf(byId.get("integrity.play_token").coverage()));
        check("claude constraints are broad",
                ClaudeChecklist.constraints().size() >= 12,
                "size=" + ClaudeChecklist.constraints().size());
    }

    private static void claudeChecklistBuildsKnownModel() {
        Snapshot snapshot = claudeSnapshot();
        Map<String, String> data = claudeData();
        Map<String, String> hook = claudeHook();
        RiskModel model = ClaudeChecklist.build(data, hook, snapshot, "Asia/Tokyo",
                "JP", true);
        check("claude device id matches growthbook",
                model.item("device.id").verdict() == CheckItem.Verdict.CONSISTENT,
                model.item("device.id").toString());
        check("claude segment user is a boundary",
                model.item("sdk.segment.user").verdict() == CheckItem.Verdict.BOUNDARY,
                model.item("sdk.segment.user").toString());
        check("claude target locale is observed",
                "ja_JP".equals(model.item("target.locale").value()),
                model.item("target.locale").toString());
        check("claude target payload is observed",
                "JP".equals(model.item("target.payload.cc_hint").value()),
                model.item("target.payload.cc_hint").toString());
        check("claude su paths stay hidden",
                model.item("target.su.paths").verdict() == CheckItem.Verdict.CONSISTENT,
                model.item("target.su.paths").toString());
        check("claude su packages stay hidden",
                model.item("target.su.packages").verdict() == CheckItem.Verdict.CONSISTENT,
                model.item("target.su.packages").toString());
        check("claude su properties stay clean",
                model.item("target.su.properties").verdict() == CheckItem.Verdict.CONSISTENT,
                model.item("target.su.properties").toString());
        check("claude su mounts stay ro",
                model.item("target.su.mounts").verdict() == CheckItem.Verdict.CONSISTENT,
                model.item("target.su.mounts").toString());
        check("claude datadog is observed",
                "fed68761-decf-4fad-bc83-d35d7fd3e6c5"
                        .equals(model.item("sdk.datadog.anonymous").value()),
                model.item("sdk.datadog.anonymous").toString());
        check("claude organization is a boundary",
                model.item("account.organization").verdict() == CheckItem.Verdict.BOUNDARY,
                model.item("account.organization").toString());
        check("claude subscription is a boundary",
                model.item("account.subscription").verdict() == CheckItem.Verdict.BOUNDARY,
                model.item("account.subscription").toString());
        check("claude target version is observed",
                "1.261030.19 (26103019)".equals(model.item("target.version").value()),
                model.item("target.version").toString());
        CheckConstraint buildConstraint = constraint(model, "transport.build_parts");
        check("claude build parts match the transport metadata",
                buildConstraint != null
                        && buildConstraint.verdict() == CheckItem.Verdict.CONSISTENT,
                String.valueOf(buildConstraint));
        check("claude transport is a boundary",
                model.item("transport.datatransport.country").verdict()
                        == CheckItem.Verdict.BOUNDARY,
                model.item("transport.datatransport.country").toString());
        check("claude play country is a boundary",
                model.item("account.play_country").verdict() == CheckItem.Verdict.BOUNDARY,
                model.item("account.play_country").toString());
        check("claude trusted device is observed",
                "empty".equals(model.item("account.trusted_device").value())
                        && model.item("account.trusted_device").verdict()
                        == CheckItem.Verdict.BOUNDARY,
                model.item("account.trusted_device").toString());
        check("claude tls state is observed",
                "clean".equals(model.item("integrity.tls").value())
                        && model.item("integrity.tls").verdict()
                        == CheckItem.Verdict.CONSISTENT,
                model.item("integrity.tls").toString());
        check("claude model has no conflict",
                model.verdict() != CheckItem.Verdict.CONFLICT, model.summary());
    }

    private static void claudeChecklistDetectsIdentitySplit() {
        Snapshot snapshot = claudeSnapshot();
        Map<String, String> data = claudeData();
        data.put("growthbook_unit", "0e3f8a5c-1111-4b2c-9d3e-5f6a7b8c9d0e");
        RiskModel model = ClaudeChecklist.build(data, claudeHook(), snapshot, "Asia/Tokyo",
                "JP", true);
        check("claude identity split is a conflict",
                model.item("device.id").verdict() == CheckItem.Verdict.CONFLICT
                        && model.item("sdk.growthbook.unit").verdict()
                        == CheckItem.Verdict.CONFLICT,
                model.summary());
        check("claude split is actionable",
                model.verdict() == CheckItem.Verdict.CONFLICT, model.summary());
    }

    private static void claudeChecklistDetectsBuildSplit() {
        Map<String, String> data = claudeData();
        data.put("transport_build", "samsung|dm3q|dm3qzhw|qcom|SM-S918B");
        RiskModel model = ClaudeChecklist.build(data, claudeHook(), claudeSnapshot(),
                "Asia/Tokyo", "JP", true);
        CheckConstraint buildConstraint = constraint(model, "transport.build_parts");
        check("claude build split is visible",
                buildConstraint != null
                        && buildConstraint.verdict() == CheckItem.Verdict.BOUNDARY,
                String.valueOf(buildConstraint));
        check("claude build split shows both sides",
                !model.mismatchesFor("transport.datatransport.build_parts").isEmpty(),
                model.item("transport.datatransport.build_parts").toString());
    }

    private static void claudeChecklistDetectsFingerprintBuildSplit() {
        Map<String, String> data = claudeData();
        data.put("transport_build", "motorola|dm3q|dm3qzhw|qcom|moto g");
        RiskModel model = ClaudeChecklist.build(data, claudeHook(), claudeSnapshot(),
                "Asia/Tokyo", "JP", true);
        CheckConstraint split = constraint(model, "transport.fingerprint_build");
        check("claude fingerprint/build split is visible",
                split != null && split.verdict() == CheckItem.Verdict.BOUNDARY,
                String.valueOf(split));
        check("claude fingerprint/build split shows both sides",
                !model.mismatchesFor("transport.datatransport.fingerprint").isEmpty(),
                model.item("transport.datatransport.fingerprint").toString());
    }

    private static void claudeNextLaunchUsesPayload() {
        Map<String, String> data = claudeData();
        data.put("payload_locale", "en-AU");
        data.put("payload_tz", "Australia/Darwin");
        data.put("payload_simop", "50501");
        data.put("payload_simiso", "au");
        data.put("payload_simname", "Telstra");
        data.put("payload_aid", "e78869c09b9f27ab");
        data.put("payload_build", "SM-S918B|" + SAMSUNG_FINGERPRINT);
        data.put("payload_build_parts", "samsung|dm3q|dm3qzhw|qcom|SM-S918B");
        RiskModel model = ClaudeChecklist.build(data, new LinkedHashMap<String, String>(),
                claudeSnapshot(), "Australia/Darwin", "AU", false);
        check("claude next launch locale comes from payload",
                "en-AU".equals(model.item("target.locale").value())
                        && "next-launch".equals(model.item("target.locale").note()),
                model.item("target.locale").toString());
        check("claude next launch build comes from payload",
                ("SM-S918B|" + SAMSUNG_FINGERPRINT)
                        .equals(model.item("target.build").value())
                        && !model.item("target.build").isStale(),
                model.item("target.build").toString());
    }

    private static void claudeChecklistFlagsRootEvidence() {
        Map<String, String> hook = claudeHook();
        hook.put("su_paths", "3/10");
        hook.put("su_props", "danger");
        RiskModel model = ClaudeChecklist.build(claudeData(), hook, claudeSnapshot(),
                "Asia/Tokyo", "JP", true);
        check("claude root path hit is a conflict",
                model.item("target.su.paths").verdict() == CheckItem.Verdict.CONFLICT,
                model.item("target.su.paths").toString());
        check("claude root property hit is a conflict",
                model.item("target.su.properties").verdict() == CheckItem.Verdict.CONFLICT,
                model.item("target.su.properties").toString());
    }

    private static void claudeStoppedTargetIsStale() {
        Map<String, String> data = claudeData();
        data.put("target_state", "stopped");
        Map<String, String> hook = new LinkedHashMap<String, String>();
        RiskModel model = ClaudeChecklist.build(data, hook, claudeSnapshot(), "Asia/Tokyo",
                "JP", false);
        check("stopped target su paths are stale",
                model.item("target.su.paths").isStale(),
                model.item("target.su.paths").toString());
        check("stopped target su packages are stale",
                model.item("target.su.packages").isStale(),
                model.item("target.su.packages").toString());
        check("stopped target su properties are stale",
                model.item("target.su.properties").isStale(),
                model.item("target.su.properties").toString());
        check("stopped target su mounts are stale",
                model.item("target.su.mounts").isStale(),
                model.item("target.su.mounts").toString());
        check("stopped target network view is stale",
                model.item("target.network_view").isStale(),
                model.item("target.network_view").toString());

        Map<String, String> old = claudeHook();
        old.remove("selfcheck");
        RiskModel oldModel = ClaudeChecklist.build(claudeData(), old, claudeSnapshot(),
                "Asia/Tokyo", "JP", true);
        check("old self-check format is stale, not unreadable",
                oldModel.item("target.su.paths").isStale(),
                oldModel.item("target.su.paths").toString());
    }

    private static void claudeMissingSegmentUserIsNoRecord() {
        Map<String, String> data = claudeData();
        data.remove("segment_user");
        data.put("segment_user_absent", "1");
        RiskModel model = ClaudeChecklist.build(data, claudeHook(), claudeSnapshot(),
                "Asia/Tokyo", "JP", true);
        check("segment user missing is no record",
                model.item("sdk.segment.user").coverage()
                        == CheckItem.Coverage.NO_RECORD,
                model.item("sdk.segment.user").toString());
    }

    private static Snapshot claudeSnapshot() {
        return base()
                .prop("persist.sys.locale", Text.of("ja-JP"))
                .prop("ro.product.locale", Text.of("ja-JP"))
                .prop("ro.csc.sales_code", Text.of("DCM"))
                .prop("ro.build.tags", Text.of("release-keys"))
                .prop("gsm.sim.operator.numeric", Text.of("44010"))
                .prop("gsm.sim.operator.iso-country", Text.of("jp"))
                .prop("gsm.operator.iso-country", Text.of("jp"))
                .prop("gsm.sim.operator.alpha", Text.of("NTT DOCOMO"))
                .sim(new SimValues(Text.of("44010"), Text.of("jp"), Text.of("jp"),
                        Text.of("NTT DOCOMO"), "jp", 10, 1))
                .androidId(Text.of("e78869c09b9f27ab"))
                .build();
    }

    private static Map<String, String> claudeData() {
        Map<String, String> data = new LinkedHashMap<String, String>();
        data.put("device_id", "d0e3f8a5-1111-4b2c-9d3e-5f6a7b8c9d0e");
        data.put("growthbook_unit", "d0e3f8a5-1111-4b2c-9d3e-5f6a7b8c9d0e");
        data.put("segment_anonymous", "2a4c4369-de0d-4565-a5fa-d6050121be60");
        data.put("segment_user", "ua-d0e3f8a5-1111-4b2c-9d3e-5f6a7b8c9d0e");
        data.put("segment_device", "2a4c4369-de0d-4565-a5fa-d6050121be60");
        data.put("sift_installation", "89fbee203af24964a2a4359c8118d91a");
        data.put("sift_fingerprint",
                "d8a85653326d7dffa34344759ae9b1a860e66e616a95a5169d1dfa079be2322e");
        data.put("sentry_installation", "13dcfaf8-b426-4adc-d9da-efd948bd9bde");
        data.put("datadog_anonymous", "fed68761-decf-4fad-bc83-d35d7fd3e6c5");
        data.put("firebase_fid", "ffSgH8J9RbGXusy3bSSQYA");
        data.put("account_handle", "d0e3f8a5-1111-4b2c-9d3e-5f6a7b8c9d0e");
        data.put("account_plan", "pro");
        data.put("account_organization", "c701a1b6-5de5-4548-941b-c820c023a77e");
        data.put("account_subscription", "claude_pro");
        data.put("trusted_device", "empty");
        data.put("tls_exposed", "clean");
        data.put("installer", "com.android.vending");
        data.put("transport_country", "JP");
        data.put("transport_locale", "ja");
        data.put("transport_mcc", "44010");
        data.put("transport_tz", "32400");
        data.put("transport_fingerprint", SAMSUNG_FINGERPRINT);
        data.put("transport_build", "samsung|dm3q|dm3qzhw|qcom|SM-S928B");
        data.put("cfuvid", "1");
        data.put("session", "1");
        data.put("payload_cc_hint", "JP");
        data.put("target_app", "1.261030.19 (26103019)");
        data.put("target_state", "running");
        return data;
    }

    private static Map<String, String> claudeHook() {
        Map<String, String> hook = new LinkedHashMap<String, String>();
        hook.put("pid", "4242");
        hook.put("armed", "1");
        hook.put("selfcheck", "2");
        hook.put("res_locale", "ja_JP");
        hook.put("locale", "ja_JP");
        hook.put("tz", "Asia/Tokyo");
        hook.put("simop", "44010");
        hook.put("simiso", "jp");
        hook.put("simname", "NTT DOCOMO");
        hook.put("aid", "e78869c09b9f27ab");
        hook.put("manufacturer", "samsung");
        hook.put("device", "dm3q");
        hook.put("product", "dm3qzhw");
        hook.put("hardware", "qcom");
        hook.put("model", "SM-S928B");
        hook.put("fp", SAMSUNG_FINGERPRINT);
        hook.put("su_paths", "0/10");
        hook.put("su_packages", "0/17");
        hook.put("su_props", "clean");
        hook.put("su_mounts", "0/7");
        hook.put("ifaces", "wlan0");
        hook.put("proxy", "none");
        return hook;
    }

    private static CheckConstraint constraint(RiskModel model, String id) {
        for (CheckConstraint check : model.constraints()) {
            if (check.id().equals(id)) {
                return check;
            }
        }
        return null;
    }

    private static CheckItem testItem(String id) {
        return CheckItem.spec(id, "test", "src", CheckItem.Writable.NO, "",
                false, false, null);
    }

    private static CheckItem writableItem(String id) {
        return CheckItem.spec(id, "test", "src", CheckItem.Writable.YES, "",
                false, false, null);
    }

    // ---- fixtures ----------------------------------------------------------------------

    private static Tables catalog() {
        Map<String, String> raw = new LinkedHashMap<String, String>();
        raw.put(Tables.SU_PATHS, "# catalog selftest\n/sbin/su\n/system/bin/su\n");
        raw.put(Tables.RW_DIRS, "/system\n/sbin\n/etc\n");
        raw.put(Tables.MCC, "450=kr\n310=us\n");
        raw.put(Tables.CARRIERS, "45005=skt|sktelecom\n");
        raw.put(Tables.PACKAGE_KEYWORDS, "magisk\nfrida\n");
        raw.put(Tables.LABEL_KEYWORDS, "root\n");
        raw.put(Tables.EMULATOR_SIGNATURES, "goldfish\nranchu\nsdk_gphone\nemulator\n");
        raw.put(Tables.VENDOR_WORDS, "samsung\npixel\ngoogle\nmotorola\nmoto\nxiaomi\nredmi\n");
        raw.put(Tables.VENDOR_FAMILIES, "pixel=google\nmoto=motorola\nredmi=xiaomi\n");
        raw.put(Tables.ROOT_PACKAGES, "com.example.magisk\ncom.example.rootcloak\n");
        raw.put(Tables.MODERN_PACKAGES, "me.weishu.kernelsu\n");
        raw.put(Tables.LEAKED_CAS, LEAKED_CA + "\n");
        return Tables.parse(raw);
    }

    private static BuildValues samsung() {
        return BuildValues.builder()
                .manufacturer("samsung")
                .brand("samsung")
                .model("SM-S928B")
                .device("dm3q")
                .product("dm3qzhw")
                .type("user")
                .buildId("UP1A.231005.007")
                .incremental("S928BXXU4CXK1")
                .display("UP1A.231005.007.S928BXXU4CXK1")
                .fingerprint(SAMSUNG_FINGERPRINT)
                .tags("release-keys")
                .time(1730000000000L)
                .build();
    }

    private static Snapshot.Builder base() {
        return Snapshot.builder().tables(catalog()).buildValues(samsung())
                .capturedAt(1730000000000L);
    }

    private static Mount mount(String source, String mountPoint, String fsType, String options) {
        return new Mount(source, mountPoint, fsType, options);
    }

    // ---- synthetic location ------------------------------------------------------------

    private static void geoTableResolvesZoneAndCentre() {
        String text = "# iso|city|lat|lng|zone\n"
                + "us||39.8283|-98.5795|\n"
                + "us|New York|40.7128|-74.0060|America/New_York\n"
                + "zz|Broken|91.0000|0.0000|\n"
                + "zz|Broken|0.0000|181.0000|Bad/Zone\n";
        GeoTable table = GeoTable.parse(text);
        check("geo: one country centre", table.centers() == 1, "centers=" + table.centers());
        check("geo: one zone row", table.zones() == 1, "zones=" + table.zones());
        GeoTable.Point zone = table.point("us", "America/New_York");
        check("geo: zone wins", zone != null && "New York".equals(zone.city)
                && Math.abs(zone.latitude - 40.7128d) < 1.0E-9d, String.valueOf(zone));
        GeoTable.Point centre = table.point("us", "America/Chicago");
        check("geo: country centre falls back", centre != null && centre.city.isEmpty()
                && Math.abs(centre.longitude + 98.5795d) < 1.0E-9d, String.valueOf(centre));
        check("geo: unknown iso is null", table.point("xx", null) == null);
        check("geo: invalid rows skipped", table.point("zz", "Bad/Zone") == null);
    }

    private static void geoTableSearchesAndFindsNearest() {
        String text = "us||39.8283|-98.5795|\n"
                + "us|New York|40.7128|-74.0060|America/New_York\n"
                + "jp|Tokyo|35.6762|139.6503|Asia/Tokyo\n";
        GeoTable table = GeoTable.parse(text);
        check("geo search: city", table.search("new", 5).size() == 1
                && "New York".equals(table.search("new", 5).get(0).city));
        check("geo search: iso", !table.search("us", 5).isEmpty());
        GeoTable.Point near = table.nearest(35.7d, 139.7d);
        check("geo nearest: Tokyo", near != null && "Tokyo".equals(near.city));
    }

    private static void mapProjectionRoundTrips() {
        double[][] points = {{0, 0}, {35.6762, 139.6503}, {-33.8688, 151.2093},
                {51.5074, -0.1278}, {-45, 179.9}};
        for (double[] point : points) {
            double lat = MapProjection.latitudeAt(MapProjection.y(point[0]));
            double lng = MapProjection.longitudeAt(MapProjection.x(point[1]));
            check("map projection roundtrip", Math.abs(lat - point[0]) < 1.0E-9d
                    && Math.abs(lng - point[1]) < 1.0E-9d, lat + "," + lng);
        }
        check("map projection clamps latitude", MapProjection.latitudeAt(0.0d)
                == MapProjection.MAX_LATITUDE);
        check("map projection wraps longitude",
                Math.abs(MapProjection.longitudeAt(1.0d) + 180.0d) < 1.0E-9d);
    }

    private static void permissionFactsDistinguishStates() {
        PermissionFacts facts = new PermissionFacts.Builder()
                .put("location.fine", true, false)
                .put("location.coarse", true, true)
                .approximate("location.fine")
                .put("calendar", false, false)
                .appOp("location.fine", "ignore")
                .readable(true)
                .build();
        check("permission: readable", facts.readable());
        check("permission: approximate", facts.state("location.fine")
                == PermissionFacts.State.APPROXIMATE);
        check("permission: granted", facts.state("location.coarse")
                == PermissionFacts.State.GRANTED);
        check("permission: not requested", facts.state("calendar")
                == PermissionFacts.State.NOT_REQUESTED);
        check("permission: appops", "ignore".equals(facts.appOp("location.fine")));
        check("permission: empty unreadable", !PermissionFacts.EMPTY.readable());
    }

    private static void locationFactsExposeModeAndNoCoordinates() {
        LocationFacts facts = new LocationFacts.Builder()
                .mode(LocationFacts.Mode.HIGH)
                .providers("gps,network")
                .gps(true)
                .network(true)
                .mock(false)
                .readable(true)
                .build();
        check("location facts: mode label", "high-accuracy".equals(facts.modeLabel()));
        check("location facts: providers", facts.gps() && facts.network());
        check("location facts: no coordinate API",
                !hasMethod(LocationFacts.class, "latitude")
                        && !hasMethod(LocationFacts.class, "longitude"));
    }

    private static boolean hasMethod(Class<?> type, String name) {
        try {
            type.getMethod(name);
            return true;
        } catch (NoSuchMethodException e) {
            return false;
        }
    }

    private static void wifiAndBleProfilesAreDeterministic() {
        java.util.List<WifiProfile.Ap> first = WifiProfile.forRegion(
                35.6762d, 139.6503d, "Tokyo", 42L, 8);
        java.util.List<WifiProfile.Ap> second = WifiProfile.forRegion(
                35.6762d, 139.6503d, "Tokyo", 42L, 8);
        check("wifi: deterministic size",
                first.size() == second.size() && first.size() >= 3,
                first.size() + "/" + second.size());
        check("wifi: deterministic bssid",
                first.get(1).bssid.equals(second.get(1).bssid));
        check("wifi: one connected", first.get(0).connected);
        check("wifi: valid bssid",
                first.get(0).bssid.matches("([0-9A-F]{2}:){5}[0-9A-F]{2}"));
        check("wifi: json shape", WifiProfile.json(first).startsWith("[{")
                && WifiProfile.json(first).endsWith("}]"));
        java.util.List<BleProfile.Device> ble = BleProfile.forRegion(42L, 4);
        check("ble: deterministic size", ble.size() >= 2, "size=" + ble.size());
        check("ble: valid address",
                ble.get(0).address.matches("([0-9A-F]{2}:){5}[0-9A-F]{2}"));
        check("ble: json shape", BleProfile.json(ble).contains("\"rssi\":"));
        java.util.List<WifiProfile.Ap> otherWifi = WifiProfile.forRegion(
                35.6762d, 139.6503d, "Tokyo", 43L, 8);
        java.util.Set<String> firstBssid = new java.util.HashSet<>();
        for (WifiProfile.Ap ap : first) {
            firstBssid.add(ap.bssid);
        }
        boolean sharedBssid = false;
        for (WifiProfile.Ap ap : otherWifi) {
            if (firstBssid.contains(ap.bssid)) {
                sharedBssid = true;
            }
        }
        check("wifi: different seed has different bssids", !sharedBssid);
        java.util.List<BleProfile.Device> otherBle = BleProfile.forRegion(43L, 4);
        java.util.Set<String> firstBle = new java.util.HashSet<>();
        for (BleProfile.Device device : ble) {
            firstBle.add(device.address);
        }
        boolean sharedBle = false;
        for (BleProfile.Device device : otherBle) {
            if (firstBle.contains(device.address)) {
                sharedBle = true;
            }
        }
        check("ble: different seed has different addresses", !sharedBle);
        profileIdentityIsFieldBased();
    }

    private static void profileIdentityIsFieldBased() {
        String[] pixel = {"Pixel 9", "Google", "google", "Pixel 9", "tokay", "tokay"};
        String[] samsung = {"Galaxy S24U", "samsung", "samsung", "SM-S928B", "e3q", "e3q"};
        String a = ProfileIdentity.of(pixel);
        String b = ProfileIdentity.of(pixel);
        check("identity: stable by fields", a.equals(b));
        check("identity: model changes identity",
                !a.equals(ProfileIdentity.of(samsung)));
        check("identity: key is short hex",
                ProfileIdentity.key(a).matches("[0-9a-f]{16}"));
        check("identity: unknown fallback",
                "unknown".equals(ProfileIdentity.of(null)));
        check("identity: usable only with fields",
                ProfileIdentity.usable(a)
                        && !ProfileIdentity.usable(ProfileIdentity.of(null))
                        && !ProfileIdentity.usable(ProfileIdentity.of(new String[0])));
    }

    private static void checklistsIncludePermissionRows() {
        boolean claude = false;
        for (CheckItem item : ClaudeChecklist.specs()) {
            claude |= "permission.location.fine".equals(item.id())
                    && "permission".equals(item.channel());
        }
        boolean chatgpt = false;
        for (CheckItem item : ChatGptChecklist.specs()) {
            chatgpt |= "location.appops".equals(item.id());
        }
        check("checklists: claude permission row", claude);
        check("checklists: chatgpt location row", chatgpt);
    }

    private static void locationPayloadIsSelfContained() {
        String json = LocationPayload.json(true, 35.6762d, 139.6503d, 42L, "Tokyo");
        String expected = "{\"enabled\":true,\"latitude\":35.6762,\"longitude\":139.6503,"
                + "\"seed\":42,\"city\":\"Tokyo\"}";
        check("location payload: exact shape", expected.equals(json), json);
        String escaped = LocationPayload.json(false, 0.0d, 0.0d, -1L, "A\"B\\C");
        check("location payload: escapes city",
                escaped.contains("\"city\":\"A\\\"B\\\\C\"}"), escaped);
    }

    private static void locationPlanStaysInsideItsRadius() {
        LocationPlan plan = new LocationPlan(35.6762d, 139.6503d, 42L, false);
        LocationFix first = plan.fix(1700000000000L, 1234567890123L);
        LocationFix second = plan.fix(1700000000000L, 1234567890123L);
        check("location: deterministic coordinates",
                first.latitude == second.latitude && first.longitude == second.longitude,
                first.latitude + "," + first.longitude);
        double north = (first.latitude - 35.6762d) * 111320.0d;
        double east = (first.longitude - 139.6503d) * 111320.0d
                * Math.cos(Math.toRadians(35.6762d));
        double distance = Math.hypot(north, east);
        check("location: jitter inside profile radius", distance <= 5.01d,
                "distance=" + distance);
        check("location: profile accuracy band",
                first.accuracy >= 3.99f && first.accuracy <= 5.2f,
                "accuracy=" + first.accuracy);
        check("location: altitude/speed present",
                first.hasAltitude && first.hasSpeed);
        check("location: satellite count in range",
                first.satellites >= 8 && first.satellites <= 24,
                "sat=" + first.satellites);
        check("location: clocks copied", first.timeMillis == 1700000000000L
                && first.elapsedRealtimeNanos == 1234567890123L);
    }

    private static void coarseLocationSnapsAndDropsMotion() {
        LocationPlan plan = new LocationPlan(35.6762d, 139.6503d, 42L, true);
        LocationFix fix = plan.fix(1700000000000L, 1234567890123L);
        check("coarse: no altitude", !fix.hasAltitude);
        check("coarse: no speed", !fix.hasSpeed);
        check("coarse: no bearing", !fix.hasBearing);
        check("coarse: accuracy at least 3 km", fix.accuracy >= 3000.0f,
                "accuracy=" + fix.accuracy);
        double north = (fix.latitude - 35.6762d) * 111320.0d;
        double east = (fix.longitude - 139.6503d) * 111320.0d
                * Math.cos(Math.toRadians(35.6762d));
        double distance = Math.hypot(north, east);
        check("coarse: snapped no farther than 3.5 km", distance <= 3500.0d,
                "distance=" + distance);
    }

    private static void locationPlanRejectsImpossibleCoordinates() {
        check("location: valid point", LocationPlan.valid(0.0d, 0.0d));
        check("location: latitude bound", !LocationPlan.valid(90.1d, 0.0d));
        check("location: longitude bound", !LocationPlan.valid(0.0d, -180.1d));
        check("location: NaN rejected", !LocationPlan.valid(Double.NaN, 0.0d));
        boolean rejected = false;
        try {
            new LocationPlan(91.0d, 0.0d, 0L, false);
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }
        check("location: constructor rejects", rejected);
    }

    private static void checklistsIncludeIpv6SpoofAndLinkFallback() {
        boolean claudeV6 = false;
        for (CheckItem item : ClaudeChecklist.specs()) {
            claudeV6 |= "target.ipv6_spoof".equals(item.id());
        }
        boolean chatgptV6 = false;
        for (CheckItem item : ChatGptChecklist.specs()) {
            chatgptV6 |= "target.ipv6_spoof".equals(item.id());
        }
        check("checklists: claude ipv6_spoof row", claudeV6);
        check("checklists: chatgpt ipv6_spoof row", chatgptV6);

        Map<String, String> data = new LinkedHashMap<String, String>();
        data.put("target_installed", "true");
        data.put("target_running", "true");
        Map<String, String> hook = new LinkedHashMap<String, String>();
        hook.put("armed", "1");
        hook.put("iface_ips", "192.168.1.25,");
        hook.put("link_addrs", "wlan0|192.168.1.25/24,2003:d4:8f12:3a01::7/64,");
        hook.put("ipv6_spoof", "2003:d4:8f12:3a01::7");
        RiskModel gptModel = ChatGptChecklist.build(
                data, hook, base().build(), "Europe/Berlin", "DE", 1700000000000L, true);
        CheckItem netItem = gptModel.item("target.network_addresses");
        CheckItem spoofItem = gptModel.item("target.ipv6_spoof");
        check("chatgpt link_addrs fallback populates global v6",
                netItem != null && netItem.value() != null
                        && netItem.value().contains("2003:d4:8f12:3a01::7"),
                netItem == null ? "null" : netItem.value());
        check("chatgpt ipv6_spoof item read",
                spoofItem != null && "2003:d4:8f12:3a01::7".equals(spoofItem.value()),
                spoofItem == null ? "null" : spoofItem.value());
    }

    // ---- Android 13-17 persona synthesis & cross-generation coherence ------------------

    private static void personaSynthVaryIsIsomorphic() {
        String[] pixel = {"Pixel 9", "Google", "google", "Pixel 9", "tokay", "tokay",
                "tokay", "tokay",
                "google/tokay/tokay:15/AP3A.241005.015/12270533:user/release-keys",
                "AP3A.241005.015", "12270533", "15", "35", "2024-10-05"};
        String[] oneplus = {"OnePlus 12", "OnePlus", "OnePlus", "CPH2581", "OP5959L1",
                "CPH2581EE", "qcom", "kalama",
                "OnePlus/CPH2581EE/OP5959L1:15/UKQ1.230924.001/R.1e31d5:user/release-keys",
                "UKQ1.230924.001", "R.1e31d5", "15", "35", "2024-10-05"};
        for (long seed = 1L; seed <= 25L; seed++) {
            String[] p = PersonaSynth.cross(pixel, seed);
            check("aosp .015 suffix stays 3 digits (seed=" + seed + ")",
                    p[9].matches("AP3A\\.241005\\.\\d{3}"), p[9]);
            check("pixel incremental stays 8 digits (seed=" + seed + ")",
                    p[10].matches("[1-9]\\d{7}"), p[10]);

            String[] s = PersonaSynth.cross(SAMSUNG_ROW, seed);
            check("samsung build id preserves dots/case/digits (seed=" + seed + ")",
                    s[9].matches("AP3A\\.240905\\.01\\d\\.[A-Z]\\d"), s[9]);
            check("samsung incremental keeps uppercase/digit classes (seed=" + seed + ")",
                    s[10].matches("S928BXXS5[A-Z]{3}\\d"), s[10]);

            String[] op = PersonaSynth.cross(oneplus, seed);
            check("oneplus R.1e31d5 stays lowercase hex (seed=" + seed + ")",
                    op[10].matches("R\\.1e[0-9a-f]{4}"), op[10]);
            check("oneplus build id keeps .001 numeric suffix (seed=" + seed + ")",
                    op[9].matches("UKQ1\\.230924\\.\\d{3}"), op[9]);
        }
    }

    private static void personaSynthAlignsAcrossApi33To37() {
        String[] pixelTemplate = {"Pixel 9 Pro", "Google", "google", "Pixel 9 Pro",
                "caiman", "caiman", "caiman", "caiman",
                "google/caiman/caiman:15/AP3A.241005.015/12270533:user/release-keys",
                "AP3A.241005.015", "12270533", "15", "35", "2024-10-05"};
        int[] sdks = {33, 34, 35, 36, 37};
        String[] releases = {"13", "14", "15", "16", "17"};
        String[] prefixes = {"TQ3A", "AP2A", "AP3A", "BP3A", "CP1A"};
        int[] minYears = {2023, 2024, 2024, 2025, 2026};
        int[] maxYears = {2023, 2024, 2025, 2026, 2026};

        for (int i = 0; i < sdks.length; i++) {
            int sdk = sdks[i];
            String rel = releases[i];
            String[] aligned = PersonaSynth.alignToHostSdk(pixelTemplate, sdk, rel, 700L + i);
            check("align api " + sdk + ": sdk anchored",
                    String.valueOf(sdk).equals(aligned[12]), aligned[12]);
            check("align api " + sdk + ": release anchored",
                    rel.equals(aligned[11]), aligned[11]);
            check("align api " + sdk + ": fingerprint release segment",
                    aligned[8].contains(":" + rel + "/"), aligned[8]);
            check("align api " + sdk + ": build prefix",
                    aligned[9].startsWith(prefixes[i] + "."), aligned[9]);
            check("align api " + sdk + ": security patch format",
                    aligned[13].matches("\\d{4}-\\d{2}-\\d{2}"), aligned[13]);
            int year = Integer.parseInt(aligned[13].substring(0, 4));
            check("align api " + sdk + ": security patch year valid",
                    year >= minYears[i] && year <= maxYears[i], aligned[13]);
            String idYm = "20" + aligned[9].substring(5, 7) + "-" + aligned[9].substring(7, 9);
            check("align api " + sdk + ": build ID and patch share YYYY-MM",
                    aligned[13].startsWith(idYm + "-"), aligned[9] + " vs " + aligned[13]);

            BuildValues bv = fromRow(aligned).toBuilder()
                    .release(aligned[11])
                    .sdkInt(sdk)
                    .sdkIntFull(sdk >= 36 ? sdk * 100000 : 0)
                    .build();
            Snapshot snapshot = base().buildValues(bv).build();
            expect("align api " + sdk + ": passes fingerprint coherence",
                    new FingerprintCoherenceProbe().run(snapshot), Status.PASS, Reason.OK);
        }

        // Also verify Samsung suffix (.A2) is preserved across API remapping (e.g. 35 -> 36).
        String[] samsung36 = PersonaSynth.alignToHostSdk(SAMSUNG_ROW, 36, "16", 99L);
        check("samsung api 36 preserves .A2 suffix",
                samsung36[9].startsWith("BP3A.") && samsung36[9].endsWith(".A2"), samsung36[9]);
        check("samsung api 36 fingerprint carries :16/",
                samsung36[8].contains(":16/BP3A."), samsung36[8]);
    }

    private static void fingerprintCoherenceDetectsCrossGenMismatches() {
        BuildValues coherent16 = BuildValues.builder()
                .manufacturer("Google")
                .brand("google")
                .model("Pixel 10 Pro")
                .device("blazer")
                .product("blazer")
                .type("user")
                .buildId("BP3A.250905.014")
                .incremental("13873947")
                .display("BP3A.250905.014")
                .fingerprint("google/blazer/blazer:16/BP3A.250905.014/13873947:user/release-keys")
                .tags("release-keys")
                .release("16")
                .sdkInt(36)
                .sdkIntFull(3600000)
                .time(1757000000000L)
                .build();
        expect("coherent Android 16 build passes",
                new FingerprintCoherenceProbe().run(base().buildValues(coherent16).build()),
                Status.PASS, Reason.OK);

        // fp.release (:16/) vs Build.VERSION.RELEASE (15)
        Snapshot fpRelMismatch = base()
                .buildValues(coherent16.toBuilder().release("15").sdkInt(35).sdkIntFull(0).build())
                .build();
        expect("fingerprint release mismatch fails",
                new FingerprintCoherenceProbe().run(fpRelMismatch),
                Status.FAIL, Reason.INCONSISTENT);

        // SDK_INT (35) vs Build.VERSION.RELEASE (16)
        Snapshot sdkRelMismatch = base()
                .buildValues(coherent16.toBuilder().sdkInt(35).sdkIntFull(0).build())
                .build();
        expect("sdk_int vs release mismatch fails",
                new FingerprintCoherenceProbe().run(sdkRelMismatch),
                Status.FAIL, Reason.INCONSISTENT);

        // SDK_INT (35) vs SDK_INT_FULL (3600000)
        Snapshot sdkFullMismatch = base()
                .buildValues(coherent16.toBuilder().sdkInt(35).sdkIntFull(3600000).build())
                .build();
        expect("sdk_int vs sdk_int_full mismatch fails",
                new FingerprintCoherenceProbe().run(sdkFullMismatch),
                Status.FAIL, Reason.INCONSISTENT);

        // Empty release field, but sdk_int (36) disagrees with fingerprint release (:14/)
        Snapshot fpSdkMismatch = base()
                .buildValues(samsung().toBuilder().sdkInt(36).build())
                .build();
        expect("sdk_int vs fingerprint release mismatch fails",
                new FingerprintCoherenceProbe().run(fpSdkMismatch),
                Status.FAIL, Reason.INCONSISTENT);
    }

    private static void propCoherenceDetectsSdkAndReleaseMismatches() {
        BuildValues bv16 = samsung().toBuilder()
                .release("16")
                .sdkInt(36)
                .sdkIntFull(3600001)
                .build();
        Snapshot coherent = base()
                .buildValues(bv16)
                .prop("ro.build.version.release", Text.of("16"))
                .prop("ro.build.version.release_or_codename", Text.of("16"))
                .prop("ro.build.version.sdk", Text.of("36"))
                .prop("ro.build.version.sdk_full", Text.of("36.1"))
                .build();
        expect("coherent sdk/sdk_full/release props pass",
                new PropCoherenceProbe().run(coherent), Status.PASS, Reason.OK);

        // ro.build.version.sdk disagrees with Build.VERSION.SDK_INT
        Snapshot sdkMismatch = base()
                .buildValues(bv16)
                .prop("ro.build.version.sdk", Text.of("35"))
                .build();
        expect("ro.build.version.sdk mismatch fails",
                new PropCoherenceProbe().run(sdkMismatch), Status.FAIL, Reason.INCONSISTENT);

        // ro.build.version.sdk_full disagrees with SDK_INT_FULL
        Snapshot sdkFullMismatch = base()
                .buildValues(bv16)
                .prop("ro.build.version.sdk_full", Text.of("36.0"))
                .build();
        expect("ro.build.version.sdk_full minor mismatch fails",
                new PropCoherenceProbe().run(sdkFullMismatch), Status.FAIL, Reason.INCONSISTENT);

        // ro.build.version.sdk_full disagrees with SDK_INT when sdkIntFull is unset
        Snapshot sdkFullVsSdk = base()
                .buildValues(samsung().toBuilder().sdkInt(35).build())
                .prop("ro.build.version.sdk_full", Text.of("36.0"))
                .build();
        expect("ro.build.version.sdk_full vs sdk_int mismatch fails",
                new PropCoherenceProbe().run(sdkFullVsSdk), Status.FAIL, Reason.INCONSISTENT);

        // ro.build.version.release_or_codename disagrees with ro.build.version.release
        Snapshot relCodenameMismatch = base()
                .buildValues(bv16)
                .prop("ro.build.version.release", Text.of("16"))
                .prop("ro.build.version.release_or_codename", Text.of("15"))
                .build();
        expect("ro.build.version.release_or_codename mismatch fails",
                new PropCoherenceProbe().run(relCodenameMismatch),
                Status.FAIL, Reason.INCONSISTENT);

        // Developer preview build where codename != REL should not false-positive
        Snapshot preview = base()
                .buildValues(samsung().toBuilder().release("17").sdkInt(37).build())
                .prop("ro.build.version.release", Text.of("17"))
                .prop("ro.build.version.codename", Text.of("CinnamonBun"))
                .prop("ro.build.version.release_or_codename", Text.of("CinnamonBun"))
                .prop("ro.build.version.sdk", Text.of("37"))
                .build();
        expect("preview codename release_or_codename passes",
                new PropCoherenceProbe().run(preview), Status.PASS, Reason.OK);

        // target.sdk checklist row reads self-check fields
        Map<String, String> hook = claudeHook();
        hook.put("sdk_int", "36");
        hook.put("sdk_int_full", "3600000");
        hook.put("release", "16");
        hook.put("sdk_prop", "36");
        hook.put("sdk_full_prop", "36.0");
        RiskModel claudeModel = ClaudeChecklist.build(claudeData(), hook, claudeSnapshot(),
                "Asia/Tokyo", "JP", true);
        CheckItem sdkItem = claudeModel.item("target.sdk");
        check("claude target.sdk populated",
                sdkItem != null && sdkItem.value() != null
                        && sdkItem.value().contains("API 36 (Android 16)")
                        && sdkItem.value().contains("full=3600000"),
                sdkItem == null ? "null" : sdkItem.value());
    }

    private static void auditedBaselinesDetectVersionDrift() {
        String raw = "# comment\n\nclaude=26111319|1.261113.19\nchatgpt=2600100|1.2026.272\n"
                + "bad_line_no_eq\nbad_code=abc|1.0\nzero=0|0.0\n";
        Map<String, AuditedBaselines.Baseline> map = AuditedBaselines.parse(raw);
        check("audited baselines count", map.size() == 2, "got=" + map.size());
        AuditedBaselines.Baseline claude = map.get("claude");
        check("claude baseline parsed",
                claude != null && claude.versionCode() == 26111319L
                        && "1.261113.19".equals(claude.versionName()),
                claude == null ? "null" : claude.versionCode() + "|" + claude.versionName());

        check("same versionCode matches",
                AuditedBaselines.assess(true, 26111319L, "1.261113.19", claude)
                        == AuditedBaselines.Drift.MATCHED);
        check("higher versionCode is UPDATED",
                AuditedBaselines.assess(true, 26111400L, "1.261114.0", claude)
                        == AuditedBaselines.Drift.UPDATED);
        check("lower versionCode is OLDER",
                AuditedBaselines.assess(true, 26111200L, "1.261112.0", claude)
                        == AuditedBaselines.Drift.OLDER);
        check("missing baseline is UNAUDITED",
                AuditedBaselines.assess(true, 26111319L, "1.261113.19", null)
                        == AuditedBaselines.Drift.UNAUDITED);
        check("uninstalled target is UNKNOWN",
                AuditedBaselines.assess(false, 26111319L, "1.261113.19", claude)
                        == AuditedBaselines.Drift.UNKNOWN);
        check("fallback versionName match when code=0",
                AuditedBaselines.assess(true, 0L, "1.261113.19", claude)
                        == AuditedBaselines.Drift.MATCHED);
        check("fallback versionName mismatch when code=0 is UPDATED",
                AuditedBaselines.assess(true, 0L, "1.261114.0", claude)
                        == AuditedBaselines.Drift.UPDATED);

        String[] s25 = PersonaSynth.socFor("samsung", "SM-S938B", "pa3q", "qcom", "sun");
        check("S25U SoC is QTI SM8750",
                "QTI".equals(s25[0]) && "SM8750".equals(s25[1]) && "SM-S938B".equals(s25[2]),
                Arrays.toString(s25));
        String[] s23 = PersonaSynth.socFor("samsung", "SM-S918B", "dm3q", "qcom", "kalama");
        check("S23U SoC is QTI SM8550",
                "QTI".equals(s23[0]) && "SM8550".equals(s23[1]), Arrays.toString(s23));
        String[] s24 = PersonaSynth.socFor("samsung", "SM-S928B", "e3q", "qcom", "kalama");
        check("S24U SoC is QTI SM8650",
                "QTI".equals(s24[0]) && "SM8650".equals(s24[1]), Arrays.toString(s24));
        String[] p9 = PersonaSynth.socFor("Google", "Pixel 9 Pro", "caiman", "caiman", "caiman");
        check("Pixel 9 Pro SoC is Google Tensor G4",
                "Google".equals(p9[0]) && "Tensor G4".equals(p9[1]) && "GR83Y".equals(p9[2]),
                Arrays.toString(p9));
        String[] a55 = PersonaSynth.socFor("samsung", "SM-A556E", "a55x", "s5e8845", "erd8845");
        check("Galaxy A55 SoC is Samsung Exynos 1480",
                "Samsung".equals(a55[0]) && "Exynos 1480".equals(a55[1]), Arrays.toString(a55));
        String[] n2a = PersonaSynth.socFor("Nothing", "A142", "Aerodactyl", "mt6886", "mt6886");
        check("Nothing 2a SoC is Mediatek MT6886",
                "Mediatek".equals(n2a[0]) && "MT6886".equals(n2a[1]), Arrays.toString(n2a));

        String ad1 = PersonaSynth.advertisingId("fedcba9876543210");
        String ad1Again = PersonaSynth.advertisingId("fedcba9876543210");
        String ad2 = PersonaSynth.advertisingId("0123456789abcdef");
        check("advertisingId is valid UUIDv4",
                ad1.matches("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"),
                ad1);
        check("advertisingId is deterministic", ad1.equals(ad1Again), ad1 + " vs " + ad1Again);
        check("advertisingId differs across seeds", !ad1.equals(ad2), ad1 + " vs " + ad2);
        check("advertisingId empty for blank seed", PersonaSynth.advertisingId("  ").isEmpty());
    }

    private static void simPolicyEnforcesRestrictedCatalogAndDualSimSafety() {
        Map<String, String> raw = new LinkedHashMap<String, String>();
        raw.put(Tables.MCC, "234=gb\n310=us\n412=af\n440=jp\n450=kr\n454=hk\n460=cn\n734=ve\n");
        raw.put(Tables.CARRIERS, "23410=O2 - UK|giffgaff\n44010=docomo\n");
        raw.put(Tables.RESTRICTED_REGIONS,
                "# catalog 2026-11-19\n"
                + "cn=all|460,461|China Mainland\n"
                + "hk=all|454|Hong Kong\n"
                + "ru=all|250|Russia\n"
                + "af=claude|412|Afghanistan\n"
                + "ve=chatgpt|734|Venezuela\n");
        Tables tables = Tables.parse(raw);

        // 1. Non-restricted UK giffgaff physical SIM -> preserved.
        SimPolicy.Decision uk = SimPolicy.evaluate(tables, "claude", true,
                "23410", "gb", "giffgaff", "giffgaff",
                Collections.singletonList("23410"), Collections.singletonList("gb"));
        check("UK giffgaff preserved", uk.preserveRealSim && uk.simEligible
                && SimPolicy.REASON_PRESERVED.equals(uk.reason)
                && "gb".equals(uk.resolvedIso) && "giffgaff".equals(uk.resolvedCarrier),
                uk.reason + "/" + uk.resolvedIso + "/" + uk.resolvedCarrier);

        // 2. Placeholder carrier ("No service") cleanly falls back to display name.
        SimPolicy.Decision ukNoSvc = SimPolicy.evaluate(tables, "chatgpt", true,
                "23410", "gb", "No service", "giffgaff",
                Collections.singletonList("23410"), Collections.singletonList("gb"));
        check("No-service placeholder falls back to display name",
                ukNoSvc.preserveRealSim && "giffgaff".equals(ukNoSvc.resolvedCarrier),
                ukNoSvc.resolvedCarrier);

        // 3. Restricted China SIM (46000) with stale spoofed ISO "kr" -> STILL restricted!
        SimPolicy.Decision cnStale = SimPolicy.evaluate(tables, "claude", true,
                "46000", "kr", "CMCC", "CMCC",
                Collections.singletonList("46000"), Collections.singletonList("kr"));
        check("China MCC with stale kr ISO stays restricted",
                !cnStale.preserveRealSim && !cnStale.simEligible
                        && SimPolicy.REASON_RESTRICTED_SIM.equals(cnStale.reason)
                        && "cn".equals(cnStale.resolvedIso),
                cnStale.reason + "/" + cnStale.resolvedIso);

        // 4. Dual-SIM: UK giffgaff active alongside active China CMCC -> denied (peer slot).
        SimPolicy.Decision dualLeak = SimPolicy.evaluate(tables, "claude", true,
                "23410", "gb", "giffgaff", "giffgaff",
                Arrays.asList("46000", "23410"), Arrays.asList("cn", "gb"));
        check("Dual-SIM with active CN peer denies preservation",
                !dualLeak.preserveRealSim && !dualLeak.simEligible
                        && SimPolicy.REASON_RESTRICTED_PEER.equals(dualLeak.reason),
                dualLeak.reason);

        // 5. Target-scoped restrictions: af restricted on claude, ve restricted on chatgpt.
        SimPolicy.Decision afClaude = SimPolicy.evaluate(tables, "claude", true,
                "41201", "af", "AWCC", "AWCC", null, null);
        SimPolicy.Decision veChatgpt = SimPolicy.evaluate(tables, "chatgpt", true,
                "73401", "ve", "Digitel", "Digitel", null, null);
        SimPolicy.Decision veClaude = SimPolicy.evaluate(tables, "claude", true,
                "73401", "ve", "Digitel", "Digitel", null, null);
        check("AF restricted for claude", !afClaude.preserveRealSim
                && SimPolicy.REASON_RESTRICTED_SIM.equals(afClaude.reason), afClaude.reason);
        check("VE restricted for chatgpt", !veChatgpt.preserveRealSim
                && SimPolicy.REASON_RESTRICTED_SIM.equals(veChatgpt.reason), veChatgpt.reason);
        check("VE eligible for claude", veClaude.preserveRealSim, veClaude.reason);

        // 6. User opt-out disables preservation even on an eligible SIM.
        SimPolicy.Decision optOut = SimPolicy.evaluate(tables, "claude", false,
                "44010", "jp", "docomo", "docomo", null, null);
        check("Opt-out disables preservation while keeping simEligible=true",
                !optOut.preserveRealSim && optOut.simEligible
                        && SimPolicy.REASON_DISABLED.equals(optOut.reason),
                optOut.reason);

        // 7. Missing catalog fails closed.
        SimPolicy.Decision noCat = SimPolicy.evaluate(Tables.EMPTY, "claude", true,
                "23410", "gb", "giffgaff", "giffgaff", null, null);
        check("Empty catalog fails closed",
                !noCat.preserveRealSim && SimPolicy.REASON_MISSING_CATALOG.equals(noCat.reason),
                noCat.reason);

        // 8. No SIM fails closed.
        SimPolicy.Decision noSim = SimPolicy.evaluate(tables, "claude", true,
                "", "", "", "", null, null);
        check("No SIM fails closed",
                !noSim.preserveRealSim && SimPolicy.REASON_NO_SIM.equals(noSim.reason),
                noSim.reason);
    }

    private static void personaMatchEngineDetectsLeaksTaintAndDrift() {
        Map<String, String> raw = new LinkedHashMap<String, String>();
        raw.put(Tables.MCC, "234=gb\n310=us\n460=cn\n454=hk\n");
        raw.put(Tables.RESTRICTED_REGIONS,
                "# catalog 2026-11-19\n"
                + "cn=all|460,461|China Mainland\n"
                + "hk=all|454|Hong Kong\n");
        Tables tables = Tables.parse(raw);

        PersonaMatchEngine.PersonaSnapshot expected = new PersonaMatchEngine.PersonaSnapshot(
                1L, "claude", "0", 2000L,
                "us", "23410", "gb", "giffgaff", true, "23410", "gb",
                "Europe/London", 0, true, "en-GB",
                "Pixel 9 Pro", "Google", "caiman", "caiman", "caiman",
                "google/caiman/caiman:15/AP3A", "AP3A", "35",
                "0123456789abcdef", "2a00:23c8::/48", "us", "London", "dig1");

        // 1. Clean 100% match including keepRealSim allowing simIso ("gb") on country.
        List<PersonaMatchEngine.UploadRecord> cleanRecs = Arrays.asList(
                new PersonaMatchEngine.UploadRecord("country", "gb", "Firelog", 1500L, 1900L, 2, 1L),
                new PersonaMatchEngine.UploadRecord("mcc_mnc", "23410", "Firelog", 1500L, 1900L, 2, 1L),
                new PersonaMatchEngine.UploadRecord("locale", "en_GB", "Firelog", 1500L, 1900L, 1, 1L),
                new PersonaMatchEngine.UploadRecord("tz_offset", "3600s", "Firelog", 1500L, 1900L, 1, 1L),
                new PersonaMatchEngine.UploadRecord("model", "Pixel 9 Pro", "Firelog", 1500L, 1900L, 1, 1L),
                new PersonaMatchEngine.UploadRecord("firebase_fid",
                        "c9d4e812-7a01-4c88-b310-6f82a4e910dc", "Firebase", 1500L, 1900L, 1, 1L));
        PersonaMatchEngine.MatchReport cleanReport = PersonaMatchEngine.evaluate(
                tables, "claude", expected, cleanRecs);
        check("Clean report scores 100%",
                cleanReport.matchPercent == 100 && cleanReport.leakCount == 0
                        && cleanReport.taintedCount == 0 && cleanReport.driftCount == 0,
                cleanReport.matchPercent + "% leaks=" + cleanReport.leakCount
                        + " drift=" + cleanReport.driftCount);

        // 2. Historical CN leak + tainted old ID + clean rotated ID + device drift.
        String oldFid = "8f3a1c09-4e2b-4d91-9a11-7b2c9e03f118";
        String freshSeg = "e71a9b04-2d13-48f7-88a1-33d91f20b881";
        List<PersonaMatchEngine.UploadRecord> mixedRecs = Arrays.asList(
                new PersonaMatchEngine.UploadRecord("mcc_mnc", "23410", "Firelog", 3000L, 4000L, 1, 1L),
                new PersonaMatchEngine.UploadRecord("mcc_mnc", "46000", "Firelog", 1000L, 2000L, 3, 0L),
                new PersonaMatchEngine.UploadRecord("model", "SM-S938B", "Firelog", 1000L, 4000L, 2, 1L),
                new PersonaMatchEngine.UploadRecord("tz_offset", "28800", "Firelog", 1000L, 4000L, 1, 1L),
                new PersonaMatchEngine.UploadRecord("firebase_fid", oldFid, "Firebase", 1000L, 4000L, 5, 1L),
                new PersonaMatchEngine.UploadRecord("segment_anonymous", freshSeg, "Segment", 3000L, 4000L, 1, 1L));
        PersonaMatchEngine.MatchReport mixed = PersonaMatchEngine.evaluate(
                tables, "claude", expected, mixedRecs);
        check("Historical 46000 escalates mcc_mnc to RESTRICTED_LEAK",
                mixed.leakCount == 1 && mixed.latestRestrictedLeakAt == 2000L,
                "leaks=" + mixed.leakCount + " at=" + mixed.latestRestrictedLeakAt);
        check("Old firebase_fid predating leak is TAINTED_IDENTITY",
                mixed.taintedCount == 1, "tainted=" + mixed.taintedCount);
        check("Device model + tz_offset mismatches counted as DRIFT",
                mixed.driftCount == 2, "drift=" + mixed.driftCount);
        check("Most severe row (RESTRICTED_LEAK) pinned first",
                !mixed.rows.isEmpty()
                        && PersonaMatchEngine.VERDICT_RESTRICTED_LEAK.equals(mixed.rows.get(0).verdict)
                        && "mcc_mnc".equals(mixed.rows.get(0).fieldKey),
                mixed.rows.isEmpty() ? "empty" : mixed.rows.get(0).fieldKey + "/" + mixed.rows.get(0).verdict);
        check("Second row is TAINTED_IDENTITY (firebase_fid) with masked prefix",
                mixed.rows.size() >= 2
                        && PersonaMatchEngine.VERDICT_TAINTED_IDENTITY.equals(mixed.rows.get(1).verdict)
                        && "8f3a1c09...".equals(mixed.rows.get(1).maskedLatestValue),
                mixed.rows.size() < 2 ? "short" : mixed.rows.get(1).maskedLatestValue);

        // 3. Exported Markdown masks full UUID when maskIds=true.
        String mdMasked = PersonaMatchEngine.exportMarkdown(mixed, expected, true);
        check("Masked markdown hides full UUID and includes prefix",
                mdMasked.contains("8f3a1c09...") && !mdMasked.contains(oldFid)
                        && mdMasked.contains("RESTRICTED_LEAK"),
                "md len=" + mdMasked.length());

        // 4. Objective mode (expected=null) decouples Ledger from active persona/region switches:
        //    multi-value hardware history produces zero DRIFT & accurate distinctValueCount,
        //    while objective RESTRICTED_LEAK & TAINTED_IDENTITY still trigger.
        List<PersonaMatchEngine.UploadRecord> objRecs = Arrays.asList(
                new PersonaMatchEngine.UploadRecord("model", "SM-S938B", "Firelog", 3000L, 4000L, 2, 1L),
                new PersonaMatchEngine.UploadRecord("model", "Pixel 9 Pro", "Firelog", 1000L, 2000L, 1, 0L),
                new PersonaMatchEngine.UploadRecord("mcc_mnc", "23410", "Firelog", 3000L, 4000L, 1, 1L),
                new PersonaMatchEngine.UploadRecord("mcc_mnc", "46000", "Firelog", 1000L, 2000L, 3, 0L),
                new PersonaMatchEngine.UploadRecord("firebase_fid", oldFid, "Firebase", 1000L, 4000L, 5, 1L));
        PersonaMatchEngine.MatchReport obj = PersonaMatchEngine.evaluate(
                tables, "claude", null, objRecs);
        PersonaMatchEngine.FieldRow objModel = null;
        for (PersonaMatchEngine.FieldRow row : obj.rows) {
            if ("model".equals(row.fieldKey)) {
                objModel = row;
            }
        }
        String objMd = PersonaMatchEngine.exportObjectiveMarkdown(obj, "claude", "0", true);
        check("Objective Ledger evaluates multi-value fields without persona drift",
                obj.driftCount == 0 && obj.unobservedCount == 0
                        && obj.leakCount == 1 && obj.taintedCount == 1
                        && obj.multiValueCount == 2
                        && objModel != null && objModel.distinctValueCount == 2
                        && PersonaMatchEngine.VERDICT_MATCH.equals(objModel.verdict)
                        && objMd.contains("| Values |") && !objMd.contains("| Expected |")
                        && objMd.contains("RECORDED") && !objMd.contains("DRIFT")
                        && objMd.contains("8f3a1c09...") && !objMd.contains(oldFid),
                "drift=" + obj.driftCount + " multi=" + obj.multiValueCount);
        check("parseOffsetSeconds handles seconds and UTC strings",
                Integer.valueOf(28800).equals(PersonaMatchEngine.parseOffsetSeconds("28800"))
                        && Integer.valueOf(-18000).equals(PersonaMatchEngine.parseOffsetSeconds("UTC-5"))
                        && Integer.valueOf(19800).equals(PersonaMatchEngine.parseOffsetSeconds("+05:30")),
                "offset parse");
    }

    private static void bodyguardPolicyAndDiagnosticClassifierWork() {
        check("Bodyguard mode defaults to OBSERVE",
                BodyguardPolicy.MODE_OBSERVE.equals(BodyguardPolicy.normalizeMode(null))
                        && BodyguardPolicy.MODE_OBSERVE.equals(BodyguardPolicy.normalizeMode("bogus"))
                        && BodyguardPolicy.MODE_BLOCK_KILL.equals(
                                BodyguardPolicy.normalizeMode(BodyguardPolicy.MODE_BLOCK_KILL)),
                "mode normalization");

        List<BodyguardPolicy.SignalEntry> entries = Arrays.asList(
                new BodyguardPolicy.SignalEntry("meta:country", BodyguardPolicy.GATE_TELEMETRY_KEY,
                        BodyguardPolicy.STATUS_HOOKED, "TelephonyHooks", "26111719", false),
                new BodyguardPolicy.SignalEntry("prop:ro.ril.oem.imei", BodyguardPolicy.GATE_SYS_PROP,
                        BodyguardPolicy.STATUS_CUSTOM, "user", "26111719", true),
                new BodyguardPolicy.SignalEntry("api:TelephonyManager.getImei",
                        BodyguardPolicy.GATE_TRIPWIRE_API, BodyguardPolicy.STATUS_TRIPWIRE,
                        "BodyguardHooks", "26111719", false));
        check("Filter CUSTOM returns only user-whitelisted entries",
                BodyguardPolicy.filter(entries, "CUSTOM", "").size() == 1,
                "custom filter");
        check("Filter by query matches key case-insensitively",
                BodyguardPolicy.filter(entries, "ALL", "IMEI").size() == 2,
                "query filter");
        Map<String, Integer> counts = BodyguardPolicy.gateCounts(entries);
        check("Gate counts covers all 8 gates",
                counts.size() == 8
                        && Integer.valueOf(0).equals(counts.get(BodyguardPolicy.GATE_IP_FLIP))
                        && Integer.valueOf(1).equals(counts.get(BodyguardPolicy.GATE_TELEMETRY_KEY))
                        && Integer.valueOf(1).equals(counts.get(BodyguardPolicy.GATE_SYS_PROP))
                        && Integer.valueOf(1).equals(counts.get(BodyguardPolicy.GATE_TRIPWIRE_API))
                        && Integer.valueOf(0).equals(counts.get(BodyguardPolicy.GATE_EGRESS_HOST)),
                counts.toString());

        // Classify a real ClaudeChecklist model into 6 orthogonal dimensions.
        RiskModel claudeModel = ClaudeChecklist.build(
                Collections.<String, String>emptyMap(),
                Collections.<String, String>emptyMap(),
                base().build(), "Europe/London", "GB", false);
        Map<String, DiagnosticClassifier.DimensionGroup> dims =
                DiagnosticClassifier.classify(claudeModel);
        check("DiagnosticClassifier produces all 6 dimensions",
                dims.size() == 6
                        && !dims.get(DiagnosticClassifier.DIM_STEALTH).entries.isEmpty()
                        && !dims.get(DiagnosticClassifier.DIM_INTEGRITY).entries.isEmpty()
                        && !dims.get(DiagnosticClassifier.DIM_NETLOC).entries.isEmpty()
                        && !dims.get(DiagnosticClassifier.DIM_IDENTITY).entries.isEmpty()
                        && !dims.get(DiagnosticClassifier.DIM_ACCOUNT).entries.isEmpty()
                        && !dims.get(DiagnosticClassifier.DIM_PERMS).entries.isEmpty(),
                dims.keySet().toString());
        boolean hasExcluded = false;
        for (DiagnosticClassifier.DimensionGroup g : dims.values()) {
            for (DiagnosticClassifier.Entry e : g.entries) {
                if (e.item.id().startsWith("transport.datatransport.")
                        || "system.sim_operator".equals(e.item.id())
                        || "target.sdk".equals(e.item.id())
                        || "target.locale".equals(e.item.id())) {
                    hasExcluded = true;
                }
            }
        }
        check("DiagnosticClassifier excludes duplicated region, Firelog and target preview fields",
                !hasExcluded);
        check("Zero-residue unread self-check items do not trigger false Stealth warnings",
                dims.get(DiagnosticClassifier.DIM_STEALTH).warnCount == 0,
                "stealth warns=" + dims.get(DiagnosticClassifier.DIM_STEALTH).warnCount);

        // Clean stopped-process stale self-check snapshots must not trigger false amber warnings,
        // while a genuine stale root finding must still escalate to RISK.
        Map<String, String> cleanStaleSelf = new LinkedHashMap<String, String>();
        cleanStaleSelf.put("su_paths", "0/10");
        cleanStaleSelf.put("su_packages", "0/17");
        cleanStaleSelf.put("su_props", "clean");
        cleanStaleSelf.put("su_mounts", "0/7");
        cleanStaleSelf.put("net_view", "clean");
        cleanStaleSelf.put("iface_ips", "192.168.1.2");
        cleanStaleSelf.put("ipv6_spoof", "2405:dc00:8000::1");
        RiskModel stoppedClean = ClaudeChecklist.build(
                Collections.<String, String>emptyMap(), cleanStaleSelf,
                base().build(), "Australia/Melbourne", "AU", false);
        Map<String, DiagnosticClassifier.DimensionGroup> stoppedDims =
                DiagnosticClassifier.classify(stoppedClean);
        check("Clean stale self-check items on stopped target stay silent without false warnings",
                stoppedDims.get(DiagnosticClassifier.DIM_STEALTH).warnCount == 0
                        && stoppedDims.get(DiagnosticClassifier.DIM_STEALTH).riskCount == 0
                        && stoppedDims.get(DiagnosticClassifier.DIM_NETLOC).warnCount == 0,
                "stealthW=" + stoppedDims.get(DiagnosticClassifier.DIM_STEALTH).warnCount
                        + " netlocW=" + stoppedDims.get(DiagnosticClassifier.DIM_NETLOC).warnCount);

        Map<String, String> dirtyStaleSelf = new LinkedHashMap<String, String>(cleanStaleSelf);
        dirtyStaleSelf.put("su_paths", "2/10");
        RiskModel stoppedDirty = ClaudeChecklist.build(
                Collections.<String, String>emptyMap(), dirtyStaleSelf,
                base().build(), "Australia/Melbourne", "AU", false);
        Map<String, DiagnosticClassifier.DimensionGroup> dirtyDims =
                DiagnosticClassifier.classify(stoppedDirty);
        check("Genuine stale root finding still escalates to RISK when target is stopped",
                dirtyDims.get(DiagnosticClassifier.DIM_STEALTH).riskCount >= 1,
                "stealthR=" + dirtyDims.get(DiagnosticClassifier.DIM_STEALTH).riskCount);

        // Hard-boundary audit regression: verify build_tags, T2-linked boot/attestation,
        // installer, selinux, strongbox, play_store/gms, tls, location.mock, permissions,
        // and retained server-only boundaries.
        Map<String, String> cleanData = new LinkedHashMap<String, String>();
        cleanData.put("tls_exposed", "clean");
        cleanData.put("installer", "com.android.vending");
        cleanData.put("keystore_module",
                "module=tricky_store_dir keybox=present claude=missing gms=listed vboot=green tee_broken=false kb_state=aosp-sw");
        Snapshot lockedNativeSnap = lockedBoot(platformBase())
                .prop("ro.build.tags", Text.of("release-keys"))
                .selinuxEnforce(Text.of("Enforcing"))
                .location(new LocationFacts.Builder()
                        .mode(LocationFacts.Mode.OFF)
                        .mock(false)
                        .readable(true)
                        .build())
                .build();
        Map<String, DiagnosticClassifier.DimensionGroup> nativeDims = DiagnosticClassifier.classify(
                ClaudeChecklist.build(cleanData, Collections.<String, String>emptyMap(),
                        lockedNativeSnap, "Australia/Melbourne", "AU", false));
        check("Native locked device has zero false hard-boundaries in Stealth and Integrity hardware checks",
                DiagnosticClassifier.ST_OK.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_STEALTH, "system.build_tags"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.boot"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.attestation"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.selinux"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.strongbox"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.play_store"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.gms"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.tls"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.installer"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_NETLOC, "location.mock")),
                "buildTags=" + diagStatus(nativeDims, DiagnosticClassifier.DIM_STEALTH, "system.build_tags")
                        + " boot=" + diagStatus(nativeDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.boot")
                        + " att=" + diagStatus(nativeDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.attestation"));
        check("Intact native TEE covers play_token (ST_OK) while client_attestation remains hard boundary",
                DiagnosticClassifier.ST_OK.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.play_token"))
                        && DiagnosticClassifier.ST_BOUNDARY.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.client_attestation"))
                        && DiagnosticClassifier.ST_BOUNDARY.equals(diagStatus(nativeDims, DiagnosticClassifier.DIM_ACCOUNT, "account.play_country"))
                        && nativeDims.get(DiagnosticClassifier.DIM_INTEGRITY).boundaryCount == 1,
                "integrityBound=" + nativeDims.get(DiagnosticClassifier.DIM_INTEGRITY).boundaryCount);

        // Unlocked device without keybox -> boot/attestation WARN, absent StrongBox -> BOUNDARY,
        // test-keys + permissive SELinux + mock location -> RISK, granted permission -> WARN.
        AttestationFacts unlockedAtt = new AttestationFacts(true, true, "TEE", 2,
                false, true, 150000, 202503, "[1, 2]", "b550781e", "", "");
        Snapshot unlockedSnap = base()
                .prop("ro.build.tags", Text.of("test-keys"))
                .prop("ro.boot.flash.locked", Text.of("0"))
                .prop("ro.boot.verifiedbootstate", Text.of("orange"))
                .prop("ro.boot.vbmeta.device_state", Text.of("unlocked"))
                .selinuxEnforce(Text.of("Permissive"))
                .platform(new PlatformFacts(true, unlockedAtt, false, 0, true, true, false,
                        Text.of(""), Text.of(""), false))
                .location(new LocationFacts.Builder()
                        .mode(LocationFacts.Mode.HIGH)
                        .providers("gps")
                        .mock(true)
                        .readable(true)
                        .build())
                .permissions(new PermissionFacts.Builder()
                        .put("location.fine", true, true)
                        .put("microphone", true, false)
                        .put("screen_capture", true, true)
                        .appOp("location.fine", "ignore")
                        .appOp("location.coarse", "ignore")
                        .readable(true)
                        .build())
                .build();
        Map<String, String> noKbData = new LinkedHashMap<String, String>();
        noKbData.put("tls_exposed", "exposed");
        noKbData.put("keystore_module",
                "module=TEESimulator keybox=absent claude=gen gms=gen vboot=orange tee_broken=false");
        Map<String, DiagnosticClassifier.DimensionGroup> unlockedDims = DiagnosticClassifier.classify(
                ClaudeChecklist.build(noKbData, Collections.<String, String>emptyMap(),
                        unlockedSnap, "Asia/Seoul", "KR", false));
        check("Test-keys, permissive SELinux, mock location, and granted permission are no longer masked by BOUNDARY",
                DiagnosticClassifier.ST_RISK.equals(diagStatus(unlockedDims, DiagnosticClassifier.DIM_STEALTH, "system.build_tags"))
                        && DiagnosticClassifier.ST_WARN.equals(diagStatus(unlockedDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.boot"))
                        && DiagnosticClassifier.ST_WARN.equals(diagStatus(unlockedDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.attestation"))
                        && DiagnosticClassifier.ST_RISK.equals(diagStatus(unlockedDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.selinux"))
                        && DiagnosticClassifier.ST_BOUNDARY.equals(diagStatus(unlockedDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.strongbox"))
                        && DiagnosticClassifier.ST_WARN.equals(diagStatus(unlockedDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.play_store"))
                        && DiagnosticClassifier.ST_BOUNDARY.equals(diagStatus(unlockedDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.tls"))
                        && DiagnosticClassifier.ST_RISK.equals(diagStatus(unlockedDims, DiagnosticClassifier.DIM_NETLOC, "location.mock"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(unlockedDims, DiagnosticClassifier.DIM_NETLOC, "location.appops"))
                        && DiagnosticClassifier.ST_WARN.equals(diagStatus(unlockedDims, DiagnosticClassifier.DIM_PERMS, "permission.location.fine"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(unlockedDims, DiagnosticClassifier.DIM_PERMS, "permission.microphone"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(unlockedDims, DiagnosticClassifier.DIM_PERMS, "permission.screen_capture")),
                "tags=" + diagStatus(unlockedDims, DiagnosticClassifier.DIM_STEALTH, "system.build_tags")
                        + " boot=" + diagStatus(unlockedDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.boot")
                        + " att=" + diagStatus(unlockedDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.attestation")
                        + " perm=" + diagStatus(unlockedDims, DiagnosticClassifier.DIM_PERMS, "permission.location.fine"));

        // Unlocked device WITH valid T2 keybox -> boot & attestation upgrade to OK;
        // WITH aosp-sw/expired keybox -> boot & attestation escalate to RISK.
        Map<String, String> validKbData = new LinkedHashMap<String, String>();
        validKbData.put("keystore_module",
                "module=TEESimulator keybox=present claude=gen aibo=gen gms=gen teesim_cfg=present kb_state=valid(2028-01-01) vboot=orange");
        Map<String, DiagnosticClassifier.DimensionGroup> t2ReadyDims = DiagnosticClassifier.classify(
                ClaudeChecklist.build(validKbData, Collections.<String, String>emptyMap(),
                        unlockedSnap, "Asia/Seoul", "KR", false));
        check("Valid T2 keybox upgrades unlocked boot and attestation from boundary/warn to OK",
                DiagnosticClassifier.ST_OK.equals(diagStatus(t2ReadyDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.boot"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(t2ReadyDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.attestation"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(t2ReadyDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.keystore_module")),
                "boot=" + diagStatus(t2ReadyDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.boot")
                        + " att=" + diagStatus(t2ReadyDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.attestation"));

        Map<String, String> badKbData = new LinkedHashMap<String, String>();
        badKbData.put("keystore_module",
                "module=TEESimulator keybox=present claude=gen teesim_cfg=present kb_state=aosp-sw vboot=orange");
        Map<String, DiagnosticClassifier.DimensionGroup> t2BadDims = DiagnosticClassifier.classify(
                ClaudeChecklist.build(badKbData, Collections.<String, String>emptyMap(),
                        unlockedSnap, "Asia/Seoul", "KR", false));
        check("Public AOSP software test keybox escalates boot, attestation, and keystore_module to RISK",
                DiagnosticClassifier.ST_RISK.equals(diagStatus(t2BadDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.boot"))
                        && DiagnosticClassifier.ST_RISK.equals(diagStatus(t2BadDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.attestation"))
                        && DiagnosticClassifier.ST_RISK.equals(diagStatus(t2BadDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.keystore_module")),
                "boot=" + diagStatus(t2BadDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.boot")
                        + " att=" + diagStatus(t2BadDims, DiagnosticClassifier.DIM_INTEGRITY, "integrity.attestation"));

        // Zero-trace active payload exposes real effective values (NIC IPs, IPv6 spoof/off,
        // SU hides, location mode) without leaving hookcheck.txt residue, while any live hook
        // finding still takes precedence.
        Map<String, String> effData = new LinkedHashMap<String, String>();
        effData.put("payload_active", "true");
        effData.put("payload_ipv6_disabled", "false");
        effData.put("payload_ipv6_prefix", "2405:dc00:8000::");
        effData.put("payload_appvis_strict", "true");
        effData.put("payload_loc_enabled", "true");
        effData.put("payload_loc_city", "Melbourne");
        Snapshot netSnap = base()
                .network(new NetworkFacts(true, true, "", false,
                        Arrays.asList("wlan0", "tun0"),
                        Arrays.asList("wlan0  192.168.1.2", "tun0  10.8.0.2"),
                        Text.of(""), -1, false))
                .build();
        RiskModel effModel = ClaudeChecklist.build(effData, Collections.<String, String>emptyMap(),
                netSnap, "Australia/Melbourne", "AU", false);
        check("Active payload populates real target network, IPv6, SU, and location values without hookcheck",
                "clean".equals(effModel.item("target.network_view").value())
                        && "ifaces:wlan0".equals(effModel.item("target.network_view").note())
                        && "192.168.1.2, 2405:dc00:8000::/64".equals(effModel.item("target.network_addresses").value())
                        && "2405:dc00:8000::".equals(effModel.item("target.ipv6_spoof").value())
                        && "0/10".equals(effModel.item("target.su.paths").value())
                        && "0/17".equals(effModel.item("target.su.packages").value())
                        && "strict".equals(effModel.item("target.su.packages").note())
                        && "spoof:Melbourne".equals(effModel.item("location.last_request").value())
                        && effModel.verdict() != CheckItem.Verdict.CONFLICT,
                "addrs=" + effModel.item("target.network_addresses").value()
                        + " v6=" + effModel.item("target.ipv6_spoof").value()
                        + " loc=" + effModel.item("location.last_request").value());
        effData.put("payload_ipv6_disabled", "true");
        effData.put("payload_ipv6_prefix", "");
        effData.put("payload_loc_enabled", "false");
        RiskModel v6OffModel = ClaudeChecklist.build(effData, Collections.<String, String>emptyMap(),
                netSnap, "Australia/Melbourne", "AU", false);
        check("IPv6-disabled payload reports IPv4-only NIC address and disabled IPv6 state",
                "192.168.1.2".equals(v6OffModel.item("target.network_addresses").value())
                        && "disabled".equals(v6OffModel.item("target.ipv6_spoof").value())
                        && "blocked".equals(v6OffModel.item("location.last_request").value()),
                "addrs=" + v6OffModel.item("target.network_addresses").value()
                        + " v6=" + v6OffModel.item("target.ipv6_spoof").value());
        Map<String, String> leakHook = new LinkedHashMap<String, String>();
        leakHook.put("su_paths", "2/10");
        Map<String, DiagnosticClassifier.DimensionGroup> leakDims = DiagnosticClassifier.classify(
                ClaudeChecklist.build(effData, leakHook, netSnap, "Australia/Melbourne", "AU", false));
        check("Live or stale hookcheck SU leak still overrides payload fallback to RISK",
                DiagnosticClassifier.ST_RISK.equals(diagStatus(leakDims, DiagnosticClassifier.DIM_STEALTH, "target.su.paths")),
                "status=" + diagStatus(leakDims, DiagnosticClassifier.DIM_STEALTH, "target.su.paths"));

        // Language-only Firelog/datatransport locale ("en") matches full persona tag ("en-AU"),
        // whereas language or country conflict still flags DRIFT.
        PersonaMatchEngine.PersonaSnapshot auSnap = new PersonaMatchEngine.PersonaSnapshot(
                1L, "claude", "0", 1000L, "au", "50502", "au", "Telstra", false,
                "50502", "au", "Australia/Melbourne", 39600, true, "en-AU",
                "SM-S938B", "samsung", "pa3q", "pa3qxxx", "qcom",
                "fp", "AP3A.240905.019.Z6", "35", "aid", "", "au", "Melbourne", "d");
        PersonaMatchEngine.MatchReport langOnlyOk = PersonaMatchEngine.evaluate(
                null, "claude", auSnap,
                Collections.singletonList(new PersonaMatchEngine.UploadRecord(
                        "locale", "en", "hook-journal", 1000L, 1000L, 1, 1L)));
        PersonaMatchEngine.MatchReport countryConflict = PersonaMatchEngine.evaluate(
                null, "claude", auSnap,
                Collections.singletonList(new PersonaMatchEngine.UploadRecord(
                        "locale", "en-US", "hook-journal", 1000L, 1000L, 1, 1L)));
        PersonaMatchEngine.MatchReport langConflict = PersonaMatchEngine.evaluate(
                null, "claude", auSnap,
                Collections.singletonList(new PersonaMatchEngine.UploadRecord(
                        "locale", "ja", "hook-journal", 1000L, 1000L, 1, 1L)));
        check("PersonaMatchEngine matches language-only locale against full BCP-47 persona tag",
                langOnlyOk.driftCount == 0 && langOnlyOk.matchedCount == 1
                        && countryConflict.driftCount == 1 && langConflict.driftCount == 1,
                "ok=" + langOnlyOk.driftCount + " cc=" + countryConflict.driftCount
                        + " lang=" + langConflict.driftCount);
    }

    private static String diagStatus(Map<String, DiagnosticClassifier.DimensionGroup> dims,
                                     String dimId, String itemId) {
        DiagnosticClassifier.DimensionGroup g = dims.get(dimId);
        if (g == null) {
            return "<missing-dim>";
        }
        for (DiagnosticClassifier.Entry e : g.entries) {
            if (itemId.equals(e.item.id())) {
                return e.status;
            }
        }
        return "<missing-item>";
    }

    private static void bodyguardEventCodecBoundsAndClassifies() {
        byte[] encoded = BodyguardEventCodec.encode(
                "KILLED", BodyguardPolicy.GATE_TELEMETRY_KEY,
                "meta:device_attest_v2", "c.a.c.telemetry.k$a", "26111719");
        check("Encoded event fits within 128-byte AMS limit", encoded.length <= 128,
                "len=" + encoded.length);
        check("isBodyguardSummary identifies CWBG1 frames and ignores normal SDK state bytes",
                BodyguardEventCodec.isBodyguardSummary(encoded)
                        && !BodyguardEventCodec.isBodyguardSummary(null)
                        && !BodyguardEventCodec.isBodyguardSummary(new byte[0])
                        && !BodyguardEventCodec.isBodyguardSummary(
                                "sentry-session-123".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        BodyguardEventCodec.Event dec = BodyguardEventCodec.decode(
                new String(encoded, java.nio.charset.StandardCharsets.UTF_8));
        check("Decoded event matches fields",
                dec != null && "KILLED".equals(dec.action)
                        && BodyguardPolicy.GATE_TELEMETRY_KEY.equals(dec.gate)
                        && "meta:device_attest_v2".equals(dec.signalKey)
                        && "c.a.c.telemetry.k$a".equals(dec.callerShort)
                        && "26111719".equals(dec.version),
                dec == null ? "null" : dec.signalKey);

        // Oversized key + caller still strictly <= 128 bytes.
        byte[] huge = BodyguardEventCodec.encode(
                "KILLED", BodyguardPolicy.GATE_SENSITIVE_PATH,
                "path:/very/long/unknown/hardware/identifier/path/that/exceeds/one/hundred/bytes",
                "com.extremely.deeply.nested.thirdparty.risk.sdk.CollectorImpl.readSecret",
                "26111719");
        check("Oversized event strictly bounded <= 128B", huge.length <= 128,
                "len=" + huge.length);

        // Hex decode path.
        StringBuilder hex = new StringBuilder();
        for (byte b : encoded) {
            hex.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xff));
        }
        BodyguardEventCodec.Event fromHex = BodyguardEventCodec.decode(hex.toString());
        check("Hex decode recovers CWBG1 event",
                fromHex != null && "meta:device_attest_v2".equals(fromHex.signalKey),
                fromHex == null ? "null" : fromHex.signalKey);

        // Caller attribution & gate classifiers.
        check("Framework frames ignored; target/SDK frames attributed",
                BodyguardEventCodec.isFrameworkFrame("android.app.ActivityThread")
                        && BodyguardEventCodec.isFrameworkFrame("androidx.core.app.ActivityCompat")
                        && BodyguardEventCodec.isFrameworkFrame("de.robv.android.xposed.XposedBridge")
                        && BodyguardEventCodec.isFrameworkFrame("org.matrix.vector.legacy.LegacyDelegateImpl")
                        && BodyguardEventCodec.isFrameworkFrame("Vector_")
                        && BodyguardEventCodec.isFrameworkFrame("org.lsposed.lspd.hooker.Hooker")
                        && BodyguardEventCodec.isFrameworkFrame("com.samsung.android.feature.FeatureUtil")
                        && BodyguardEventCodec.isFrameworkFrame("com.miui.internal.os.Native")
                        && BodyguardEventCodec.isFrameworkFrame("W.F.L.W.v.v.XposedBridge$LegacyApiSupport")
                        && BodyguardEventCodec.isFrameworkFrame("x.y.z.LSPosedBridge$NativeHooker")
                        && BodyguardEventCodec.isFrameworkFrame("x.y.z.LSPosedHookCallback")
                        && BodyguardEventCodec.isFrameworkFrame("a.b.LSPHooker_1234")
                        && BodyguardEventCodec.isFrameworkFrame("a.b.EdHooker_99")
                        && BodyguardEventCodec.isFrameworkFrame("a.b.Vector_7")
                        && BodyguardEventCodec.isFrameworkFrame("XposedBridge")
                        && !BodyguardEventCodec.isFrameworkFrame("com.sift.api.DeviceInfo")
                        && !BodyguardEventCodec.isFrameworkFrame("com.anthropic.claude.Main")
                        && !BodyguardEventCodec.isFrameworkFrame("com.example.FakeXposedBridgeHelper")
                        && !BodyguardEventCodec.isFrameworkFrame("com.sdk.HookBridge")
                        && !BodyguardEventCodec.isFrameworkFrame("com.sdk.LegacyApiSupport"));
        check("relocatedXposedPackage extracts obfuscated bridge package and ignores no-pkg or normal classes",
                "W.F.L.W.v.v.".equals(BodyguardEventCodec.relocatedXposedPackage("W.F.L.W.v.v.XposedBridge$LegacyApiSupport"))
                        && "q.r.".equals(BodyguardEventCodec.relocatedXposedPackage("q.r.LSPosedContext"))
                        && BodyguardEventCodec.relocatedXposedPackage("XposedBridge") == null
                        && BodyguardEventCodec.relocatedXposedPackage("") == null
                        && BodyguardEventCodec.relocatedXposedPackage(null) == null
                        && BodyguardEventCodec.relocatedXposedPackage("com.example.FakeXposedBridgeHelper") == null);
        check("findTargetCaller handles null, empty, out-of-bounds and null-frame stacks safely",
                "".equals(BodyguardEventCodec.findTargetCaller(null, 3, false))
                        && "".equals(BodyguardEventCodec.findTargetCaller(new StackTraceElement[0], 0, false))
                        && "".equals(BodyguardEventCodec.findTargetCaller(new StackTraceElement[]{null}, -1, false))
                        && "".equals(BodyguardEventCodec.findTargetCaller(new StackTraceElement[]{
                                new StackTraceElement("com.anthropic.claude.Main", "run", "Main.java", 1)
                        }, 5, false)));
        StackTraceElement[] obfFrameworkOnlyStack = new StackTraceElement[]{
                new StackTraceElement("dalvik.system.VMStack", "getThreadStackTrace", "VMStack.java", -2),
                new StackTraceElement("java.lang.Thread", "getStackTrace", "Thread.java", 1841),
                new StackTraceElement("com.walter.claudewilson.hook.BodyguardHooks", "findTargetCaller", "BodyguardHooks.java", 1453),
                new StackTraceElement("com.walter.claudewilson.hook.BodyguardHooks$11", "beforeHookedMethod", "BodyguardHooks.java", 502),
                new StackTraceElement("W.F.L.W.v.v.XposedBridge$LegacyApiSupport", "handleBefore", "XposedBridge.java", 120),
                new StackTraceElement("W.F.L.W.v.v.a", "b", "SourceFile", 42),
                new StackTraceElement("LSPHooker_7a9b", "start", "LSPHooker", 1),
                new StackTraceElement("java.lang.ProcessBuilder", "start", "ProcessBuilder.java", 1024),
                new StackTraceElement("android.os.ServiceManager", "getService", "ServiceManager.java", 160),
        };
        check("findTargetCaller ignores obfuscated LSPosed dispatch + same-pkg helper frames on framework calls",
                "".equals(BodyguardEventCodec.findTargetCaller(obfFrameworkOnlyStack, 3, false)));
        StackTraceElement[] obfMultiPkgStack = new StackTraceElement[]{
                new StackTraceElement("dalvik.system.VMStack", "getThreadStackTrace", "VMStack.java", -2),
                new StackTraceElement("java.lang.Thread", "getStackTrace", "Thread.java", 1841),
                new StackTraceElement("com.walter.claudewilson.hook.BodyguardHooks", "findTargetCaller", "BodyguardHooks.java", 1453),
                new StackTraceElement("W.F.L.W.v.v.XposedBridge$LegacyApiSupport", "handleBefore", "XposedBridge.java", 120),
                new StackTraceElement("Q.R.S.LSPosedContext", "dispatch", "LSPosedContext.java", 88),
                new StackTraceElement("Q.R.S.h", "invoke", "SourceFile", 19),
                new StackTraceElement("java.lang.ProcessBuilder", "start", "ProcessBuilder.java", 1024),
        };
        check("findTargetCaller ignores multi-package relocated LSPosed helpers on framework calls",
                "".equals(BodyguardEventCodec.findTargetCaller(obfMultiPkgStack, 3, false)));
        StackTraceElement[] obfTargetCallStack = new StackTraceElement[]{
                new StackTraceElement("dalvik.system.VMStack", "getThreadStackTrace", "VMStack.java", -2),
                new StackTraceElement("java.lang.Thread", "getStackTrace", "Thread.java", 1841),
                new StackTraceElement("com.walter.claudewilson.hook.BodyguardHooks", "findTargetCaller", "BodyguardHooks.java", 1453),
                new StackTraceElement("com.walter.claudewilson.hook.BodyguardHooks$11", "beforeHookedMethod", "BodyguardHooks.java", 502),
                new StackTraceElement("W.F.L.W.v.v.XposedBridge$LegacyApiSupport", "handleBefore", "XposedBridge.java", 120),
                new StackTraceElement("W.F.L.W.v.v.a", "b", "SourceFile", 42),
                new StackTraceElement("java.lang.ProcessBuilder", "start", "ProcessBuilder.java", 1024),
                new StackTraceElement("com.sift.api.DeviceInfo", "collect", "DeviceInfo.java", 88),
        };
        check("findTargetCaller still attributes real target/SDK caller beneath obfuscated LSPosed frames",
                "c.s.a.DeviceInfo.collect".equals(
                        BodyguardEventCodec.findTargetCaller(obfTargetCallStack, 3, false)));
        StackTraceElement[] obfTrustedLoaderStack = new StackTraceElement[]{
                new StackTraceElement("dalvik.system.VMStack", "getThreadStackTrace", "VMStack.java", -2),
                new StackTraceElement("java.lang.Thread", "getStackTrace", "Thread.java", 1841),
                new StackTraceElement("com.walter.claudewilson.hook.BodyguardHooks", "findTargetCaller", "BodyguardHooks.java", 1453),
                new StackTraceElement("W.F.L.W.v.v.XposedBridge$LegacyApiSupport", "handleBefore", "XposedBridge.java", 120),
                new StackTraceElement("com.google.android.gms.dynamite.DynamiteModule", "load", "DynamiteModule.java", 55),
        };
        check("findTargetCaller skips trusted dynamic loaders only when requested beneath obfuscated LSPosed frames",
                "".equals(BodyguardEventCodec.findTargetCaller(obfTrustedLoaderStack, 3, true))
                        && "c.g.a.g.d.DynamiteModule.loa".equals(
                                BodyguardEventCodec.findTargetCaller(obfTrustedLoaderStack, 3, false)));
        StackTraceElement[] shortPkgSubpkgStack = new StackTraceElement[]{
                new StackTraceElement("dalvik.system.VMStack", "getThreadStackTrace", "VMStack.java", -2),
                new StackTraceElement("java.lang.Thread", "getStackTrace", "Thread.java", 1841),
                new StackTraceElement("com.walter.claudewilson.hook.BodyguardHooks", "findTargetCaller", "BodyguardHooks.java", 1453),
                new StackTraceElement("a.z", "dispatch", "SourceFile", 12),
                new StackTraceElement("a.XposedBridge$LegacyApiSupport", "handleBefore", "XposedBridge.java", 120),
                new StackTraceElement("java.lang.ProcessBuilder", "start", "ProcessBuilder.java", 1024),
                new StackTraceElement("a.b.RiskCollector", "probe", "SourceFile", 77),
        };
        check("findTargetCaller only skips direct same-package helpers and never swallows R8 subpackages",
                "a.b.RiskCollector.probe".equals(
                        BodyguardEventCodec.findTargetCaller(shortPkgSubpkgStack, 3, false)));
        StackTraceElement[] genericSdkNameStack = new StackTraceElement[]{
                new StackTraceElement("dalvik.system.VMStack", "getThreadStackTrace", "VMStack.java", -2),
                new StackTraceElement("java.lang.Thread", "getStackTrace", "Thread.java", 1841),
                new StackTraceElement("com.walter.claudewilson.hook.BodyguardHooks", "findTargetCaller", "BodyguardHooks.java", 1453),
                new StackTraceElement("java.lang.ProcessBuilder", "start", "ProcessBuilder.java", 1024),
                new StackTraceElement("com.sdk.HookBridge", "exec", "HookBridge.java", 44),
        };
        check("findTargetCaller does not treat generic SDK class names like HookBridge as Xposed frames",
                "c.s.HookBridge.exec".equals(
                        BodyguardEventCodec.findTargetCaller(genericSdkNameStack, 3, false)));
        check("abbreviateCaller compacts package segments",
                "c.s.a.DeviceInfo.read".equals(
                        BodyguardEventCodec.abbreviateCaller("com.sift.api.DeviceInfo", "read")));
        check("Sensitive prop / settings / path classifiers avoid benign noise",
                BodyguardEventCodec.isSensitivePropKey("ro.ril.oem.imei")
                        && !BodyguardEventCodec.isSensitivePropKey("debug.hwui.renderer")
                        && BodyguardEventCodec.isSensitiveSettingsKey("bluetooth_address")
                        && !BodyguardEventCodec.isSensitiveSettingsKey("default_input_method")
                        && BodyguardEventCodec.isSensitivePath("/sys/class/net/wlan0/address")
                        && BodyguardEventCodec.isSensitivePath("/proc/net/arp")
                        && !BodyguardEventCodec.isSensitivePath("/data/local/tmp/foo")
                        && !BodyguardEventCodec.isSensitivePath("relative/path"));
        check("Builtin allowed settings cover spoofed device_name/bluetooth_name without exposing oaid/imei",
                BodyguardEventCodec.isBuiltinAllowedSettingsKey("device_name")
                        && BodyguardEventCodec.isBuiltinAllowedSettingsKey("bluetooth_name")
                        && BodyguardEventCodec.isBuiltinAllowedSettingsKey("android_id")
                        && !BodyguardEventCodec.isBuiltinAllowedSettingsKey("oaid")
                        && !BodyguardEventCodec.isBuiltinAllowedSettingsKey("bluetooth_address")
                        && !BodyguardEventCodec.isBuiltinAllowedSettingsKey("imei"));
        check("Trusted dynamic loader filter allows GMS Dynamite/Chimera and flags app/SDK loaders",
                BodyguardEventCodec.isTrustedDynamicLoaderCaller("com.google.android.gms.dynamite.DynamiteModule")
                        && BodyguardEventCodec.isTrustedDynamicLoaderCaller("com.google.android.gms.chimera.Loader")
                        && !BodyguardEventCodec.isTrustedDynamicLoaderCaller("com.sift.api.DynamicLoader")
                        && !BodyguardEventCodec.isTrustedDynamicLoaderCaller("com.anthropic.claude.DexLoader"));
        check("RootArtifactPolicy parses getprop subprocess commands cleanly",
                "ro.build.fingerprint".equals(RootArtifactPolicy.parseGetpropCommand(
                        Arrays.asList("/system/bin/getprop", "ro.build.fingerprint")))
                        && "".equals(RootArtifactPolicy.parseGetpropCommand("getprop"))
                        && "ro.csc.country_code".equals(RootArtifactPolicy.parseGetpropCommand(
                                new String[]{"getprop", "-T", "ro.csc.country_code"}))
                        && RootArtifactPolicy.parseGetpropCommand(
                                Arrays.asList("/system/bin/sh", "-c", "id")) == null);
        check("RootArtifactPolicy matches bare mount probes only",
                RootArtifactPolicy.isMountCommand("mount")
                        && RootArtifactPolicy.isMountCommand(Collections.singletonList("/system/bin/mount"))
                        && !RootArtifactPolicy.isMountCommand(Arrays.asList("mount", "-o", "remount")));

        // Phase 4: system_server anti-restart lock state machine.
        check("Lock state machine handles auto-lock, persisted lock, unlock, and re-lock",
                !BodyguardPolicy.isLockEffective(0L, 0L, 0L)
                        && BodyguardPolicy.isLockEffective(1000L, 0L, 0L)
                        && BodyguardPolicy.isLockEffective(0L, 1500L, 1000L)
                        && !BodyguardPolicy.isLockEffective(1000L, 1500L, 2000L)
                        && BodyguardPolicy.isLockEffective(2500L, 0L, 2000L));

        check("isAppStampChanged detects in-place APK upgrades without firing on first run",
                !BodyguardPolicy.isAppStampChanged("", "1:1000")
                        && !BodyguardPolicy.isAppStampChanged(null, "1:1000")
                        && !BodyguardPolicy.isAppStampChanged("1:1000", "1:1000")
                        && !BodyguardPolicy.isAppStampChanged("1:1000", "")
                        && BodyguardPolicy.isAppStampChanged("1:1000", "1:2000")
                        && BodyguardPolicy.isAppStampChanged("1:1000", "2:2000"));

        java.util.Set<String> hostAllow = new java.util.LinkedHashSet<String>(
                Arrays.asList("anthropic.com", "claude.ai", "sentry.io"));
        java.util.Set<String> customHostAllow = new java.util.LinkedHashSet<String>(
                Collections.singletonList("host:custom-cdn.example.net"));
        check("EGRESS_HOST allowlist matches exact/subdomains, rejects lookalikes & unknown trackers",
                BodyguardPolicy.ALL_GATES.contains(BodyguardPolicy.GATE_EGRESS_HOST)
                        && BodyguardPolicy.ALL_GATES.contains(BodyguardPolicy.GATE_IP_FLIP)
                        && BodyguardPolicy.ALL_GATES.size() == 8
                        && BodyguardEventCodec.isHostAllowed("api.anthropic.com", hostAllow, customHostAllow)
                        && BodyguardEventCodec.isHostAllowed("API.CLAUDE.AI:443.", hostAllow, customHostAllow)
                        && BodyguardEventCodec.isHostAllowed("o1158394.ingest.us.sentry.io", hostAllow, customHostAllow)
                        && BodyguardEventCodec.isHostAllowed("sub.custom-cdn.example.net", hostAllow, customHostAllow)
                        && BodyguardEventCodec.isHostAllowed("198.18.0.42", hostAllow, customHostAllow)
                        && BodyguardEventCodec.isHostAllowed("[::1]", hostAllow, customHostAllow)
                        && BodyguardEventCodec.isHostAllowed("localhost", hostAllow, customHostAllow)
                        && BodyguardEventCodec.isHostAllowed("appassets.androidplatform.net", hostAllow, customHostAllow)
                        && !BodyguardEventCodec.isHostAllowed("notanthropic.com", hostAllow, customHostAllow)
                        && !BodyguardEventCodec.isHostAllowed("evil-tracker.xyz", hostAllow, customHostAllow)
                        && !BodyguardEventCodec.isHostAllowed("anthropic.com.evil.io", hostAllow, customHostAllow)
                        && "api.anthropic.com".equals(BodyguardEventCodec.extractHttpUrlHost("https://api.anthropic.com:443/v1/messages"))
                        && "evil.tracker.io".equals(BodyguardEventCodec.extractHttpUrlHost("wss://u@evil.tracker.io/stream?x=1"))
                        && BodyguardEventCodec.extractHttpUrlHost("file:///data/local/tmp/a").isEmpty()
                        && BodyguardEventCodec.extractHttpUrlHost("jar:file:///system/a.jar!/b").isEmpty());
    }

    private static void ipGuardPolicyEvaluatesAndBuildsScripts() {
        IpGuardPolicy.Config def = IpGuardPolicy.Config.defaults();
        check("IpGuardPolicy defaults match approved strict configuration",
                def.killOnDrop
                        && def.killOnRestricted
                        && IpGuardPolicy.DRIFT_KILL.equals(def.driftPolicy)
                        && def.pollEveryMin
                        && def.needsCountryCheck()
                        && def.anyEnabled());

        java.util.Set<String> restricted = new java.util.LinkedHashSet<String>(
                Arrays.asList("CN", "HK", "MO", "RU"));

        IpGuardPolicy.Verdict vpnDrop = IpGuardPolicy.evaluate(
                BodyguardPolicy.MODE_BLOCK_KILL, def, "US", "CN", true, false, "", restricted);
        check("Proxy drop triggers KILLED net:vpn-down in BLOCK_KILL",
                vpnDrop.isKill() && "net:vpn-down".equals(vpnDrop.signalKey), vpnDrop.signalKey);

        IpGuardPolicy.Verdict softRouter = IpGuardPolicy.evaluate(
                BodyguardPolicy.MODE_BLOCK_KILL, def, "US", "US", false, false, "", restricted);
        check("Soft-router / overseas direct (expectProxy=false) does not false-kill when US matches",
                softRouter.isAllow(), softRouter.action + ":" + softRouter.signalKey);

        IpGuardPolicy.Verdict directBypass = IpGuardPolicy.evaluate(
                BodyguardPolicy.MODE_BLOCK_KILL, def, "US", "US", true, true,
                "api.anthropic.com", restricted);
        check("Direct split-tunnel bypass kills immediately",
                directBypass.isKill()
                        && "egress:direct:api.anthropic.com".equals(directBypass.signalKey),
                directBypass.signalKey);

        IpGuardPolicy.Verdict restFlip = IpGuardPolicy.evaluate(
                BodyguardPolicy.MODE_BLOCK_KILL, def, "US", "HK", true, true, "", restricted);
        check("Restricted region flip kills with egress:US->HK",
                restFlip.isKill()
                        && "egress:US->HK".equals(restFlip.signalKey)
                        && "HK".equals(IpGuardPolicy.parseTargetIsoFromSignal(restFlip.signalKey)),
                restFlip.signalKey);

        IpGuardPolicy.Verdict driftKill = IpGuardPolicy.evaluate(
                BodyguardPolicy.MODE_BLOCK_KILL, def, "US", "JP", true, true, "", restricted);
        check("Non-restricted country drift kills under default DRIFT_KILL",
                driftKill.isKill()
                        && "egress:US->JP".equals(driftKill.signalKey)
                        && "US".equals(IpGuardPolicy.parseExpectedIsoFromSignal(driftKill.signalKey))
                        && "JP".equals(IpGuardPolicy.parseTargetIsoFromSignal(driftKill.signalKey)),
                driftKill.signalKey);

        IpGuardPolicy.Config warnCfg = new IpGuardPolicy.Config(
                true, true, IpGuardPolicy.DRIFT_WARN, false);
        IpGuardPolicy.Verdict driftWarn = IpGuardPolicy.evaluate(
                BodyguardPolicy.MODE_BLOCK_KILL, warnCfg, "US", "JP", true, true, "", restricted);
        check("Country drift warns without killing when configured to DRIFT_WARN",
                driftWarn.isWarn() && "egress:US->JP".equals(driftWarn.signalKey),
                driftWarn.action);

        IpGuardPolicy.Verdict sameCountry = IpGuardPolicy.evaluate(
                BodyguardPolicy.MODE_BLOCK_KILL, def, "US", "US", true, true, "", restricted);
        check("Same-country IP rotation (US->US) is always allowed",
                sameCountry.isAllow(), sameCountry.action);

        IpGuardPolicy.Verdict targetSameIp = IpGuardPolicy.evaluateForTarget(
                BodyguardPolicy.MODE_BLOCK_KILL, def, "US",
                "1.1.1.1", "US", "1.1.1.1", "US", true, true, "", restricted);
        check("Target process unchanged IP is allowed cleanly",
                targetSameIp.isAllow(), targetSameIp.action);

        IpGuardPolicy.Verdict targetSameCcDefault = IpGuardPolicy.evaluateForTarget(
                BodyguardPolicy.MODE_BLOCK_KILL, def, "US",
                "1.1.1.1", "US", "2.2.2.2", "US", true, true, "", restricted);
        check("Default same-country IP rotation (eSIM/mobile) alerts without killing",
                IpGuardPolicy.SAME_COUNTRY_WARN.equals(def.sameCountryPolicy)
                        && !def.blocksSameCountryFlip()
                        && targetSameCcDefault.isWarn()
                        && "ip:flip:1.1.1.1->2.2.2.2".equals(targetSameCcDefault.signalKey)
                        && "1.1.1.1".equals(IpGuardPolicy.parsePrevIpFromFlipSignal(targetSameCcDefault.signalKey))
                        && IpGuardPolicy.isIpFlipSignal(targetSameCcDefault.signalKey),
                targetSameCcDefault.action + ":" + targetSameCcDefault.signalKey);

        IpGuardPolicy.Config sameAllowCfg = new IpGuardPolicy.Config(
                true, true, IpGuardPolicy.DRIFT_KILL, IpGuardPolicy.SAME_COUNTRY_OFF, true);
        IpGuardPolicy.Verdict targetSameCcAllow = IpGuardPolicy.evaluateForTarget(
                BodyguardPolicy.MODE_BLOCK_KILL, sameAllowCfg, "US",
                "1.1.1.1", "US", "2.2.2.2", "US", true, true, "", restricted);
        check("Same-country IP rotation is silently allowed when SAME_COUNTRY_OFF",
                targetSameCcAllow.isAllow(), targetSameCcAllow.action);

        IpGuardPolicy.Config sameKillCfg = new IpGuardPolicy.Config(
                true, true, IpGuardPolicy.DRIFT_KILL, IpGuardPolicy.SAME_COUNTRY_KILL, true);
        IpGuardPolicy.Verdict targetSameCcKill = IpGuardPolicy.evaluateForTarget(
                BodyguardPolicy.MODE_BLOCK_KILL, sameKillCfg, "US",
                "1.1.1.1", "US", "2.2.2.2", "US", true, true, "", restricted);
        check("Same-country IP flip triggers circuit-breaker KILL when SAME_COUNTRY_KILL",
                sameKillCfg.blocksSameCountryFlip()
                        && targetSameCcKill.isKill()
                        && "ip:flip:1.1.1.1->2.2.2.2".equals(targetSameCcKill.signalKey),
                targetSameCcKill.action + ":" + targetSameCcKill.signalKey);

        IpGuardPolicy.Verdict targetSameCcObserve = IpGuardPolicy.evaluateForTarget(
                BodyguardPolicy.MODE_OBSERVE, sameKillCfg, "US",
                "1.1.1.1", "US", "2.2.2.2", "US", true, true, "", restricted);
        check("Same-country IP flip emits OBSERVED alert in OBSERVE mode even under SAME_COUNTRY_KILL",
                targetSameCcObserve.isWarn()
                        && "ip:flip:1.1.1.1->2.2.2.2".equals(targetSameCcObserve.signalKey),
                targetSameCcObserve.action + ":" + targetSameCcObserve.signalKey);

        IpGuardPolicy.Config onlySameWarnCfg = new IpGuardPolicy.Config(
                false, false, IpGuardPolicy.DRIFT_OFF, IpGuardPolicy.SAME_COUNTRY_WARN, true);
        IpGuardPolicy.Config allOffCfg = new IpGuardPolicy.Config(
                false, false, IpGuardPolicy.DRIFT_OFF, IpGuardPolicy.SAME_COUNTRY_OFF, true);
        check("sameCountryPolicy alone enables country/IP checking when non-OFF",
                onlySameWarnCfg.needsCountryCheck() && onlySameWarnCfg.anyEnabled()
                        && !allOffCfg.needsCountryCheck() && !allOffCfg.anyEnabled());

        check("normalizeSameCountryPolicy maps valid tokens and defaults unknown/null to WARN",
                IpGuardPolicy.SAME_COUNTRY_OFF.equals(IpGuardPolicy.normalizeSameCountryPolicy("off"))
                        && IpGuardPolicy.SAME_COUNTRY_WARN.equals(IpGuardPolicy.normalizeSameCountryPolicy(" warn "))
                        && IpGuardPolicy.SAME_COUNTRY_KILL.equals(IpGuardPolicy.normalizeSameCountryPolicy("KILL"))
                        && IpGuardPolicy.SAME_COUNTRY_WARN.equals(IpGuardPolicy.normalizeSameCountryPolicy(null))
                        && IpGuardPolicy.SAME_COUNTRY_WARN.equals(IpGuardPolicy.normalizeSameCountryPolicy("bad")));

        IpGuardPolicy.Config legacy4Arg = new IpGuardPolicy.Config(
                true, true, IpGuardPolicy.DRIFT_KILL, true);
        check("Legacy 4-arg IpGuardPolicy.Config defaults sameCountryPolicy to WARN",
                IpGuardPolicy.SAME_COUNTRY_WARN.equals(legacy4Arg.sameCountryPolicy));

        // eSIM scenario: even with sameCountryPolicy=OFF (allow), restricted region, cross-country
        // drift, and expected proxy drop MUST still be blocked under BLOCK_KILL.
        IpGuardPolicy.Verdict esimRestricted = IpGuardPolicy.evaluateForTarget(
                BodyguardPolicy.MODE_BLOCK_KILL, sameAllowCfg, "JP",
                "10.0.0.1", "JP", "10.0.0.2", "CN", false, false, "", restricted);
        IpGuardPolicy.Verdict esimCrossCountry = IpGuardPolicy.evaluateForTarget(
                BodyguardPolicy.MODE_BLOCK_KILL, sameAllowCfg, "JP",
                "10.0.0.1", "JP", "10.0.0.3", "US", false, false, "", restricted);
        IpGuardPolicy.Verdict esimProxyDrop = IpGuardPolicy.evaluateForTarget(
                BodyguardPolicy.MODE_BLOCK_KILL, sameAllowCfg, "JP",
                "10.0.0.1", "JP", "10.0.0.2", "JP", true, false, "", restricted);
        check("eSIM SAME_COUNTRY_OFF still kills on restricted region, cross-country drift, and proxy drop",
                esimRestricted.isKill() && "restricted".equals(esimRestricted.kind)
                        && esimCrossCountry.isKill() && "drift".equals(esimCrossCountry.kind)
                        && esimProxyDrop.isKill() && "vpn_down".equals(esimProxyDrop.kind),
                esimRestricted.kind + "/" + esimCrossCountry.kind + "/" + esimProxyDrop.kind);

        // Rolling baseline helper: eSIM airplane-mode / reboot dynamic IP rolls forward in WARN/OFF
        // (preventing repeated 60s alert spam), stays pinned in KILL, and never overwrites on foreign drift.
        check("shouldRollBaselineIp rolls forward on same-country flip in WARN/OFF, stays pinned in KILL",
                IpGuardPolicy.shouldRollBaselineIp(def, "", "203.0.113.10", "JP", "JP")
                        && IpGuardPolicy.shouldRollBaselineIp(def, "203.0.113.10", "203.0.113.20", "JP", "JP")
                        && IpGuardPolicy.shouldRollBaselineIp(sameAllowCfg, "203.0.113.10", "203.0.113.20", "JP", "JP")
                        && !IpGuardPolicy.shouldRollBaselineIp(def, "203.0.113.10", "203.0.113.10", "JP", "JP")
                        && !IpGuardPolicy.shouldRollBaselineIp(def, "203.0.113.10", "198.51.100.5", "JP", "US")
                        && !IpGuardPolicy.shouldRollBaselineIp(sameKillCfg, "203.0.113.10", "203.0.113.20", "JP", "JP"));

        // Auto-unlock helper: eSIM returning to JP with fresh dynamic IP auto-unlocks under WARN/OFF,
        // requires exact pinned IP under KILL, and never auto-unlocks while still in CN/US or proxy down.
        check("canAutoUnlockIpLock auto-unlocks fresh same-country eSIM IP in WARN/OFF, pins in KILL",
                IpGuardPolicy.canAutoUnlockIpLock(def, "203.0.113.10", "JP", "203.0.113.99", "JP", false, false, restricted)
                        && IpGuardPolicy.canAutoUnlockIpLock(sameAllowCfg, "203.0.113.10", "JP", "203.0.113.99", "JP", false, false, restricted)
                        && !IpGuardPolicy.canAutoUnlockIpLock(def, "203.0.113.10", "JP", "198.51.100.5", "CN", false, false, restricted)
                        && !IpGuardPolicy.canAutoUnlockIpLock(def, "203.0.113.10", "JP", "203.0.113.99", "JP", true, false, restricted)
                        && !IpGuardPolicy.canAutoUnlockIpLock(sameKillCfg, "203.0.113.10", "JP", "203.0.113.99", "JP", false, false, restricted)
                        && IpGuardPolicy.canAutoUnlockIpLock(sameKillCfg, "203.0.113.10", "JP", "203.0.113.10", "JP", false, false, restricted));

        String syncOnlySameWarn = IpGuardPolicy.shellSyncCommand(
                BodyguardPolicy.MODE_BLOCK_KILL, onlySameWarnCfg,
                "com.walter.claudewilson", "claude", "com.anthropic.claude", "Claude",
                "JP", restricted);
        String syncAllOff = IpGuardPolicy.shellSyncCommand(
                BodyguardPolicy.MODE_BLOCK_KILL, allOffCfg,
                "com.walter.claudewilson", "claude", "com.anthropic.claude", "Claude",
                "JP", restricted);
        String syncSameKill = IpGuardPolicy.shellSyncCommand(
                BodyguardPolicy.MODE_BLOCK_KILL, sameKillCfg,
                "com.walter.claudewilson", "claude", "com.anthropic.claude", "Claude",
                "JP", restricted);
        check("shellSyncCommand writes SAME_COUNTRY_POLICY and honors all-off stop",
                syncOnlySameWarn.contains("SAME_COUNTRY_POLICY=WARN")
                        && syncOnlySameWarn.contains("com.walter.claudewilson.Bridge guard")
                        && syncSameKill.contains("SAME_COUNTRY_POLICY=KILL")
                        && !syncAllOff.contains("SAME_COUNTRY_POLICY="));

        check("shouldLockFromHarvestedKill never resurrects a kill already superseded by newer .unlock",
                BodyguardPolicy.shouldLockFromHarvestedKill(true, "KILLED", 2000L, true, 1000L)
                        && BodyguardPolicy.shouldLockFromHarvestedKill(true, "KILLED", 2000L, true, 0L)
                        && !BodyguardPolicy.shouldLockFromHarvestedKill(true, "KILLED", 2000L, true, 2000L)
                        && !BodyguardPolicy.shouldLockFromHarvestedKill(true, "KILLED", 2000L, true, 3000L)
                        && !BodyguardPolicy.shouldLockFromHarvestedKill(true, "OBSERVED", 2000L, true, 0L)
                        && !BodyguardPolicy.shouldLockFromHarvestedKill(false, "KILLED", 2000L, true, 0L));

        IpGuardPolicy.Verdict targetCountryFlip = IpGuardPolicy.evaluateForTarget(
                BodyguardPolicy.MODE_BLOCK_KILL, def, "US",
                "1.1.1.1", "US", "3.3.3.3", "JP", true, true, "", restricted);
        check("Target process country flip kills against target's last country",
                targetCountryFlip.isKill()
                        && "egress:US->JP".equals(targetCountryFlip.signalKey),
                targetCountryFlip.signalKey);

        IpGuardPolicy.Verdict offMode = IpGuardPolicy.evaluate(
                BodyguardPolicy.MODE_OFF, def, "US", "HK", true, false, "api.anthropic.com", restricted);
        check("Bodyguard MODE_OFF never blocks IP flips",
                offMode.isAllow(), offMode.action);

        check("Tunnel interface classifier recognizes modern VPN/WG/Tailscale devices",
                IpGuardPolicy.isTunnelInterfaceName("tun0")
                        && IpGuardPolicy.isTunnelInterfaceName("wg0")
                        && IpGuardPolicy.isTunnelInterfaceName("tailscale0")
                        && !IpGuardPolicy.isTunnelInterfaceName("wlan0")
                        && !IpGuardPolicy.isTunnelInterfaceName("rmnet_data0"));

        String syncCmd = IpGuardPolicy.shellSyncCommand(
                BodyguardPolicy.MODE_BLOCK_KILL, def,
                "com.walter.claudewilson", "claude", "com.anthropic.claude", "Claude",
                "US", restricted);
        check("IP Guard sync script writes conf and launches persistent Bridge guard daemon",
                syncCmd.contains("ip-guard.conf")
                        && syncCmd.contains("com.walter.claudewilson.Bridge guard")
                        && syncCmd.contains("APK_PATH=$APK")
                        && syncCmd.contains("EXPECT_TUN=$EXP_TUN")
                        && syncCmd.contains("SAME_COUNTRY_POLICY=WARN")
                        && syncCmd.contains("POLL_MIN=1")
                        && syncCmd.contains("RESTRICTED_CSV=CN,HK,MO,RU")
                        && syncCmd.contains("ip-guard.pid"));

        String stopCmd = IpGuardPolicy.shellStopCommand();
        check("IP Guard stop command cleans Bridge guard daemon, children, and iptables chain",
                stopCmd.contains("ip-guard.pid")
                        && stopCmd.contains("Bridge guard")
                        && stopCmd.contains("wm_set_resumed_activity")
                        && stopCmd.contains("cw_bg_drop")
                        && stopCmd.contains("-X cw_bg_drop"));

        check("Event logcat parser extracts resumed package from OneUI and AOSP formats",
                "com.follow.clash".equals(IpGuardPolicy.parseResumedPackageFromEventLine(
                        "11-22 00:17:34.303 32117 32339 I wm_set_resumed_activity: [0,com.follow.clash/.MainActivity,resumeTopActivity]"))
                        && "com.v2ray.ang".equals(IpGuardPolicy.parseResumedPackageFromEventLine(
                        "11-22 00:17:34.303 1000 1001 I am_focused_activity: [0,12345,com.v2ray.ang/.ui.MainActivity]"))
                        && "".equals(IpGuardPolicy.parseResumedPackageFromEventLine("unrelated log line")));

        check("Process start parser extracts base package from am_proc_start lines",
                "com.anthropic.claude".equals(IpGuardPolicy.parseStartedPackageFromProcStartLine(
                        "11-22 01:38:41.544 32117 32367 I am_proc_start: [0,15111,10391,com.anthropic.claude,next-top-activity,{com.anthropic.claude/com.anthropic.claude.mainactivity.MainActivity}]"))
                        && "com.tencent.mm".equals(IpGuardPolicy.parseStartedPackageFromProcStartLine(
                        "11-22 01:38:42.245 32117 32367 I am_proc_start: [0,15301,10372,com.tencent.mm:appbrand1,service,{...}]"))
                        && "".equals(IpGuardPolicy.parseStartedPackageFromProcStartLine("unrelated")));

        check("Connectivity parser extracts active VpnService owner package",
                "com.follow.clash".equals(IpGuardPolicy.parseVpnPackageFromConnectivity(
                        "NetworkAgentInfo{ni{VPN CONNECTED extra: VPN:com.follow.clash}}"))
                        && "".equals(IpGuardPolicy.parseVpnPackageFromConnectivity(
                        "NetworkAgentInfo{ni{WIFI CONNECTED extra: }}")));

        check("Proxy app classifier detects dynamic VPN host and known proxy apps only",
                IpGuardPolicy.isKnownProxyPackage("com.custom.myvpn", "com.custom.myvpn")
                        && IpGuardPolicy.isKnownProxyPackage("com.follow.clash", "")
                        && IpGuardPolicy.isKnownProxyPackage("io.nekohasekai.sfa", "")
                        && IpGuardPolicy.isKnownProxyPackage("com.v2ray.ang", "")
                        && !IpGuardPolicy.isKnownProxyPackage("com.anthropic.claude", "com.follow.clash")
                        && !IpGuardPolicy.isKnownProxyPackage("com.sec.android.app.launcher", "com.follow.clash"));

        check("Netlink classifier separates tunnel drops, route/Wi-Fi/SIM changes, and loopback noise",
                IpGuardPolicy.classifyNetlinkLine("Deleted 42: tun0: <POINTOPOINT> state DOWN")
                        == IpGuardPolicy.NETLINK_TUN_DROP
                        && IpGuardPolicy.classifyNetlinkLine("default via 192.168.1.1 dev wlan0 proto dhcp")
                        == IpGuardPolicy.NETLINK_ROUTE_CHANGE
                        && IpGuardPolicy.classifyNetlinkLine("default via 10.0.0.1 dev rmnet_data0")
                        == IpGuardPolicy.NETLINK_ROUTE_CHANGE
                        && IpGuardPolicy.classifyNetlinkLine("1: lo: <LOOPBACK,UP> state UNKNOWN")
                        == IpGuardPolicy.NETLINK_IGNORE
                        && IpGuardPolicy.classifyNetlinkLine("fe80::/64 dev wlan0 proto kernel")
                        == IpGuardPolicy.NETLINK_IGNORE);
    }

    private static void personasCatalogAssetIsValidAndSelfConsistent() {
        java.nio.file.Path path = java.nio.file.Paths.get("assets", "catalog", "personas.txt");
        if (!java.nio.file.Files.isRegularFile(path)) {
            path = java.nio.file.Paths.get("app", "assets", "catalog", "personas.txt");
        }
        String text = "";
        try {
            text = new String(java.nio.file.Files.readAllBytes(path),
                    java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) {
            check("personas.txt readable", false, e.toString());
            return;
        }
        Map<String, String> raw = new LinkedHashMap<String, String>();
        raw.put(Tables.PERSONAS, text);
        List<String[]> rows = Tables.parse(raw).personas();
        check("personas.txt contains >= 75 overseas-only verified certified devices",
                rows.size() >= 75, "count=" + rows.size());
        Set<String> seenLabels = new LinkedHashSet<String>();
        boolean allValid = true;
        boolean noDomestic = true;
        int countApi36 = 0;
        int countApi35 = 0;
        int countPatch2026 = 0;
        int countPatch2025 = 0;
        String badRow = "";
        String domesticRow = "";
        for (String[] r : rows) {
            if (r.length != 14) {
                allValid = false;
                badRow = "cols=" + r.length;
                break;
            }
            if (PersonaSynth.isDomesticOemDevice(r[1], r[2], r[3], r[8])) {
                noDomestic = false;
                domesticRow = r[0] + " (" + r[1] + "/" + r[2] + ")";
            }
            for (String c : r) {
                if (c == null || c.trim().isEmpty()) {
                    allValid = false;
                    badRow = "empty in " + r[0];
                    break;
                }
            }
            if (!allValid) break;
            if (!seenLabels.add(r[0].toLowerCase(java.util.Locale.ROOT))) {
                allValid = false;
                badRow = "dup label " + r[0];
                break;
            }
            int expectedSdk = PersonaSynth.sdkForRelease(r[11]);
            if (expectedSdk <= 0 || !String.valueOf(expectedSdk).equals(r[12])) {
                allValid = false;
                badRow = "sdk mismatch " + r[0] + " rel=" + r[11] + " sdk=" + r[12];
                break;
            }
            if (expectedSdk == 36) countApi36++;
            if (expectedSdk == 35) countApi35++;
            if (!r[13].matches("\\d{4}-\\d{2}-\\d{2}")) {
                allValid = false;
                badRow = "bad patch " + r[0] + " " + r[13];
                break;
            }
            if (r[13].startsWith("2026-")) countPatch2026++;
            if (r[13].startsWith("2025-")) countPatch2025++;
            String fpExpected = r[2] + "/" + r[5] + "/" + r[4] + ":" + r[11] + "/" + r[9] + "/" + r[10] + ":user/release-keys";
            if (!fpExpected.equals(r[8]) || r[5].toLowerCase(java.util.Locale.ROOT).contains("_beta")) {
                allValid = false;
                badRow = "fp/beta mismatch " + r[0] + " " + r[8] + " vs " + fpExpected;
                break;
            }
        }
        check("Every personas.txt row has 14 self-consistent official release-keys fields",
                allValid, badRow);
        check("personas.txt contains only verified overseas/global models (zero domestic CN editions)",
                noDomestic, domesticRow);
        check("personas.txt covers 2025-2026 Android 15/16 mainstream overseas flagships & refreshed patches",
                countApi36 >= 20 && countApi35 >= 25 && countPatch2026 >= 20 && countPatch2025 >= 25
                        && seenLabels.contains("pixel 10")
                        && seenLabels.contains("pixel 10 pro")
                        && seenLabels.contains("pixel 10 pro xl")
                        && seenLabels.contains("pixel 10 pro fold")
                        && seenLabels.contains("pixel 10a")
                        && seenLabels.contains("galaxy s26 ultra")
                        && seenLabels.contains("galaxy s26+")
                        && seenLabels.contains("galaxy s26")
                        && seenLabels.contains("galaxy z fold7")
                        && seenLabels.contains("galaxy z flip7")
                        && seenLabels.contains("galaxy s25 edge")
                        && seenLabels.contains("galaxy s25+")
                        && seenLabels.contains("galaxy s25")
                        && seenLabels.contains("oneplus 15")
                        && seenLabels.contains("oneplus 13r")
                        && seenLabels.contains("xiaomi 15 ultra")
                        && seenLabels.contains("xperia 1 vii")
                        && seenLabels.contains("nothing phone 3")
                        && seenLabels.contains("nothing 3a pro")
                        && seenLabels.contains("zenfone 12 ultra")
                        && seenLabels.contains("moto razr 60 ultra"),
                "api36=" + countApi36 + " api35=" + countApi35
                        + " p2026=" + countPatch2026 + " p2025=" + countPatch2025);

        // Full-catalog synthesis coherence check across ALL curated models in personas.txt
        // on BOTH Android 15 (API 35) and Android 16 (API 36) host alignments:
        boolean allCoherent = true;
        String badCoherence = "";
        int rowIdx = 0;
        for (String[] r : rows) {
            rowIdx++;
            String[] crossed = PersonaSynth.cross(r, 1000L + rowIdx);
            int[] hostSdks = {35, 36};
            String[] hostRels = {"15", "16"};
            for (int hi = 0; hi < hostSdks.length; hi++) {
                String[] aligned = PersonaSynth.alignToHostSdk(crossed, hostSdks[hi], hostRels[hi], 2000L + rowIdx + hi * 100);
                String[] soc = PersonaSynth.socFor(aligned[1], aligned[3], aligned[4], aligned[6], aligned[7]);
                String bl = PersonaSynth.syntheticBootloader(aligned[2], aligned[4], aligned[3], aligned[9], aligned[10]);
                String radio = PersonaSynth.syntheticRadioVersion(aligned[2], aligned[4], aligned[3], aligned[9], aligned[10]);
                String mmsUa = PersonaSynth.syntheticMmsUserAgent(aligned[3]);
                BuildValues bv = fromRow(aligned).toBuilder()
                        .release(aligned[11])
                        .sdkInt(hostSdks[hi])
                        .sdkIntFull(hostSdks[hi] >= 36 ? hostSdks[hi] * 100000 : 0)
                        .build();
                Finding f = new FingerprintCoherenceProbe().run(base().buildValues(bv).build());
                if (f.status() != Status.PASS || soc == null || soc.length != 3
                        || soc[0].isEmpty() || soc[1].isEmpty() || soc[2].isEmpty()
                        || bl.isEmpty() || radio.isEmpty() || !mmsUa.contains(aligned[3].replaceAll("[^A-Za-z0-9._-]+", "-"))) {
                    allCoherent = false;
                    badCoherence = r[0] + " (sdk=" + hostSdks[hi] + ") -> " + f.status() + "/" + f.reason();
                    break;
                }
            }
            if (!allCoherent) break;
        }
        check("All curated personas.txt models pass full hardware derivation & FingerprintCoherenceProbe",
                allCoherent, badCoherence);

        // Verify 2025-2026 new flagship SoC + GPU + CPU derivation consistency
        String[] s26uSoc = PersonaSynth.socFor("samsung", "SM-S948B", "m3q", "qcom", "canoe");
        PersonaSynth.VulkanGpu s26uGpu = PersonaSynth.vulkanGpuForModel("samsung", "SM-S948B", s26uSoc[1]);
        String[] s26Soc = PersonaSynth.socFor("samsung", "SM-S942B", "m1s", "s5e9965", "erd9965");
        PersonaSynth.VulkanGpu s26Gpu = PersonaSynth.vulkanGpuForModel("samsung", "SM-S942B", s26Soc[1]);
        String[] p10aSoc = PersonaSynth.socFor("Google", "Pixel 10a", "stallion", "stallion", "stallion");
        PersonaSynth.VulkanGpu p10aGpu = PersonaSynth.vulkanGpuForModel("google", "Pixel 10a", p10aSoc[1]);
        String[] p10xlSoc = PersonaSynth.socFor("Google", "Pixel 10 Pro XL", "mustang", "mustang", "mustang");
        PersonaSynth.VulkanGpu p10xlGpu = PersonaSynth.vulkanGpuForModel("google", "Pixel 10 Pro XL", p10xlSoc[1]);
        String[] np3Soc = PersonaSynth.socFor("Nothing", "A024", "Metroid", "qcom", "tuna");
        PersonaSynth.VulkanGpu np3Gpu = PersonaSynth.vulkanGpuForModel("Nothing", "A024", np3Soc[1]);
        check("2025-2026 flagship SoC/GPU coherence (SM8850/Adreno840, Exynos2600/Xclipse960, TensorG5/PowerVR, Pixel10a/MaliG715, SM8735/Adreno825)",
                "SM8850".equals(s26uSoc[1]) && s26uGpu != null && "Adreno (TM) 840".equals(s26uGpu.deviceName)
                        && "Exynos 2600".equals(s26Soc[1]) && s26Gpu != null && "Samsung Xclipse 960".equals(s26Gpu.deviceName)
                        && "Tensor G4".equals(p10aSoc[1]) && p10aGpu != null && "Mali-G715".equals(p10aGpu.deviceName)
                        && "Tensor G5".equals(p10xlSoc[1]) && p10xlGpu != null && "PowerVR DXT-48-1536".equals(p10xlGpu.deviceName)
                        && "SM8735".equals(np3Soc[1]) && np3Gpu != null && "Adreno (TM) 825".equals(np3Gpu.deviceName),
                "s26u=" + s26uSoc[1] + " p10a=" + p10aSoc[1] + "/" + (p10aGpu == null ? "null" : p10aGpu.deviceName));

        check("Domestic OEM pool flags China-market editions while allowing verified global editions",
                PersonaSynth.isDomesticOemDevice("Xiaomi", "Xiaomi", "MI 6", "Xiaomi/sagit/sagit:15/AP3A")
                        && PersonaSynth.isDomesticOemDevice("Xiaomi", "Xiaomi", "23127PN0CC", "Xiaomi/houji/houji:15/AQ3A/OS2.0.1.0.VNCCNXM:user/release-keys")
                        && PersonaSynth.isDomesticOemDevice("HUAWEI", "HONOR", "P60", "HUAWEI/p60/p60:14/x")
                        && PersonaSynth.isDomesticOemDevice("OnePlus", "OnePlus", "PJZ110", "OnePlus/PJZ110/OP5D0DL1:15/UKQ1/V.1:user/release-keys")
                        && PersonaSynth.isDomesticOemDevice("vivo", "iQOO", "V2308A", "vivo/V2308/V2308:14/UP1A/originos:user/release-keys")
                        && PersonaSynth.isDomesticOemDevice("samsung", "samsung", "SM-S9380", "samsung/pa3qzcx/pa3q:15/BP3A/S9380ZCU1:user/release-keys")
                        && !PersonaSynth.isDomesticOemDevice("Xiaomi", "Xiaomi", "23127PN0CG", "Xiaomi/houji_global/houji:15/AQ3A/OS2.0.203.0.VNCMIXM:user/release-keys")
                        && !PersonaSynth.isDomesticOemDevice("OnePlus", "OnePlus", "CPH2655", "OnePlus/CPH2655EE/OP5D0DL1:15/UKQ1/V.2f9c1a:user/release-keys")
                        && !PersonaSynth.isDomesticOemDevice("motorola", "motorola", "cancun", "motorola/cancun_g/cancun:13/TLB33/07072101:user/release-keys")
                        && !PersonaSynth.isDomesticOemDevice("samsung", "samsung", "SM-S938B", "samsung/pa3qxeea/pa3q:15/BP3A/S938BXXS3:user/release-keys")
                        && !PersonaSynth.isDomesticOemDevice("Google", "google", "Pixel 9 Pro", "google/caiman/caiman:15/AP3A")
                        && !PersonaSynth.isDomesticOemDevice("Sony", "Sony", "XQ-EC54", "Sony/XQ-EC54/XQ-EC54:15/x")
                        && PersonaSynth.shouldRecommendDeviceSpoof(true, false, "Xiaomi", "Xiaomi", "MI 6", "")
                        && !PersonaSynth.shouldRecommendDeviceSpoof(true, false, "Xiaomi", "Xiaomi", "23127PN0CG", "Xiaomi/houji_global/houji:15/AQ3A/OS2.0.203.0.VNCMIXM:user/release-keys")
                        && !PersonaSynth.shouldRecommendDeviceSpoof(true, true, "Xiaomi", "Xiaomi", "MI 6", "")
                        && !PersonaSynth.shouldRecommendDeviceSpoof(false, false, "Xiaomi", "Xiaomi", "MI 6", "")
                        && !PersonaSynth.shouldRecommendDeviceSpoof(true, false, "samsung", "samsung", "SM-S938B", ""));

        PreflightVerdict domAdv = PreflightVerdict.evaluate(new PreflightVerdict.Input(
                true, "JP", 0, false, false, true, "JP", false, false, false, "JP",
                false, "GB", "", true, "MI 6"));
        check("Domestic host device triggers non-blocking CAUTION warning (never BLOCKED) with SPOOF_DEVICE action",
                domAdv.level == PreflightVerdict.Level.CAUTION
                        && domAdv.blockerCount == 0
                        && domAdv.warningCount == 1
                        && domAdv.primaryAction == PreflightVerdict.PrimaryAction.SPOOF_DEVICE
                        && domAdv.issues.get(0).code == PreflightVerdict.Code.DOMESTIC_HOST_DEVICE);

        String sampleIpLink = "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 link/loopback\n"
                + "10: rmnet_data1: <UP,LOWER_UP> mtu 1500 link/[530]\n"
                + "26: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 link/ether\n"
                + "59: netproxy: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 9000 link/none\n"
                + "60: myvpn0@NONE: <POINTOPOINT,UP> mtu 1500 link/none\n";
        String sampleTunFlags = "/sys/class/net/netproxy/tun_flags\n/sys/class/net/custom_box/tun_flags\n";
        List<String> discoveredTunnels = NetworkRules.parseTunnelInterfaces(sampleIpLink, sampleTunFlags);
        check("parseTunnelInterfaces dynamically detects netproxy/custom TUN without hiding wlan0 or rmnet",
                discoveredTunnels.contains("netproxy")
                        && discoveredTunnels.contains("custom_box")
                        && discoveredTunnels.contains("myvpn0")
                        && !discoveredTunnels.contains("wlan0")
                        && !discoveredTunnels.contains("rmnet_data1")
                        && !discoveredTunnels.contains("lo"),
                discoveredTunnels.toString());

        String rawUa = "Mozilla/5.0 (Linux; Android 15; MI 6 Build/AP3A.240905.015; wv) AppleWebKit/537.36";
        String rwUa = BodyguardEventCodec.rewriteUserAgent(rawUa, "15", "Pixel 9 Pro");
        String reducedUa = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36";
        check("rewriteUserAgent updates model while preserving Build suffix and Chromium K reduction",
                rwUa.contains("Android 15; Pixel 9 Pro Build/AP3A.240905.015")
                        && !rwUa.contains("MI 6")
                        && BodyguardEventCodec.rewriteUserAgent(reducedUa, "15", "Pixel 9 Pro")
                                .contains("Android 15; K)"));

        check("Fail-closed guard mode kills without persona in BLOCK_KILL only",
                BodyguardPolicy.shouldFailClosedWithoutPersona("BLOCK_KILL")
                        && !BodyguardPolicy.shouldFailClosedWithoutPersona("OBSERVE")
                        && !BodyguardPolicy.shouldFailClosedWithoutPersona("OFF")
                        && !BodyguardPolicy.shouldFailClosedWithoutPersona("")
                        && !BodyguardPolicy.shouldFailClosedWithoutPersona(null)
                        && BodyguardPolicy.MODE_OBSERVE.equals(BodyguardPolicy.parseGuardMode("OBSERVE\n")));

        check("Active-target cross-lock blocks other primary targets while allowing companions",
                "claude".equals(BodyguardPolicy.parseActiveTarget("  CLAUDE \n"))
                        && "".equals(BodyguardPolicy.parseActiveTarget("../bad"))
                        && BodyguardPolicy.isTargetAllowedByActiveLock("", "chatgpt")
                        && BodyguardPolicy.isTargetAllowedByActiveLock("claude", "claude")
                        && BodyguardPolicy.isTargetAllowedByActiveLock("claude",
                                TargetRegistry.primaryOf(TargetRegistry.DUET).id())
                        && !BodyguardPolicy.isTargetAllowedByActiveLock("claude", "chatgpt")
                        && !BodyguardPolicy.isTargetAllowedByActiveLock("chatgpt", "claude")
                        && !BodyguardPolicy.isTargetAllowedByActiveLock("chatgpt",
                                TargetRegistry.primaryOf(TargetRegistry.DUET).id())
                        && IpGuardPolicy.isStaleLockResolved("AU", "target:locked-to-claude")
                        && !IpGuardPolicy.isStaleLockResolved("", "target:locked-to-claude"));
    }

    private static void personaEditRulesAndGeoCitiesWork() {
        check("validOperatorCode accepts 5-6 digits only",
                PersonaEditRules.validOperatorCode("44020")
                        && PersonaEditRules.validOperatorCode("310260")
                        && !PersonaEditRules.validOperatorCode("440")
                        && !PersonaEditRules.validOperatorCode("4402a"));
        check("validCarrierName enforces printable length",
                PersonaEditRules.validCarrierName("SoftBank")
                        && !PersonaEditRules.validCarrierName("")
                        && !PersonaEditRules.validCarrierName("bad\nname"));
        check("mccMatchesRegion validates multi-MCC lists",
                PersonaEditRules.mccMatchesRegion("310260", "310/311")
                        && PersonaEditRules.mccMatchesRegion("311480", "310/311")
                        && !PersonaEditRules.mccMatchesRegion("44020", "310/311"));
        check("carrierIdFor resolves curated carriers",
                PersonaEditRules.carrierIdFor("44010", "docomo") == 1185
                        && PersonaEditRules.carrierIdFor("310260", "T-Mobile") == 1
                        && PersonaEditRules.carrierIdFor("44020", "SoftBank") == -1);
        String randAid = PersonaEditRules.randomAid(new java.util.Random(42L));
        check("randomAid generates valid 16-hex lowercase id",
                PersonaEditRules.validAid(randAid)
                        && !PersonaEditRules.validAid("ZZZZZZZZZZZZZZZZ")
                        && !PersonaEditRules.validAid("1234"));
        long epoch = 1700000000000L;
        check("tzOffsetDiffers detects cross-zone offsets accurately",
                PersonaEditRules.tzOffsetDiffers("America/New_York", "America/Los_Angeles", epoch)
                        && !PersonaEditRules.tzOffsetDiffers("Asia/Tokyo", "Asia/Tokyo", epoch)
                        && !PersonaEditRules.tzOffsetDiffers("Asia/Tokyo", "Asia/Seoul", epoch));
        GeoTable gt = GeoTable.parse(
                "us||39.8|-98.5|\n"
                + "us|New York|40.71|-74.00|America/New_York\n"
                + "us|Los Angeles|34.05|-118.24|America/Los_Angeles\n"
                + "jp|Tokyo|35.67|139.65|Asia/Tokyo\n");
        List<GeoTable.Point> usCities = gt.citiesForIso("US");
        check("GeoTable.citiesForIso returns city rows only",
                usCities.size() == 2 && "New York".equals(usCities.get(0).city)
                        && "Los Angeles".equals(usCities.get(1).city));
    }

    private static void preflightVerdictPrioritizesBlockersAndWarnings() {
        // Clean ready state (stopped)
        PreflightVerdict ready = PreflightVerdict.evaluate(new PreflightVerdict.Input(
                true, "JP", 0, false, false, true, "JP", false, false, false, "JP"));
        check("Clean JP persona evaluates READY with NONE action",
                ready.level == PreflightVerdict.Level.READY
                        && !ready.targetRunning
                        && ready.issues.isEmpty()
                        && ready.primaryAction == PreflightVerdict.PrimaryAction.NONE);

        // Clean running state (target already launched under applied KR persona) must NOT block
        PreflightVerdict runningClean = PreflightVerdict.evaluate(new PreflightVerdict.Input(
                true, "KR", 0, false, true, true, "KR", false, false, false, "KR"));
        check("Clean running KR persona evaluates READY without TARGET_RUNNING blocker",
                runningClean.level == PreflightVerdict.Level.READY
                        && runningClean.targetRunning
                        && runningClean.issues.isEmpty()
                        && runningClean.primaryAction == PreflightVerdict.PrimaryAction.NONE);

        // Clean running state with unprobed exit evaluates CAUTION (not BLOCKED)
        PreflightVerdict runningUnprobed = PreflightVerdict.evaluate(new PreflightVerdict.Input(
                true, "KR", 0, false, true, false, "", false, false, false, "KR"));
        check("Clean running KR persona with unprobed exit evaluates CAUTION, not BLOCKED",
                runningUnprobed.level == PreflightVerdict.Level.CAUTION
                        && runningUnprobed.blockerCount == 0
                        && runningUnprobed.primaryAction == PreflightVerdict.PrimaryAction.PROBE_NETWORK);

        // Running target under active network leak blocks with STOP_TARGET
        PreflightVerdict runningLeak = PreflightVerdict.evaluate(new PreflightVerdict.Input(
                true, "KR", 0, false, true, true, "KR", false, false, true, "KR"));
        check("Running target with active network leak blocks and prioritizes STOP_TARGET",
                runningLeak.level == PreflightVerdict.Level.BLOCKED
                        && runningLeak.blockerCount == 1
                        && runningLeak.primaryAction == PreflightVerdict.PrimaryAction.STOP_TARGET);

        // Target running with drifted persona beats all other blockers/warnings
        PreflightVerdict running = PreflightVerdict.evaluate(new PreflightVerdict.Input(
                true, "JP", 2, false, true, true, "US", false, true, false, "US"));
        check("Running drifted target evaluates BLOCKED and prioritizes STOP_TARGET",
                running.level == PreflightVerdict.Level.BLOCKED
                        && running.blockerCount == 2
                        && running.primaryAction == PreflightVerdict.PrimaryAction.STOP_TARGET);

        // Native restricted SIM blocks and suggests PICK_REGION
        PreflightVerdict nativeBan = PreflightVerdict.evaluate(new PreflightVerdict.Input(
                false, "", 0, true, false, false, "", false, false, false, ""));
        check("Native restricted SIM evaluates BLOCKED with PICK_REGION",
                nativeBan.level == PreflightVerdict.Level.BLOCKED
                        && nativeBan.primaryAction == PreflightVerdict.PrimaryAction.PICK_REGION);

        // Caution: datacenter IP + store mismatch + egress mismatch
        PreflightVerdict caution = PreflightVerdict.evaluate(new PreflightVerdict.Input(
                true, "JP", 0, false, false, true, "US", false, true, false, "US"));
        check("Egress mismatch + datacenter + store evaluates CAUTION with ALIGN_EGRESS",
                caution.level == PreflightVerdict.Level.CAUTION
                        && caution.warningCount == 3
                        && caution.primaryAction == PreflightVerdict.PrimaryAction.ALIGN_EGRESS);

        // Unprobed exit on active persona recommends PROBE_NETWORK
        PreflightVerdict unprobed = PreflightVerdict.evaluate(new PreflightVerdict.Input(
                true, "JP", 0, false, false, false, "", false, false, false, "JP"));
        check("Unprobed exit evaluates CAUTION with PROBE_NETWORK",
                unprobed.level == PreflightVerdict.Level.CAUTION
                        && unprobed.primaryAction == PreflightVerdict.PrimaryAction.PROBE_NETWORK);

        // Native mode with Bodyguard BLOCK_KILL + CN TZ + KR!=GB exit must NEVER evaluate READY
        PreflightVerdict mi6NativeBlocked = PreflightVerdict.evaluate(new PreflightVerdict.Input(
                false, "", 0, false, false, true, "KR", false, false, false, "",
                true, "GB", "tz:Asia/Shanghai"));
        check("Native mode with NO_PERSONA_BLOCKED, CN TZ, and KR!=GB exit evaluates BLOCKED with PICK_REGION",
                mi6NativeBlocked.level == PreflightVerdict.Level.BLOCKED
                        && mi6NativeBlocked.blockerCount == 2
                        && mi6NativeBlocked.warningCount == 1
                        && mi6NativeBlocked.primaryAction == PreflightVerdict.PrimaryAction.PICK_REGION);

        // Native mode with clean UK SIM + UK exit + Europe/London + non-blocking guard evaluates READY
        PreflightVerdict nativeClean = PreflightVerdict.evaluate(new PreflightVerdict.Input(
                false, "", 0, false, false, true, "GB", false, false, false, "",
                false, "GB", ""));
        check("Native mode with coherent UK SIM, UK exit, clean TZ, and non-blocking guard evaluates READY",
                nativeClean.level == PreflightVerdict.Level.READY && nativeClean.issues.isEmpty());

        // SimPolicy contradiction detector & stale carrier rejection
        Map<String, String> simRaw = new LinkedHashMap<String, String>();
        simRaw.put(Tables.MCC, "234=gb\n262=de\n450=kr\n460=cn\n");
        simRaw.put(Tables.CARRIERS, "23410=o2|giffgaff|tesco\n26207=o2\n45005=skt|sk telecom\n");
        simRaw.put(Tables.RESTRICTED_REGIONS, "cn=all|460|China Mainland\nhk=all|454|Hong Kong\n");
        Tables t = Tables.parse(simRaw);
        check("SimPolicy detects UK 23410 paired with stale kr ISO or SKT carrier",
                "iso:GB!=KR".equals(SimPolicy.detectSimContradiction(t, "23410", "kr", "SKT"))
                        && "carrier:SKT!=23410(GB)".equals(SimPolicy.detectSimContradiction(t, "23410", "gb", "SKT"))
                        && SimPolicy.detectSimContradiction(t, "23410", "gb", "O2 - UK").isEmpty()
                        && SimPolicy.detectSimContradiction(t, "26207", "de", "O2").isEmpty()
                        && SimPolicy.detectSimContradiction(t, "23410", "gb", "BetterRoaming").isEmpty());
        SimPolicy.Decision ukStaleCarrier = SimPolicy.evaluate(
                t, "claude", true, "23410", "gb", "SKT", "", null, null);
        check("SimPolicy.resolveCarrier rejects contradicting SKT on UK 23410 and falls back to o2",
                ukStaleCarrier.preserveRealSim && "o2".equalsIgnoreCase(ukStaleCarrier.resolvedCarrier),
                ukStaleCarrier.resolvedCarrier);
        check("SimPolicy detects restricted native timezone and locale",
                "tz:Asia/Shanghai".equals(SimPolicy.isRestrictedTimezoneOrLocale(t, "claude", "Asia/Shanghai", "en-GB"))
                        && "locale:zh-CN".equals(SimPolicy.isRestrictedTimezoneOrLocale(t, "claude", "Europe/London", "zh-CN"))
                        && SimPolicy.isRestrictedTimezoneOrLocale(t, "claude", "Europe/London", "en-GB").isEmpty());

        // Orphaned CarrierConfig mOverrideConfigs detection, per-slot formatting, and clean restore carrier
        String ccDirty = "Phone Id = 0\n"
                + "    Default Values from CarrierConfigManager :\n"
                + "            carrier_name_override_bool = false\n"
                + "            sim_country_iso_override_string = \n"
                + "    mPersistentOverrideConfigs : null\n"
                + "    mOverrideConfigs :\n"
                + "            carrier_name_override_bool = true\n"
                + "            carrier_name_string = SKT\n"
                + "            sim_country_iso_override_string = kr\n"
                + "Phone Id = 1\n"
                + "    mOverrideConfigs : null\n";
        String ccClean = "Phone Id = 0\n"
                + "    Default Values from CarrierConfigManager :\n"
                + "            carrier_name_override_bool = false\n"
                + "            carrier_name_string = \n"
                + "            sim_country_iso_override_string = \n"
                + "    mPersistentOverrideConfigs : null\n"
                + "    mOverrideConfigs : null\n"
                + "    2026-11-26T22:54:40 - overrideConfig: subId=1, overrides={sim_country_iso_override_string=kr}\n";
        check("SimPolicy.hasCarrierConfigOverride detects active/orphaned mOverrideConfigs and ignores defaults/logs",
                SimPolicy.hasCarrierConfigOverride(ccDirty)
                        && !SimPolicy.hasCarrierConfigOverride(ccClean)
                        && !SimPolicy.hasCarrierConfigOverride(""));
        check("SimPolicy.formatSlotList preserves active slot index without polluting empty slots",
                ",23410".equals(SimPolicy.formatSlotList(2, new int[]{1}, new String[]{"23410"}))
                        && "46000,23410".equals(SimPolicy.formatSlotList(2, new int[]{0, 1}, new String[]{"46000", "23410"})));
        check("SimPolicy.cleanRestoreCarrierName rejects stale SKT on UK 23410 and preserves valid names",
                "o2".equalsIgnoreCase(SimPolicy.cleanRestoreCarrierName(t, "23410", "SKT", ""))
                        && "giffgaff".equals(SimPolicy.cleanRestoreCarrierName(t, "23410", "SKT", "giffgaff"))
                        && "O2 - UK".equals(SimPolicy.cleanRestoreCarrierName(t, "23410", "O2 - UK", "")));
    }

    private static void ipv6PolicyDefaultsOffAndBuildsWatchdogCommands() {
        check("Ipv6Policy defaults null/empty/unknown modes to off",
                Ipv6Policy.MODE_OFF.equals(Ipv6Policy.parseMode(null))
                        && Ipv6Policy.MODE_OFF.equals(Ipv6Policy.parseMode(""))
                        && Ipv6Policy.MODE_OFF.equals(Ipv6Policy.parseMode("unknown"))
                        && Ipv6Policy.isDisabled(null)
                        && Ipv6Policy.isDisabled("off"));
        check("Ipv6Policy parses spoof/on/true as enabled",
                Ipv6Policy.MODE_SPOOF.equals(Ipv6Policy.parseMode("spoof"))
                        && Ipv6Policy.MODE_SPOOF.equals(Ipv6Policy.parseMode("ON"))
                        && !Ipv6Policy.isDisabled("spoof"));
        String offCmd = Ipv6Policy.shellSyncCommand(false);
        check("Ipv6Policy disable command exempts IMS/lo/all/default while disabling internet IPv6 and starting watchdog",
                offCmd.contains(Ipv6Policy.MODE_PATH)
                        && offCmd.contains("mv -f ")
                        && offCmd.contains("echo 0 > /proc/sys/net/ipv6/conf/default/disable_ipv6")
                        && offCmd.contains("echo 0 > /proc/sys/net/ipv6/conf/all/disable_ipv6")
                        && !offCmd.contains("echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6")
                        && !offCmd.contains("echo 1 > /proc/sys/net/ipv6/conf/default/disable_ipv6")
                        && offCmd.contains("extra: ims")
                        && offCmd.contains("rmnet_ipa*")
                        && offCmd.contains("epdg*")
                        && offCmd.contains("r_rmnet_data*")
                        && offCmd.contains("ipsec*")
                        && offCmd.contains("xfrm*")
                        && offCmd.contains("conf/lo/disable_ipv6")
                        && offCmd.contains("ip -6 monitor address link")
                        && offCmd.contains("ip -6 addr flush dev")
                        && offCmd.contains("cmp -s ")
                        && offCmd.contains("SCRIPT_CHANGED")
                        && !offCmd.contains("\\bINTERNET\\b")
                        && !offCmd.contains("\\b(IMS|EIMS)\\b")
                        && offCmd.contains("[:& ]INTERNET([]& ]|$)")
                        && offCmd.contains("[:& ](IMS|EIMS)([]& ]|$)")
                        && offCmd.contains(Ipv6Policy.GUARD_PID_PATH)
                        && offCmd.contains(Ipv6Policy.LEGACY_PID_PATH)
                        && offCmd.contains("/proc/$P/cmdline")
                        && offCmd.contains("99-disable-ipv6\\.sh"));
        String onCmd = Ipv6Policy.shellSyncCommand(true);
        check("Ipv6Policy restore command stops all watchdogs including legacy 99-disable-ipv6 and restores disable_ipv6=0",
                onCmd.contains(Ipv6Policy.MODE_SPOOF)
                        && onCmd.contains(Ipv6Policy.GUARD_PID_PATH)
                        && onCmd.contains(Ipv6Policy.LEGACY_PID_PATH)
                        && onCmd.contains("/proc/$P/cmdline")
                        && onCmd.contains("99-disable-ipv6\\.sh")
                        && onCmd.contains("ipv6-guard\\.sh")
                        && onCmd.contains("echo 0 > /proc/sys/net/ipv6/conf/default/disable_ipv6")
                        && onCmd.contains("echo 0 > /proc/sys/net/ipv6/conf/all/disable_ipv6"));
        check("BodyguardPolicy blocks background process spawns only and never short-circuits activity spawns",
                BodyguardPolicy.shouldBlockProcessStart("service")
                        && BodyguardPolicy.shouldBlockProcessStart("broadcast")
                        && BodyguardPolicy.shouldBlockProcessStart("content provider")
                        && BodyguardPolicy.shouldBlockProcessStart("job")
                        && !BodyguardPolicy.shouldBlockProcessStart("activity")
                        && !BodyguardPolicy.shouldBlockProcessStart("top-activity")
                        && !BodyguardPolicy.shouldBlockProcessStart("next-top-activity")
                        && !BodyguardPolicy.shouldBlockProcessStart("")
                        && !BodyguardPolicy.shouldBlockProcessStart(null));
        String uninstallCmd = IpGuardPolicy.shellUninstallCleanupCommand(
                java.util.Arrays.asList("claude", "chatgpt"));
        check("IpGuardPolicy uninstall cleanup unblocks iptables, unlocks SystemBodyguardHooks, disarms guard.mode, and restores IPv6",
                uninstallCmd.contains(IpGuardPolicy.IPTABLES_CHAIN)
                        && uninstallCmd.contains("claude.unlock")
                        && uninstallCmd.contains("chatgpt.unlock")
                        && uninstallCmd.contains("claude.lock")
                        && uninstallCmd.contains("chatgpt.lock")
                        && uninstallCmd.contains("guard.mode")
                        && uninstallCmd.contains(BodyguardPolicy.MODE_OFF)
                        && uninstallCmd.contains(Ipv6Policy.MODE_SPOOF));
        check("PersonaSynth aligns partition fingerprints and covers all 9 partitions including odm_dlkm",
                java.util.Arrays.asList(PersonaSynth.PARTITION_FINGERPRINT_PROPS)
                        .contains("ro.odm_dlkm.build.fingerprint")
                        && PersonaSynth.PARTITION_FINGERPRINT_PROPS.length == 9
                        && "lineage/sagit/sagit:15/AP3A.241005.015/1:user/release-keys".equals(
                                PersonaSynth.alignPartitionFingerprint(
                                        "lineage/sagit/sagit:15/AP3A.241005.015/1:userdebug/test-keys", ""))
                        && "samsung/pa3qxxx/pa3q:15/AP3A.240905.015/S938B:user/release-keys".equals(
                                PersonaSynth.alignPartitionFingerprint(
                                        "lineage/sagit/sagit:15/AP3A/1:eng/dev-keys",
                                        "samsung/pa3qxxx/pa3q:15/AP3A.240905.015/S938B:user/release-keys")));
    }

    private static void diagnosticArchiveParserSplitsStagingCachesCleanly() {
        Map<String, String> raw = new LinkedHashMap<String, String>();
        raw.put("sentry_breadcrumbs",
                "BINHDR  {\"timestamp\":\"2026-11-20T14:42:51.756Z\",\"category\":\"network.event\","
                        + "\"data\":{\"vpn_active\":false,\"network_type\":\"wifi\"}}  "
                        + "\u0001{{\"timestamp\":\"2026-11-20T14:42:52.683Z\",\"category\":\"http\",\"type\":\"http\","
                        + "\"data\":{\"http.start_timestamp\":1795185772034,\"http.end_timestamp\":1795185772683,"
                        + "\"status_code\":200,\"method\":\"GET\",\"cf_ray\":\"a5d8394ccb12eaa3-ICN\","
                        + "\"request_id\":\"req_011ChEMepnb7qYyhumhRPvGU\","
                        + "\"url\":\"https://claude.ai/bootstrap?secret=do_not_keep\"}} "
                        + "{\"category\":\"Analytics Event\",\"message\":\"claudeai.networking.cronet.request_success\","
                        + "\"data\":{\"endpoint\":\"/bootstrap\",\"protocol\":\"h2\",\"tls_diverted\":\"false\"}} "
                        + "{\"category\":\"Analytics Event\",\"message\":\"claudeai.app.process_started\","
                        + "\"data\":{\"sign_in_browser\":\"chrome\",\"webview_package\":\"com.android.webview\",\"webview_version\":\"152.0\"}}");
        raw.put("sentry_tags_full", "{\"active_screen\":\"Welcome\",\"app_start_destination\":\"login_app\"}");
        raw.put("sentry_envelopes", "2\n");
        raw.put("datadog_view",
                "   HDR{\"date\":1795185781697,\"os\":{\"name\":\"Android\"},\"application\":{\"current_locale\":\"ko-KR\"},"
                        + "\"service\":\"claude-android\",\"view\":{\"name\":\"Background\","
                        + "\"error\":{\"count\":0},\"crash\":{\"count\":0},\"resource\":{\"count\":5}}}");
        raw.put("bootstrap_cache",
                "{\"response\":{\"growthbook\":{\"features\":{"
                        + "\"k1\":{\"defaultValue\":true,\"rules\":[{\"id\":\"r1\"}]},"
                        + "\"k2\":{\"defaultValue\":false}},\"hashing_algorithm\":\"sha256\"}},"
                        + "\"cachedAtMillis\":1795185772687}");

        DiagnosticArchiveParser.Bundle b = DiagnosticArchiveParser.parse("claude", raw, 1795185800000L);
        check("DiagnosticArchiveParser extracts HTTP event with query stripped, POP, and cronet enrichment",
                b.httpEvents.size() == 1
                        && "GET".equals(b.httpEvents.get(0).method)
                        && "claude.ai".equals(b.httpEvents.get(0).host)
                        && "/bootstrap".equals(b.httpEvents.get(0).path)
                        && !b.httpEvents.get(0).path.contains("secret")
                        && b.httpEvents.get(0).statusCode == 200
                        && b.httpEvents.get(0).durationMs == 649L
                        && "ICN".equals(b.httpEvents.get(0).edgePop)
                        && "h2".equals(b.httpEvents.get(0).protocol)
                        && "false".equals(b.httpEvents.get(0).tlsDiverted));
        check("DiagnosticArchiveParser extracts Datadog current_locale",
                "ko-KR".equals(b.datadogLocale));

        Map<String, String> sigMap = new LinkedHashMap<String, String>();
        for (DiagnosticArchiveParser.DimSignal s : b.dimSignals) {
            sigMap.put(s.signalKey, s.signalValue);
        }
        check("DiagnosticArchiveParser extracts multi-dim staging signals across network/runtime/datadog/response/crash",
                "false".equals(sigMap.get("vpn_active"))
                        && "wifi".equals(sigMap.get("network_type"))
                        && "ICN".equals(sigMap.get("cf_edge_pop"))
                        && "chrome".equals(sigMap.get("sign_in_browser"))
                        && "ko-KR".equals(sigMap.get("datadog_locale"))
                        && "Background".equals(sigMap.get("datadog_view"))
                        && "1/2 on · 1 rules".equals(sigMap.get("bootstrap_features"))
                        && "2".equals(sigMap.get("pending_envelopes")));

        StringBuilder md = new StringBuilder();
        DiagnosticArchiveParser.appendMarkdown(md, b.httpEvents, b.dimSignals);
        String mdText = md.toString();
        check("DiagnosticArchiveParser Markdown export includes HTTP and staging sections without query secrets",
                mdText.contains("## Target HTTP Response Archive")
                        && mdText.contains("## Target Staging Diagnostics")
                        && mdText.contains("/bootstrap")
                        && !mdText.contains("do_not_keep"));
    }

    private static void coordinateParserAndRadioOverridesWork() {
        CoordinateParser.LatLng plain = CoordinateParser.parse("35.6895, 139.6917");
        check("CoordinateParser parses plain decimal pair",
                plain != null && Math.abs(plain.latitude - 35.6895) < 1e-6
                        && Math.abs(plain.longitude - 139.6917) < 1e-6);

        CoordinateParser.LatLng gmaps = CoordinateParser.parse(
                "https://www.google.com/maps/place/Tokyo/@35.6762,139.6503,14z/data=!3m1!4b1");
        check("CoordinateParser parses Google Maps @lat,lng URL",
                gmaps != null && Math.abs(gmaps.latitude - 35.6762) < 1e-6
                        && Math.abs(gmaps.longitude - 139.6503) < 1e-6);

        CoordinateParser.LatLng g3d4d = CoordinateParser.parse(
                "https://www.google.com/maps/place/x/@35.0,139.0,12z/data=!3d37.7749!4d-122.4194");
        check("CoordinateParser prefers !3d!4d pin over viewport center",
                g3d4d != null && Math.abs(g3d4d.latitude - 37.7749) < 1e-6
                        && Math.abs(g3d4d.longitude + 122.4194) < 1e-6);

        CoordinateParser.LatLng geo = CoordinateParser.parse("geo:51.5074,-0.1278?z=15");
        check("CoordinateParser parses geo: URI",
                geo != null && Math.abs(geo.latitude - 51.5074) < 1e-6
                        && Math.abs(geo.longitude + 0.1278) < 1e-6);

        CoordinateParser.LatLng dms = CoordinateParser.parse("35\u00B041'22\"N 139\u00B041'30\"E");
        check("CoordinateParser parses DMS notation",
                dms != null && dms.latitude > 35.68 && dms.latitude < 35.70
                        && dms.longitude > 139.68 && dms.longitude < 139.70);

        check("CoordinateParser rejects out-of-range coordinates",
                CoordinateParser.parse("95.0, 200.0") == null
                        && CoordinateParser.parse("not a coord") == null);

        check("WifiProfile validates MAC addresses",
                WifiProfile.isValidMac("3C:84:6A:12:34:56")
                        && WifiProfile.isValidMac(WifiProfile.randomMac(42L))
                        && !WifiProfile.isValidMac("3C:84:6A:ZZ:34:56")
                        && !WifiProfile.isValidMac("invalid"));

        List<WifiProfile.Ap> baseWifi = WifiProfile.forRegion(35.6762, 139.6503, "Tokyo", 123L, 6);
        List<WifiProfile.Ap> overriddenWifi = WifiProfile.applyOverrides(
                baseWifi, "Shinjuku-5G", "ac:84:c6:11:22:33");
        check("WifiProfile.applyOverrides replaces connected SSID and uppercases BSSID",
                !overriddenWifi.isEmpty()
                        && "Shinjuku-5G".equals(overriddenWifi.get(0).ssid)
                        && "AC:84:C6:11:22:33".equals(overriddenWifi.get(0).bssid));

        List<BleProfile.Device> baseBle = BleProfile.forRegion(123L, 4);
        List<BleProfile.Device> renamedBle = BleProfile.applyOverrides(baseBle, "AirPods Pro 2", false);
        List<BleProfile.Device> emptyBle = BleProfile.applyOverrides(baseBle, "AirPods Pro 2", true);
        check("BleProfile.applyOverrides supports bonded rename and clean empty mode",
                !renamedBle.isEmpty() && "AirPods Pro 2".equals(renamedBle.get(0).name)
                        && emptyBle.isEmpty());

        SensorProfile night = SensorProfile.forPreset(
                123L, 35.6762, 139.6503, 14, null, SensorProfile.PRESET_INDOOR_NIGHT, 50.0);
        SensorProfile outdoor = SensorProfile.forPreset(
                123L, 35.6762, 139.6503, 2, null, SensorProfile.PRESET_OUTDOOR_DAY, 1500.0);
        double gNight = Math.sqrt(night.accelerometer[0] * night.accelerometer[0]
                + night.accelerometer[1] * night.accelerometer[1]
                + night.accelerometer[2] * night.accelerometer[2]);
        check("SensorProfile.forPreset preserves gravity magnitude, lighting, and barometric physics",
                Math.abs(gNight - 9.81) < 0.25
                        && night.light < 50.0f
                        && outdoor.light > 2000.0f
                        && outdoor.pressure < night.pressure);

        String locJson = LocationPayload.json(true, 35.6762, 139.6503, 7L, "Tokyo", "coarse", 45.0);
        check("LocationPayload serializes accuracyMode and altitude",
                locJson.contains("\"accuracyMode\":\"coarse\"")
                        && locJson.contains("\"altitude\":45.0"));

        // AppVisibilityPolicy invariants: root always hidden, essentials always visible
        Set<String> allow = new LinkedHashSet<String>(Arrays.asList(
                "com.google.android.youtube", "me.weishu.kernelsu"));
        check("AppVisibilityPolicy ALLOWLIST keeps target, GMS, Chrome and allowlisted apps visible",
                !AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow,
                        "com.anthropic.claude", "com.anthropic.claude")
                        && !AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow,
                        "com.google.android.gms", "com.anthropic.claude")
                        && !AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow,
                        "com.android.chrome", "com.anthropic.claude")
                        && !AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow,
                        "com.google.android.youtube", "com.anthropic.claude"));
        check("AppVisibilityPolicy ALLOWLIST hides unlisted apps and ALWAYS hides root/control apps",
                AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow,
                        "com.tencent.mm", "com.anthropic.claude")
                        && AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow,
                        "me.weishu.kernelsu", "com.anthropic.claude")
                        && AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow,
                        "com.walter.claudewilson", "com.anthropic.claude"));
        Set<String> deny = new LinkedHashSet<String>(Arrays.asList(
                "com.tencent.mm", "com.android.vending"));
        check("AppVisibilityPolicy DENYLIST hides selected apps but protects essential Play Store",
                AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_DENYLIST, deny,
                        "com.tencent.mm", "com.anthropic.claude")
                        && !AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_DENYLIST, deny,
                        "com.android.vending", "com.anthropic.claude")
                        && !AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_DENYLIST, deny,
                        "com.spotify.music", "com.anthropic.claude"));
        check("AppVisibilityPolicy flags proxy/domestic/root packages as sensitive",
                AppVisibilityPolicy.isSensitivePackage("com.github.kr328.clash")
                        && AppVisibilityPolicy.isSensitivePackage("com.tencent.mm")
                        && !AppVisibilityPolicy.isSensitivePackage("com.spotify.music"));
        check("AppVisibilityPolicy HMA excludeSystemApps keeps OEM system apps visible but hides user & forced-hidden apps",
                !AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow, true,
                        "com.qualcomm.qti.telephonyservice", true, "com.anthropic.claude")
                        && AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow, false,
                        "com.qualcomm.qti.telephonyservice", true, "com.anthropic.claude")
                        && AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow, true,
                        "com.tencent.mm", false, "com.anthropic.claude")
                        && AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow, true,
                        "com.tsng.hidemyapplist", true, "com.anthropic.claude")
                        && AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow, true,
                        "com.rifsxd.ksunext", false, "com.anthropic.claude"));
        check("AppVisibilityPolicy categorizes root/proxy/domestic/dev packages cleanly",
                AppVisibilityPolicy.categoryOf("com.tsng.hidemyapplist") == AppVisibilityPolicy.CAT_ROOT
                        && AppVisibilityPolicy.categoryOf("com.follow.clash") == AppVisibilityPolicy.CAT_PROXY
                        && AppVisibilityPolicy.categoryOf("com.tencent.mm") == AppVisibilityPolicy.CAT_DOMESTIC
                        && AppVisibilityPolicy.categoryOf("com.termux") == AppVisibilityPolicy.CAT_DEV
                        && AppVisibilityPolicy.categoryOf("com.spotify.music") == AppVisibilityPolicy.CAT_NONE);
        check("AppVisibilityPolicy.extractPackageFromPath parses data/user/external/apk paths safely",
                "com.tencent.mm".equals(AppVisibilityPolicy.extractPackageFromPath("/data/data/com.tencent.mm/shared_prefs"))
                        && "com.tencent.mm".equals(AppVisibilityPolicy.extractPackageFromPath("/data/user/0/com.tencent.mm"))
                        && "com.follow.clash".equals(AppVisibilityPolicy.extractPackageFromPath("/storage/emulated/0/Android/data/com.follow.clash/files"))
                        && "com.follow.clash".equals(AppVisibilityPolicy.extractPackageFromPath("/sdcard/Android/obb/com.follow.clash/a.obb"))
                        && "com.tencent.mm".equals(AppVisibilityPolicy.extractPackageFromPath("/data/app/~~abc123==/com.tencent.mm-xyz==/base.apk"))
                        && AppVisibilityPolicy.extractPackageFromPath("/system/bin/sh") == null
                        && AppVisibilityPolicy.extractPackageFromPath("/proc/self/maps") == null);
        check("AppVisibilityPolicy.isHiddenPmCommand blocks pm list and hidden pm path probes",
                AppVisibilityPolicy.isHiddenPmCommand("pm list packages",
                        AppVisibilityPolicy.MODE_ALLOWLIST, allow, true, "com.anthropic.claude")
                        && AppVisibilityPolicy.isHiddenPmCommand(new String[]{"cmd", "package", "list", "packages"},
                        AppVisibilityPolicy.MODE_ALLOWLIST, allow, true, "com.anthropic.claude")
                        && AppVisibilityPolicy.isHiddenPmCommand(new String[]{"sh", "-c", "pm list packages -3"},
                        AppVisibilityPolicy.MODE_DEFAULT, allow, true, "com.anthropic.claude")
                        && AppVisibilityPolicy.isHiddenPmCommand("pm path com.tencent.mm",
                        AppVisibilityPolicy.MODE_ALLOWLIST, allow, true, "com.anthropic.claude")
                        && !AppVisibilityPolicy.isHiddenPmCommand("pm path com.google.android.youtube",
                        AppVisibilityPolicy.MODE_ALLOWLIST, allow, true, "com.anthropic.claude")
                        && !AppVisibilityPolicy.isHiddenPmCommand("ls /sdcard",
                        AppVisibilityPolicy.MODE_ALLOWLIST, allow, true, "com.anthropic.claude"));

        Set<String> extra = new LinkedHashSet<String>(Arrays.asList(
                "org.lineageos.updater", "com.android.vending"));
        check("AppVisibilityPolicy extraHidden hides Custom ROM system apps even when excludeSystemApps=true, while protecting essentials",
                AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow, extra, true,
                        "org.lineageos.updater", true, "com.anthropic.claude")
                        && !AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, allow, extra, true,
                        "com.android.vending", true, "com.anthropic.claude")
                        && AppVisibilityPolicy.isRootManagerPackage("com.sukisu.ultra")
                        && AppVisibilityPolicy.isDetectorPackage("io.github.vvb2060.mahoshojo")
                        && AppVisibilityPolicy.isCustomRomPackage("org.lineageos.aperture")
                        && AppVisibilityPolicy.isSuspiciousPackage("com.follow.clash"));
        String filteredImes = AppVisibilityPolicy.filterEnabledInputMethods(
                "com.sohu.inputmethod.sogou/.SogouIME:com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME",
                AppVisibilityPolicy.MODE_ALLOWLIST, allow, extra, true, "com.anthropic.claude");
        check("AppVisibilityPolicy sanitizes Settings.Secure IME lists and default IME",
                !filteredImes.contains("sogou")
                        && filteredImes.contains("com.google.android.inputmethod.latin")
                        && AppVisibilityPolicy.FALLBACK_IME.equals(
                        AppVisibilityPolicy.sanitizeDefaultInputMethod(
                                "com.sohu.inputmethod.sogou/.SogouIME",
                                AppVisibilityPolicy.MODE_ALLOWLIST, allow, extra, true, "com.anthropic.claude")));

        String tcpIp = "192.0.2.1";
        String udpIp = "198.51.100.1";
        check("DNS fallback cannot establish UDP egress, even for a matching IP",
                NetworkRules.classifyUdp("dns53", "2001:db8::1", "", tcpIp, "US") == UdpVerdict.UNKNOWN
                        && NetworkRules.classifyUdp("dns53", udpIp, "DE", tcpIp, "US") == UdpVerdict.UNKNOWN
                        && NetworkRules.classifyUdp("dns53", tcpIp, "US", tcpIp, "US") == UdpVerdict.UNKNOWN);
        check("Missing STUN evidence is neither a leak nor proof of blocking",
                NetworkRules.classifyUdp("", "timeout", "", tcpIp, "US") == UdpVerdict.UNKNOWN
                        && NetworkRules.classifyUdp("", "err", "", tcpIp, "US") == UdpVerdict.UNKNOWN
                        && NetworkRules.classifyUdp("", udpIp, "DE", tcpIp, "US") == UdpVerdict.UNKNOWN);
        check("Different STUN IPs need both countries for comparison",
                NetworkRules.classifyUdp("stun", udpIp, "", tcpIp, "US") == UdpVerdict.UNKNOWN
                        && NetworkRules.classifyUdp("stun", udpIp, "DE", tcpIp, "") == UdpVerdict.UNKNOWN);
        check("STUN distinguishes same IP, same country and confirmed country mismatch",
                NetworkRules.classifyUdp("stun", tcpIp, "", tcpIp, "") == UdpVerdict.SAME_IP
                        && NetworkRules.classifyUdp("stun", udpIp, "us", tcpIp, "US") == UdpVerdict.SAME_COUNTRY
                        && NetworkRules.classifyUdp("stun", udpIp, "DE", tcpIp, "US") == UdpVerdict.CROSS_COUNTRY);

        check("NetworkRules.uidInRanges parses VPN UidRanges and catches excluded target UID",
                !NetworkRules.uidInRanges(10229, "[0-10228, 10230-99999]")
                        && NetworkRules.uidInRanges(10228, "[0-10228, 10230-99999]")
                        && NetworkRules.uidInRanges(10229, "{0-99999}")
                        && NetworkRules.uidInRanges(10229, "10229"));
        check("NetworkRules detects Private DNS DoT tunnel bypass and domestic resolvers",
                NetworkRules.isPrivateDnsBypassRisk("hostname", "dns.alidns.com")
                        && NetworkRules.isDomesticPrivateDns("dns.alidns.com")
                        && !NetworkRules.isPrivateDnsBypassRisk("off", "dns.alidns.com")
                        && !NetworkRules.isPrivateDnsBypassRisk("opportunistic", "one.one.one.one"));
        check("NetworkRules.classifyV6 catches local leaks AND dual-stack v4/v6 cross-country mismatches",
                NetworkRules.classifyV6("none", "", "", "JP", false) == NetworkRules.V6_CLEAN_NONE
                        && NetworkRules.classifyV6("240e:123::1", "CN", "wlan0=240e:123::1", "JP", true)
                                == NetworkRules.V6_LEAK_LOCAL
                        && NetworkRules.classifyV6("2a06:98c0::1", "HK", "wlan0=240e:123::1", "JP", true)
                                == NetworkRules.V6_LEAK_CROSS_COUNTRY
                        && NetworkRules.classifyV6("2606:4700::1", "US", "", "JP", false)
                                == NetworkRules.V6_LEAK_CROSS_COUNTRY
                        && NetworkRules.classifyV6("2400:2410::1", "JP", "", "JP", false)
                                == NetworkRules.V6_TUNNEL_ALIGNED);
        check("NetworkRules.isDatacenterOrg combines geoip hosting flag and ASN keywords",
                NetworkRules.isDatacenterOrg("AS2516 KDDI", false, true)
                        && NetworkRules.isDatacenterOrg("AS13335 Cloudflare", false, false)
                        && !NetworkRules.isDatacenterOrg("AS2516 KDDI", false, false));

        java.util.Map<String, java.util.List<String>> testOui =
                new java.util.LinkedHashMap<String, java.util.List<String>>();
        testOui.put("EFM", java.util.Collections.singletonList("64:E5:99"));
        testOui.put("AVM", java.util.Collections.singletonList("00:1C:4A"));
        testOui.put("SERCOMM", java.util.Collections.singletonList("24:7F:20"));
        testOui.put("BOSE", java.util.Collections.singletonList("04:52:C7"));
        testOui.put("GOOGLE", java.util.Collections.singletonList("F4:F5:D8"));
        testOui.put("GENERIC", java.util.Collections.singletonList("B0:BE:76"));
        java.util.List<WifiProfile.Template> krTpls = Arrays.asList(
                new WifiProfile.Template("iptime-{H4}", "WPA2", 5, 5),
                new WifiProfile.Template("FRITZ!Box 7590 {H3}", "WPA3", 5, 5),
                new WifiProfile.Template("JioFiber-{H4}_5G", "WPA3", 5, 5));
        Set<String> primaryPrefixes = new LinkedHashSet<String>();
        boolean wifiUniqueAndOuiOk = true;
        for (long s = 1; s <= 12; s++) {
            java.util.List<WifiProfile.Ap> aps = WifiProfile.forRegion(
                    37.5665, 126.9780, "Seoul", s * 7919L, 6, krTpls, testOui);
            if (!aps.isEmpty()) {
                primaryPrefixes.add(aps.get(0).ssid.split("[- ]")[0]);
            }
            Set<String> seenSsid = new LinkedHashSet<String>();
            for (WifiProfile.Ap ap : aps) {
                if (!seenSsid.add(ap.ssid)) wifiUniqueAndOuiOk = false;
                if (ap.ssid.startsWith("iptime") && !ap.bssid.startsWith("64:E5:99:")) wifiUniqueAndOuiOk = false;
                if (ap.ssid.startsWith("FRITZ!Box") && !ap.bssid.startsWith("00:1C:4A:")) wifiUniqueAndOuiOk = false;
                if (ap.ssid.startsWith("JioFiber") && !ap.bssid.startsWith("24:7F:20:")) wifiUniqueAndOuiOk = false;
            }
        }
        check("WifiProfile varies primary connected AP, deduplicates SSIDs, and maps regional OUIs",
                wifiUniqueAndOuiOk && primaryPrefixes.size() >= 2);

        java.util.List<BleProfile.Template> bleTpls = Arrays.asList(
                new BleProfile.Template("Bose QuietComfort Ultra", -2, 4),
                new BleProfile.Template("Pixel Buds Pro 2", -1, 4),
                new BleProfile.Template("Sony WH-1000XM5", -2, 4),
                new BleProfile.Template("GARMIN Forerunner 265", -3, 4));
        java.util.List<BleProfile.Device> bleDevs = BleProfile.forRegion(42L, 4, bleTpls, testOui);
        Set<String> seenBleNames = new LinkedHashSet<String>();
        boolean bleOk = !bleDevs.isEmpty();
        for (BleProfile.Device d : bleDevs) {
            if (!seenBleNames.add(d.name)) bleOk = false;
            if (d.name.contains("Bose") && !d.address.startsWith("04:52:C7:")) bleOk = false;
            if (d.name.contains("Pixel") && !d.address.startsWith("F4:F5:D8:")) bleOk = false;
        }
        check("BleProfile deduplicates device names and maps expanded brand OUIs", bleOk);
    }

    private static void personaSaltLayersAndMemoryRulesWork() {
        // 1. Default model (modelSeed == 0L) across two distinct spaces must not collide in PersonaSynth.cross.
        long spaceA = 0x1122334455667788L;
        long spaceB = 0x8877665544332211L;
        long crossA = PersonaSalt.deviceCrossSeed(spaceA, 0L);
        long crossB = PersonaSalt.deviceCrossSeed(spaceB, 0L);
        check("deviceCrossSeed is non-zero and isolates spaces even when modelSeed=0",
                crossA != 0L && crossB != 0L && crossA != crossB);

        String[] pixelTemplate = {
                "Google Pixel 8", "Google", "google", "Pixel 8", "shiba", "shiba",
                "shiba", "shiba",
                "google/shiba/shiba:15/AP3A.241005.015/12366759:user/release-keys",
                "AP3A.241005.015", "12366759", "15", "35", "2024-10-05"
        };
        String[] variantA = PersonaSynth.cross(pixelTemplate, crossA);
        String[] variantB = PersonaSynth.cross(pixelTemplate, crossB);
        check("PersonaSynth.cross diverges between two spaces on default model",
                !variantA[8].equals(variantB[8]) || !variantA[10].equals(variantB[10]));
        check("PersonaSynth.cross is deterministic for same spaceSeed",
                Arrays.equals(variantA, PersonaSynth.cross(pixelTemplate, crossA)));

        // 2. profileSeed must mix region ISO (case-insensitive) and isolate across regions/spaces/models.
        long saltM1 = 0x55AA55AA12345678L;
        long saltM2 = 0xAA55AA5587654321L;
        long profJpA = PersonaSalt.profileSeed(crossA, saltM1, "jp");
        long profJpUpperA = PersonaSalt.profileSeed(crossA, saltM1, "JP");
        long profUsA = PersonaSalt.profileSeed(crossA, saltM1, "us");
        long profJpB = PersonaSalt.profileSeed(crossB, saltM1, "jp");
        long profJpM2 = PersonaSalt.profileSeed(crossA, saltM2, "jp");
        check("profileSeed is deterministic and case-insensitive on ISO",
                profJpA != 0L && profJpA == profJpUpperA);
        check("profileSeed isolates across region switches (JP vs US)", profJpA != profUsA);
        check("profileSeed isolates across spaces (spaceA vs spaceB)", profJpA != profJpB);
        check("profileSeed isolates across model identities", profJpA != profJpM2);

        // 3. Domain separation for Wi-Fi, BLE, and initial region pick seeds.
        long wifi0 = PersonaSalt.wifiSeed(profJpA, 0L);
        long wifi1 = PersonaSalt.wifiSeed(profJpA, 1L);
        long ble0 = PersonaSalt.bleSeed(profJpA, 0L);
        long ble1 = PersonaSalt.bleSeed(profJpA, 1L);
        check("wifiSeed and bleSeed are domain-separated and respond to reroll steps",
                wifi0 != ble0 && wifi0 != wifi1 && ble0 != ble1 && wifi1 != ble1);

        long pickJpA = PersonaSalt.regionPickSeed(spaceA, "jp");
        long pickJpB = PersonaSalt.regionPickSeed(spaceB, "jp");
        long pickUsA = PersonaSalt.regionPickSeed(spaceA, "us");
        check("regionPickSeed is space- and region-specific",
                pickJpA != pickJpB && pickJpA != pickUsA);

        // 4. Legacy EnvSession migration must never contaminate blank Native spaces.
        check("legacy migration runs once on clean upgrade",
                PersonaSalt.shouldMigrateLegacyRegion(false, false, null, "jp"));
        check("legacy migration blocked when already migrated",
                !PersonaSalt.shouldMigrateLegacyRegion(true, false, null, "jp"));
        check("legacy migration blocked when another space already has a bound region",
                !PersonaSalt.shouldMigrateLegacyRegion(false, true, null, "jp"));
        check("legacy migration skipped when current space already has region",
                !PersonaSalt.shouldMigrateLegacyRegion(false, false, "us", "jp"));
        check("legacy migration skipped when legacy ISO is absent",
                !PersonaSalt.shouldMigrateLegacyRegion(false, false, null, null));

        // 5. regionApplied must match both active user and ISO, preventing cross-space false greens.
        check("regionApplied true for matching space user and ISO",
                PersonaSalt.isRegionAppliedForSpace("10", "jp", "10", "JP", true, false));
        check("regionApplied false when another space applied the same ISO",
                !PersonaSalt.isRegionAppliedForSpace("0", "jp", "10", "jp", true, false));
        check("regionApplied false when session is partial",
                !PersonaSalt.isRegionAppliedForSpace("10", "jp", "10", "jp", true, true));
        check("regionApplied backward-compatible when legacy activeUser is missing",
                PersonaSalt.isRegionAppliedForSpace("0", "jp", null, "jp", true, false));

        // 6. Restored zone matches saved zone -> do not overwrite saved custom coordinates.
        check("shouldUpdateRestoredZone skips identical zone",
                !PersonaSalt.shouldUpdateRestoredZone("Asia/Tokyo", "Asia/Tokyo"));
        check("shouldUpdateRestoredZone detects actual zone change",
                PersonaSalt.shouldUpdateRestoredZone("America/Los_Angeles", "America/New_York"));
        check("shouldUpdateRestoredZone ignores blank restored zone",
                !PersonaSalt.shouldUpdateRestoredZone("", "Asia/Tokyo"));

        // 7. Salt version pinning: legacy spaces stay v1 across upgrades, brand-new spaces get v2.
        check("resolveSaltVersion keeps legacy space on v1 and assigns fresh space v2",
                PersonaSalt.resolveSaltVersion(0, true) == PersonaSalt.SALT_V1
                        && PersonaSalt.resolveSaltVersion(0, false) == PersonaSalt.SALT_V2
                        && PersonaSalt.resolveSaltVersion(PersonaSalt.SALT_V1, false) == PersonaSalt.SALT_V1
                        && PersonaSalt.resolveSaltVersion(PersonaSalt.SALT_V2, true) == PersonaSalt.SALT_V2);
        check("v1 salt formulas remain byte-for-byte compatible with legacy spaces",
                PersonaSalt.deviceCrossSeed(PersonaSalt.SALT_V1, spaceA, 0L) == 0L
                        && PersonaSalt.profileSeed(PersonaSalt.SALT_V1, 0L, saltM1, "au") == saltM1
                        && PersonaSalt.profileSeed(PersonaSalt.SALT_V1, 0L, saltM1, "jp") == saltM1
                        && PersonaSalt.wifiSeed(PersonaSalt.SALT_V1, saltM1, 2L)
                                == (saltM1 ^ (2L * 0x9E3779B97F4A7C15L))
                        && PersonaSalt.bleSeed(PersonaSalt.SALT_V1, saltM1, 2L)
                                == (saltM1 ^ (2L * 0xBF58476D1CE4E5B9L)));

        // 8. Build-pin freezing & legacy historical adoption.
        String[] s25Base = {
                "samsung SM-S938B", "samsung", "samsung", "SM-S938B", "pa3q", "pa3qxxx",
                "qcom", "sun",
                "samsung/pa3qxxx/pa3q:15/AP3A.240905.015.A2/S938BXXS1AYC2_OXM1AYC2:user/release-keys",
                "AP3A.240905.015.A2", "S938BXXS1AYC2", "15", "35", "2025-03-01"
        };
        String legacyFp = "samsung/pa3qxxx/pa3q:15/AP3A.240905.01Y.QN/S938BXXS1L939:user/release-keys";
        String[] adopted = PersonaSalt.applyBuildPin(s25Base, legacyFp, "AP3A.240905.01Y.QN", "", "");
        check("applyBuildPin adopts matching historical fingerprint and extracts incremental + patch",
                adopted != null
                        && legacyFp.equals(adopted[8])
                        && "AP3A.240905.01Y.QN".equals(adopted[9])
                        && "S938BXXS1L939".equals(adopted[10])
                        && "2024-09-05".equals(adopted[13]));
        check("applyBuildPin rejects cross-model or cross-release pin",
                PersonaSalt.applyBuildPin(pixelTemplate, legacyFp, "AP3A.240905.01Y.QN", "", "") == null
                        && PersonaSalt.applyBuildPin(s25Base,
                                "samsung/pa3qxxx/pa3q:16/BP3A.250905.010/S938BXXS2ABC1:user/release-keys",
                                "BP3A.250905.010", "", "") == null);
        String[] s25Stock = new String[]{
                "samsung SM-S938B", "samsung", "samsung", "SM-S938B", "pa3q", "pa3qxxx",
                "qcom", "sun",
                "samsung/pa3qxxx/pa3q:15/AP3A.240905.015.A2/S938BXXS1AYC2_OXM1AYC2:user/release-keys",
                "AP3A.240905.015.A2", "S938BXXS1AYC2", "15", "35", "2025-03-01"
        };
        String[] s25Pass = PersonaSalt.nativePassthroughDeviceRow(s25Stock);
        String[] lineageHost = new String[]{
                "Xiaomi MI 6", "Xiaomi", "Xiaomi", "MI 6", "sagit", "lineage_sagit",
                "qcom", "msm8998",
                "Xiaomi/lineage_sagit/sagit:15/BP1A.250505.339/2af8ab4cfd:userdebug/test-keys",
                "BP1A.250505.339", "2af8ab4cfd", "15", "35", "2025-05-05"
        };
        String[] lineagePass = PersonaSalt.nativePassthroughDeviceRow(lineageHost);
        check("RSI-NATIVE-PASSTHROUGH-BUILD-01: unspoofed host keeps real stock fingerprint/id/incremental/patch and normalizes custom-ROM tags only",
                s25Pass != null
                        && s25Stock[8].equals(s25Pass[8])
                        && "AP3A.240905.015.A2".equals(s25Pass[9])
                        && "S938BXXS1AYC2".equals(s25Pass[10])
                        && "2025-03-01".equals(s25Pass[13])
                        && !s25Pass[8].contains("_DCM")
                        && lineagePass != null
                        && "Xiaomi/lineage_sagit/sagit:15/BP1A.250505.339/2af8ab4cfd:user/release-keys".equals(lineagePass[8])
                        && "BP1A.250505.339".equals(lineagePass[9])
                        && "2af8ab4cfd".equals(lineagePass[10])
                        && "2025-05-05".equals(lineagePass[13]));

        java.util.Map<String, String> snapStateIn = new java.util.LinkedHashMap<String, String>();
        snapStateIn.put("root_aid.0", "60af382d108d70ff");
        snapStateIn.put("ovr_aid.0", "true");
        snapStateIn.put("root_space_seed.0", "4749859021053833568");
        snapStateIn.put("root_seed.0", "-7905623943765088283");
        snapStateIn.put("root_wifi_salt.0", "-256158295153172519");
        snapStateIn.put("root_ble_salt.0", "1494024978862802056");
        snapStateIn.put("root_psalt.0.211724b4b9194ae6", "-1375437698609527264");
        snapStateIn.put("root_dev.0", "3");
        snapStateIn.put("ovr_dev.0", "true");
        snapStateIn.put("root_build_pin.0.abc", "google/komodo/komodo:15/AP3A/123:user/release-keys\u001fAP3A\u001f123\u001f2025-03-01");
        snapStateIn.put("root_install_ts.0.claude", "1793348742309");
        snapStateIn.put("space_iso.0", "au");
        snapStateIn.put("space_zone.0", "Australia/Melbourne");
        snapStateIn.put("space_locale.0", "en-AU");
        snapStateIn.put("root_ipv6pfx.0", "2001:8000::/20");
        snapStateIn.put("root_ipv6mobpfx.0", "2001:8000:1::/48");
        // Strictly excluded global network & security policy keys MUST NOT enter snapshot output
        snapStateIn.put("global_ipv6_spoof_enabled", "true");
        snapStateIn.put("last_reset_egress_ip.claude", "160.187.110.122");
        snapStateIn.put("root_appvis_strict.0", "true");
        snapStateIn.put("root_appvis_extra.0", "com.evil.pkg");
        snapStateIn.put("inject_sig.0", "55d37137");
        java.util.Map<String, String> snapRegIn = new java.util.LinkedHashMap<String, String>();
        snapRegIn.put("zone", "Australia/Melbourne");
        snapRegIn.put("locale", "en-AU");
        snapRegIn.put("op", "50502");
        snapRegIn.put("carrier", "Telstra");
        snapRegIn.put("city", "Melbourne");
        snapRegIn.put("lat", "-37.8136");
        snapRegIn.put("lng", "144.9631");
        String formattedId = com.walter.claudewilson.model.PersonaSnapshotCodec.format(
                "0", "au", snapStateIn, snapRegIn);
        // Tamper attempt: inject excluded network/security keys into formatted file
        String tamperedId = formattedId
                + "p:global_ipv6_spoof_enabled=false\n"
                + "p:last_reset_egress_ip.claude=1.2.3.4\n"
                + "p:root_appvis_strict.0=false\n";
        com.walter.claudewilson.model.PersonaSnapshotCodec.Parsed parsedId =
                com.walter.claudewilson.model.PersonaSnapshotCodec.parse(tamperedId);
        java.util.Map<String, String> restoredId =
                com.walter.claudewilson.model.PersonaSnapshotCodec.filterForRestore(parsedId, "0");
        java.util.Map<String, String> remapped10 =
                com.walter.claudewilson.model.PersonaSnapshotCodec.filterForRestore(parsedId, "10");
        check("RSI-SNAP-IDENTITY-01: PersonaSnapshotCodec binds salts+region+model+installTs+ipv6Prefix, preserves 0x1f pins, strips global toggle/egress/appVis, and ignores legacy missing files",
                parsedId.valid
                        && "au".equals(parsedId.iso)
                        && "60af382d108d70ff".equals(restoredId.get("root_aid.0"))
                        && "4749859021053833568".equals(restoredId.get("root_space_seed.0"))
                        && "-256158295153172519".equals(restoredId.get("root_wifi_salt.0"))
                        && "1494024978862802056".equals(restoredId.get("root_ble_salt.0"))
                        && "1793348742309".equals(restoredId.get("root_install_ts.0.claude"))
                        && "2001:8000::/20".equals(restoredId.get("root_ipv6pfx.0"))
                        && "2001:8000:1::/48".equals(restoredId.get("root_ipv6mobpfx.0"))
                        && snapStateIn.get("root_build_pin.0.abc").equals(restoredId.get("root_build_pin.0.abc"))
                        && "Telstra".equals(parsedId.regionFields.get("carrier"))
                        && !formattedId.contains("global_ipv6_spoof_enabled")
                        && !formattedId.contains("last_reset_egress_ip")
                        && !formattedId.contains("root_appvis_")
                        && !restoredId.containsKey("global_ipv6_spoof_enabled")
                        && !restoredId.containsKey("last_reset_egress_ip.claude")
                        && !restoredId.containsKey("root_appvis_strict.0")
                        && "60af382d108d70ff".equals(remapped10.get("root_aid.10"))
                        && "1793348742309".equals(remapped10.get("root_install_ts.10.claude"))
                        && "2001:8000::/20".equals(remapped10.get("root_ipv6pfx.10"))
                        && !com.walter.claudewilson.model.PersonaSnapshotCodec.parse("").valid
                        && !com.walter.claudewilson.model.PersonaSnapshotCodec.parse("CORRUPT").valid);
    }

    private static void atomicTextFilePersistsAndReplacesCleanly() {
        java.io.File dir = null;
        try {
            dir = java.nio.file.Files.createTempDirectory("cw-atomic-test-").toFile();
            java.io.File target = new java.io.File(dir, "persona-state.json");
            java.io.File tmp = new java.io.File(dir, "persona-state.json.tmp");
            check("AtomicTextFile returns null for missing file",
                    AtomicTextFile.readUtf8(target) == null);

            String payload1 = "{\"space_iso.0\":\"jp\",\"root_space_seed.0\":\"123456789\"}";
            AtomicTextFile.writeUtf8(target, payload1);
            check("AtomicTextFile round-trips initial UTF-8 payload",
                    payload1.equals(AtomicTextFile.readUtf8(target)) && !tmp.exists());

            String payload2 = "{\"space_iso.10\":\"us\",\"note\":\"utf8-ok\"}";
            AtomicTextFile.writeUtf8(target, payload2);
            check("AtomicTextFile atomically replaces existing file with shorter payload",
                    payload2.equals(AtomicTextFile.readUtf8(target)) && !tmp.exists());
            check("NetworkRules parses Android 15 angle-bracketed Uids ranges",
                    NetworkRules.uidInRanges(10391, "<{0-10371, 10390-10393, 20595-99999}>")
                            && !NetworkRules.uidInRanges(10372, "<{0-10371, 10390-10393}>"));
            check("NetworkRules covers modern proxy TUN prefixes without matching WiFi/cellular",
                    NetworkRules.isKnownTunnelPrefix("tun0")
                            && NetworkRules.isKnownTunnelPrefix("Meta")
                            && NetworkRules.isKnownTunnelPrefix("sing-box0")
                            && NetworkRules.isKnownTunnelPrefix("awg0")
                            && NetworkRules.isKnownTunnelPrefix("flclash")
                            && NetworkRules.isKnownTunnelPrefix("netproxy")
                            && !NetworkRules.isKnownTunnelPrefix("wlan0")
                            && !NetworkRules.isKnownTunnelPrefix("rmnet_data0")
                            && !NetworkRules.isKnownTunnelPrefix("metadata0"));
            check("NetworkRules.isTunnelPeerOrPrivateDns flags sing-box/mihomo/v2ray/tailscale DNS only",
                    NetworkRules.isTunnelPeerOrPrivateDns(new byte[]{(byte) 172, 19, 0, 2})
                            && NetworkRules.isTunnelPeerOrPrivateDns(new byte[]{(byte) 198, 18, 0, 2})
                            && NetworkRules.isTunnelPeerOrPrivateDns(new byte[]{10, 10, 14, 2})
                            && NetworkRules.isTunnelPeerOrPrivateDns(new byte[]{26, 26, 26, 2})
                            && NetworkRules.isTunnelPeerOrPrivateDns(new byte[]{100, 100, 100, 100})
                            && !NetworkRules.isTunnelPeerOrPrivateDns(new byte[]{1, 1, 1, 1})
                            && !NetworkRules.isTunnelPeerOrPrivateDns(new byte[]{8, 8, 8, 8}));
            String rawNc = "[ Transports: WIFI|VPN Capabilities: NOT_METERED&INTERNET&TRUSTED&VALIDATED "
                    + "TransportInfo: <VpnTransportInfo{type=1, sessionId=FlClash, bypassable=true}> OwnerUid: 10049 ]";
            String cleanNc = NetworkRules.sanitizeCapabilitiesString(rawNc);
            check("NetworkRules.sanitizeCapabilitiesString strips VPN transport and VpnTransportInfo",
                    cleanNc.contains("Transports: WIFI ")
                            && cleanNc.contains("NOT_VPN")
                            && !cleanNc.contains("WIFI|VPN")
                            && !cleanNc.contains("VpnTransportInfo")
                            && !cleanNc.contains("FlClash"),
                    cleanNc);
            String rawNi = "[type: VPN[], state: CONNECTED/CONNECTED, extra: VPN:com.follow.clash, failover: false]";
            String cleanNi = NetworkRules.sanitizeNetworkInfoString(rawNi);
            check("NetworkRules.sanitizeNetworkInfoString rewrites VPN type and strips proxy package",
                    cleanNi.contains("type: WIFI[")
                            && !cleanNi.contains("VPN:")
                            && !cleanNi.contains("com.follow.clash"),
                    cleanNi);
            check("AppVisibilityPolicy detects modern proxy clients including SFA, NekoBox, WARP, NetProxy",
                    AppVisibilityPolicy.categoryOf("io.nekohasekai.sfa") == AppVisibilityPolicy.CAT_PROXY
                            && AppVisibilityPolicy.categoryOf("moe.nb4a") == AppVisibilityPolicy.CAT_PROXY
                            && AppVisibilityPolicy.categoryOf("com.follow.clash") == AppVisibilityPolicy.CAT_PROXY
                            && AppVisibilityPolicy.categoryOf("com.cloudflare.onedotonedotonedotone") == AppVisibilityPolicy.CAT_PROXY
                            && AppVisibilityPolicy.categoryOf("com.netproxy.app") == AppVisibilityPolicy.CAT_PROXY
                            && AppVisibilityPolicy.categoryOf("com.anthropic.claude") == AppVisibilityPolicy.CAT_NONE
                            && AppVisibilityPolicy.categoryOf("com.android.chrome") == AppVisibilityPolicy.CAT_NONE);
        } catch (Exception e) {
            check("AtomicTextFile I/O succeeded", false, e.toString());
        } finally {
            if (dir != null) {
                java.io.File[] children = dir.listFiles();
                if (children != null) {
                    for (java.io.File c : children) {
                        c.delete();
                    }
                }
                dir.delete();
            }
        }
    }

    private static void telemetryRingAndStagingDeltaSuite() {
        // 1. TelemetryRingCodec probe safety (>= 129 bytes) & canonicalization
        byte[] probe = TelemetryRingCodec.encodeProbe("claude");
        check("TelemetryRingCodec probe padded >= 129B for safe pre-reboot rejection",
                probe.length >= TelemetryRingCodec.MIN_WIRE_BYTES
                        && TelemetryRingCodec.isMagicFrame(probe)
                        && TelemetryRingCodec.isProbeFrame(probe),
                "len=" + probe.length);
        check("TelemetryRingCodec canonicalizes Firelog/Datadog/Segment/Statsig keys",
                "os_build".equals(TelemetryRingCodec.canonicalKey("os-uild"))
                        && "tz_offset".equals(TelemetryRingCodec.canonicalKey("tz-offset"))
                        && "play_country".equals(TelemetryRingCodec.canonicalKey("play_store_country"))
                        && "segment_anonymous".equals(TelemetryRingCodec.canonicalKey("segment.anonymousId"))
                        && "statsig_stable".equals(TelemetryRingCodec.canonicalKey("stableID"))
                        && TelemetryRingCodec.canonicalKey("totally_new_key") == null);

        // 2. Lossless encode/decode with special delimiters (| ; = % \n) and unseen keys
        Map<String, String> fields = new LinkedHashMap<String, String>();
        fields.put("fingerprint", "google/caiman:15/AP3A;foo=bar|100%");
        fields.put("country", "us");
        String line = TelemetryRingCodec.encodeLine("claude", 1765365720123L, "Firelog",
                fields, Arrays.asList("new_signal_x"));
        byte[] frame = TelemetryRingCodec.encodeBatchFrame(Collections.singletonList(line));
        check("TelemetryRingCodec batch frame padded >= 129B",
                frame.length >= TelemetryRingCodec.MIN_WIRE_BYTES
                        && TelemetryRingCodec.isMagicFrame(frame)
                        && !TelemetryRingCodec.isProbeFrame(frame));

        // 3. RingBuffer offer, incremental cursor drain, wraparound, and clear
        TelemetryRingCodec.RingBuffer ring = new TelemetryRingCodec.RingBuffer(16);
        int offered = ring.offerBatch(frame);
        check("RingBuffer accepts valid batch", offered == 1 && ring.size() == 1);
        check("RingBuffer ignores probe frames", ring.offerBatch(probe) == 0 && ring.size() == 1);
        TelemetryRingCodec.DrainBatch b1 = ring.drainSince(0L, 4096);
        List<TelemetryRingCodec.Record> decoded = TelemetryRingCodec.decodeBatch(b1.payload);
        check("RingBuffer round-trips escaped fingerprint and unseen key losslessly",
                b1.recordCount == 1 && b1.nextSeq == 1L && decoded.size() == 1
                        && "google/caiman:15/AP3A;foo=bar|100%".equals(decoded.get(0).fields.get("fingerprint"))
                        && "us".equals(decoded.get(0).fields.get("country"))
                        && decoded.get(0).unseenKeys.contains("new_signal_x")
                        && decoded.get(0).timestampMs == 1765365720123L,
                decoded.isEmpty() ? "empty" : decoded.get(0).fields.toString());
        TelemetryRingCodec.DrainBatch b2 = ring.drainSince(b1.nextSeq, 4096);
        check("RingBuffer cursor prevents duplicate re-drain", b2.recordCount == 0 && b2.payload.isEmpty());
        for (int i = 0; i < 20; i++) {
            String l = TelemetryRingCodec.encodeLine("claude", 1765365721000L + i, "Firelog",
                    Collections.singletonMap("country", "jp"), null);
            ring.offerBatch(TelemetryRingCodec.encodeBatchFrame(Collections.singletonList(l)));
        }
        TelemetryRingCodec.DrainBatch b3 = ring.drainSince(b1.nextSeq, 65536);
        check("RingBuffer bounds memory and tracks drops on wraparound",
                ring.size() == 16 && b3.recordCount == 16 && b3.droppedCount == 5,
                "size=" + ring.size() + " rec=" + b3.recordCount + " drop=" + b3.droppedCount);
        ring.clear();
        check("RingBuffer clear resets size to 0", ring.size() == 0);

        check("TelemetryRingCodec spoolPath targets /data/local/tmp/claudewilson/telem/<id>.log",
                "/data/local/tmp/claudewilson/telem/claude.log".equals(TelemetryRingCodec.spoolPath("claude"))
                        && "/data/local/tmp/claudewilson/telem/chatgpt.log".equals(TelemetryRingCodec.spoolPath("chatgpt")));
        // 4. StagingDeltaState stat manifest parsing, unchanged short-circuit, and reinstall detection
        String m1 = "device_id|1793349424:145\ntransport|1795745860:65536\ndatadog_view|1795000000:5944\n";
        Map<String, String> prevM = StagingDeltaState.parseStatManifest(m1);
        StagingDeltaState.DeltaResult same = StagingDeltaState.diff(prevM,
                StagingDeltaState.parseStatManifest(m1), 1000L, 1000L);
        check("StagingDeltaState short-circuits unchanged files to empty delta",
                !same.anyChanged && !same.reinstalled && same.changedSections.isEmpty());
        String m2 = "device_id|1793349424:145\ntransport|1795745999:69632\ndatadog_view|1795000000:5944\n";
        StagingDeltaState.DeltaResult chg = StagingDeltaState.diff(prevM,
                StagingDeltaState.parseStatManifest(m2), 1000L, 1000L);
        check("StagingDeltaState isolates single changed transport section",
                chg.anyChanged && !chg.reinstalled && chg.changedSections.size() == 1
                        && StagingDeltaState.transportDbChanged(chg.changedSections)
                        && !StagingDeltaState.diagnosticArchiveChanged(chg.changedSections));
        StagingDeltaState.DeltaResult reinst = StagingDeltaState.diff(prevM, prevM, 1000L, 2000L);
        check("StagingDeltaState detects uninstall+reinstall via firstInstallTime change",
                reinst.reinstalled && reinst.anyChanged && reinst.changedSections.size() == 3);
        String pStat = "/data/data/com.anthropic.claude/databases/com.google.android.datatransport.events|1795745860:65536\n"
                + "/data/data/com.anthropic.claude/cache/datadog-abc/last_view_event|1795000000:5944\n"
                + "/data/data/com.anthropic.aibo/files/datastores/acc_1_org_2_aibo.preferences_pb|1798010280:439\n";
        Map<String, String> parsedPath = StagingDeltaState.parsePathStatManifest(pStat, "claude");
        check("StagingDeltaState maps single-process stat paths to canonical sections",
                "1795745860:65536".equals(parsedPath.get("transport"))
                        && "1795000000:5944".equals(parsedPath.get("datadog_view"))
                        && "1798010280:439".equals(parsedPath.get("aibo_prefs")));

        // 5. DiagnosticArchiveParser pure-integer UTC & full >4KB Datadog view verification
        check("parseIsoUtcMillis handles leap day and millis padding accurately",
                DiagnosticArchiveParser.parseIsoUtcMillis("2024-02-29T23:59:59.5Z") == 1709251199500L
                        && DiagnosticArchiveParser.parseIsoUtcMillis("2026-12-10T11:22:33.123Z") == 1796901753123L
                        && DiagnosticArchiveParser.parseIsoUtcMillis("not-a-date") == 0L);
        StringBuilder largeDd = new StringBuilder(6500);
        largeDd.append("{\"date\":1796901753000,\"service\":\"com.anthropic.claude\"");
        for (int i = 0; i < 200; i++) {
            largeDd.append(",\"pad").append(i).append("\":\"0123456789abcdef\"");
        }
        largeDd.append(",\"current_locale\":\"ja-JP\",\"view\":{\"name\":\"MainChat\"}}");
        Map<String, String> ddRaw = Collections.singletonMap("datadog_view", largeDd.toString());
        DiagnosticArchiveParser.Bundle ddBundle =
                DiagnosticArchiveParser.parse("claude", ddRaw, 1796901755000L);
        check("DiagnosticArchiveParser parses trailing locale beyond legacy 4KB truncation cap",
                "ja-JP".equals(ddBundle.datadogLocale) && ddBundle.dimSignals.size() >= 3,
                "locale=" + ddBundle.datadogLocale + " sigs=" + ddBundle.dimSignals.size());

        // 6. HTTP & SOCKS proxy property / Settings hiding rules
        check("NetworkRules matches HTTP, HTTPS, and dotless SOCKS proxy system properties",
                NetworkRules.isProxySystemProperty("http.proxyHost")
                        && NetworkRules.isProxySystemProperty("https.proxyPort")
                        && NetworkRules.isProxySystemProperty("socksProxyHost")
                        && NetworkRules.isProxySystemProperty("socksProxyPort")
                        && NetworkRules.isProxySystemProperty("socksProxyVersion")
                        && NetworkRules.isProxySystemProperty("socks.proxyHost")
                        && NetworkRules.isProxySystemProperty("proxyHost")
                        && NetworkRules.isProxySystemProperty("http.nonProxyHosts")
                        && !NetworkRules.isProxySystemProperty("http.agent")
                        && !NetworkRules.isProxySystemProperty("os.name"));
        check("NetworkRules matches Settings proxy keys without false positives",
                NetworkRules.isProxySettingKey("http_proxy")
                        && NetworkRules.isProxySettingKey("socks_proxy")
                        && NetworkRules.isProxySettingKey("global_http_proxy_host")
                        && NetworkRules.isProxySettingKey("global_http_proxy_port")
                        && NetworkRules.isProxySettingKey("global_http_proxy_pac")
                        && !NetworkRules.isProxySettingKey("android_id")
                        && !NetworkRules.isProxySettingKey("device_name"));

        // 7. Claude v1.261210.19 anti-fraud synthesis: AppSetId, Bootloader, Radio, MMS UA
        String ad1 = PersonaSynth.advertisingId("eb18a0eade22fe80");
        String as1 = PersonaSynth.appSetId("eb18a0eade22fe80", 1793348742309L);
        String as1Same = PersonaSynth.appSetId("eb18a0eade22fe80", 1793348742309L);
        String asReinstall = PersonaSynth.appSetId("eb18a0eade22fe80", 1797050000000L);
        String asRotateAid = PersonaSynth.appSetId("0123456789abcdef", 1793348742309L);
        check("PersonaSynth.appSetId is stable UUIDv4 distinct from adId and rotates on reinstall or aid reset",
                as1.matches("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
                        && as1.equals(as1Same)
                        && !as1.equals(ad1)
                        && !as1.equals(asReinstall)
                        && !as1.equals(asRotateAid),
                "as1=" + as1 + " ad1=" + ad1);
        String pBl = PersonaSynth.syntheticBootloader("google", "caiman", "Pixel 9 Pro",
                "AP3A.250305.012", "13012345");
        String pRad = PersonaSynth.syntheticRadioVersion("google", "caiman", "Pixel 9 Pro",
                "AP3A.250305.012", "13012345");
        String sBl = PersonaSynth.syntheticBootloader("samsung", "pa3q", "SM-S938B",
                "AP3A.240905.015", "S938BXXS1A123");
        String mmsUa = PersonaSynth.syntheticMmsUserAgent("Pixel 9 Pro");
        check("PersonaSynth derives OEM-coherent bootloader, radio version, and MMS UA",
                pBl.startsWith("caiman-1.2-")
                        && pRad.startsWith("g5300q-250305-B-")
                        && sBl.startsWith("S938BXXS1")
                        && "Pixel-9-Pro/Android-Mms/2.0".equals(mmsUa),
                "pBl=" + pBl + " pRad=" + pRad + " sBl=" + sBl + " ua=" + mmsUa);

        // 8. TargetVersionPolicy: update lock, rollback bypass TTL, snapshot metadata & pruning
        String rawLock = TargetVersionPolicy.formatLock(
                "com.anthropic.claude", 26121019L, "1.261210.19", 1797100000000L);
        TargetVersionPolicy.LockState lock = TargetVersionPolicy.parseLock(rawLock);
        check("TargetVersionPolicy round-trips update lock and blocks target install unless bypassed",
                lock.locked
                        && "com.anthropic.claude".equals(lock.packageName)
                        && lock.versionCode == 26121019L
                        && "1.261210.19".equals(lock.versionName)
                        && TargetVersionPolicy.shouldBlockInstall(lock, "com.anthropic.claude", false)
                        && !TargetVersionPolicy.shouldBlockInstall(lock, "com.anthropic.claude", true)
                        && !TargetVersionPolicy.shouldBlockInstall(lock, "com.openai.chatgpt", false)
                        && !TargetVersionPolicy.shouldBlockInstall(TargetVersionPolicy.LockState.unlocked(),
                                "com.anthropic.claude", false));

        String rawBypass = TargetVersionPolicy.formatRollbackBypass(
                "com.anthropic.claude", 26121019L, 1797100120000L);
        check("TargetVersionPolicy enforces rollback bypass package match and TTL expiry",
                TargetVersionPolicy.isRollbackBypassActive(rawBypass, "com.anthropic.claude", 1797100060000L)
                        && !TargetVersionPolicy.isRollbackBypassActive(rawBypass, "com.anthropic.claude", 1797100120000L)
                        && !TargetVersionPolicy.isRollbackBypassActive(rawBypass, "com.openai.chatgpt", 1797100060000L));

        TargetVersionPolicy.SnapshotMeta sm1 = new TargetVersionPolicy.SnapshotMeta(
                "26121019_1797100000000", "claude", "com.anthropic.claude", 26121019L, "1.261210.19",
                16, 87_031_552L, 2_097_152L, true, 1797100000000L, "4721cf9a");
        TargetVersionPolicy.SnapshotMeta smParsed = TargetVersionPolicy.parseMeta(
                TargetVersionPolicy.formatMeta(sm1));
        check("TargetVersionPolicy round-trips full snapshot meta with 100-slot cap and snapshotId",
                TargetVersionPolicy.MAX_SNAPSHOTS_PER_TARGET == 100
                        && smParsed != null
                        && smParsed.isValid()
                        && "26121019_1797100000000".equals(smParsed.snapshotId)
                        && smParsed.versionCode == 26121019L
                        && smParsed.apkCount == 16
                        && smParsed.hasData
                        && smParsed.dataBytes == 2_097_152L
                        && smParsed.totalBytes() == 89_128_704L
                        && "4721cf9a".equals(smParsed.baseSha256)
                        && "83.0 MB".equals(TargetVersionPolicy.formatSizeMb(87_031_552L)));

        List<TargetVersionPolicy.SnapshotMeta> snaps = new ArrayList<TargetVersionPolicy.SnapshotMeta>();
        snaps.add(new TargetVersionPolicy.SnapshotMeta("26111319_1", "claude", "com.anthropic.claude", 26111319L, "1.261113.19", 7, 60_000_000L, 1_000_000L, true, 1L, "a"));
        snaps.add(new TargetVersionPolicy.SnapshotMeta("26120719_2", "claude", "com.anthropic.claude", 26120719L, "1.261207.19", 15, 70_000_000L, 1_000_000L, true, 2L, "b"));
        snaps.add(new TargetVersionPolicy.SnapshotMeta("26121019_3", "claude", "com.anthropic.claude", 26121019L, "1.261210.19", 16, 80_000_000L, 1_000_000L, true, 3L, "c"));
        List<TargetVersionPolicy.SnapshotMeta> pruned = TargetVersionPolicy.pruneCandidates(snaps, 2, 26111319L);
        check("TargetVersionPolicy pruneCandidates preserves locked snapshot version",
                pruned.size() == 1 && pruned.get(0).versionCode == 26120719L,
                "pruned=" + pruned.size());

        String bakCmd = TargetVersionPolicy.buildFullBackupCommand(
                "com.anthropic.claude", TargetVersionPolicy.snapshotDir("claude", "26121019_3"));
        String restoreFull = TargetVersionPolicy.buildFullRestoreCommand(
                "com.anthropic.claude", TargetVersionPolicy.snapshotDir("claude", "26121019_3"), 26121019L, true);
        String restoreClean = TargetVersionPolicy.buildFullRestoreCommand(
                "com.anthropic.claude", TargetVersionPolicy.snapshotDir("claude", "26121019_3"), 26121019L, false);
        check("TargetVersionPolicy builds Swift-Backup-grade full backup/restore, same-ver fast path, and trigger prefix",
                bakCmd.contains("data_ce.tar.gz")
                        && bakCmd.contains("data_de.tar.gz")
                        && bakCmd.contains("data_ext.tar.gz")
                        && bakCmd.contains("perms.txt")
                        && restoreFull.contains("same_ver_data")
                        && restoreFull.contains("pm install-create -i com.android.vending -r -d -S")
                        && restoreFull.contains("restorecon -RF")
                        && restoreFull.contains("pm grant")
                        && restoreFull.contains("CW_RESTORE_OK")
                        && restoreClean.contains("pm uninstall 'com.anthropic.claude'")
                        && "cw_ul_com_anthropic_claude".equals(
                                TargetVersionPolicy.playTriggerPrefix("com.anthropic.claude"))
                        && TargetVersionPolicy.isDowngradeRejected("Failure [INSTALL_FAILED_VERSION_DOWNGRADE]"));

        TargetVersionPolicy.SnapshotMeta existingSnap = new TargetVersionPolicy.SnapshotMeta(
                "26121019_1000", "claude", "com.anthropic.claude", 26121019L, "1.261210.19",
                2, 4096L, 2048L, true, 1000L, "deadbeef");
        check("TargetVersionPolicy auto-backup triggers only for newly upgraded versions when opted in",
                TargetVersionPolicy.hasSnapshotForVersion(Collections.singletonList(existingSnap), 26121019L)
                        && !TargetVersionPolicy.hasSnapshotForVersion(Collections.singletonList(existingSnap), 26121119L)
                        && TargetVersionPolicy.shouldAutoBackupNewVersion(26121119L, Collections.singletonList(existingSnap), false)
                        && !TargetVersionPolicy.shouldAutoBackupNewVersion(26121019L, Collections.singletonList(existingSnap), false)
                        && TargetVersionPolicy.shouldAutoBackupNewVersion(26121119L, Collections.<TargetVersionPolicy.SnapshotMeta>emptyList(), true)
                        && !TargetVersionPolicy.shouldAutoBackupNewVersion(26121119L, Collections.<TargetVersionPolicy.SnapshotMeta>emptyList(), false)
                        && TargetVersionPolicy.shouldAutoEnableUpdateLock(false, false, 26121119L)
                        && !TargetVersionPolicy.shouldAutoEnableUpdateLock(true, false, 26121119L)
                        && !TargetVersionPolicy.shouldAutoEnableUpdateLock(false, true, 26121119L)
                        && !TargetVersionPolicy.shouldAutoEnableUpdateLock(false, false, 0L)
                        && TargetVersionPolicy.userDisabledFilePath("claude").endsWith("/claude.updatelock.off")
                        && TargetVersionPolicy.findRecentSnapshot(
                                Collections.singletonList(existingSnap), 26121019L, 10_000L, 15_000L) != null
                        && TargetVersionPolicy.findRecentSnapshot(
                                Collections.singletonList(existingSnap), 26121019L, 20_000L, 15_000L) == null);

        TargetVersionPolicy.SnapshotMeta labeled = sm1
                .withLabelAndPinned("Main AU | Pro\nAccount VeryLongSuffix", true)
                .withCompanionsAndDataBytes("duet", 3_000_000L);
        TargetVersionPolicy.SnapshotMeta labeledParsed = TargetVersionPolicy.parseMeta(
                TargetVersionPolicy.formatMeta(labeled));
        List<TargetVersionPolicy.SnapshotMeta> pinList = new ArrayList<TargetVersionPolicy.SnapshotMeta>();
        pinList.add(new TargetVersionPolicy.SnapshotMeta("26111319_1", "claude", "com.anthropic.claude", 26111319L, "1.1", 5, 1000L, 100L, true, 10L, "a", "Old Pin", true, "duet"));
        pinList.add(new TargetVersionPolicy.SnapshotMeta("26120719_2", "claude", "com.anthropic.claude", 26120719L, "1.2", 5, 1000L, 100L, true, 20L, "b", "Pin Two", true, ""));
        pinList.add(new TargetVersionPolicy.SnapshotMeta("26121019_3", "claude", "com.anthropic.claude", 26121019L, "1.3", 5, 1000L, 100L, true, 30L, "c"));
        pinList.add(new TargetVersionPolicy.SnapshotMeta("26121819_4", "claude", "com.anthropic.claude", 26121819L, "1.4", 5, 1000L, 100L, true, 40L, "d"));
        List<TargetVersionPolicy.SnapshotMeta> pinSorted = TargetVersionPolicy.sortSnapshots(pinList);
        List<TargetVersionPolicy.SnapshotMeta> pinPruned = TargetVersionPolicy.pruneCandidates(pinList, 2, 26121819L);
        String compBak = TargetVersionPolicy.buildCompanionBackupCommand(
                "duet", "com.anthropic.aibo", TargetVersionPolicy.snapshotDir("claude", "26121819_4"));
        String compRest = TargetVersionPolicy.buildCompanionRestoreOrIsolateCommand(
                "duet", "com.anthropic.aibo", TargetVersionPolicy.snapshotDir("claude", "26121819_4"));
        check("TargetVersionPolicy round-trips label/pinned/companions, sorts pinned first, never prunes pinned, and builds safe companion co-backup/restore/isolate commands",
                labeledParsed != null
                        && labeledParsed.pinned
                        && "duet".equals(labeledParsed.companions)
                        && labeledParsed.dataBytes == 3_000_000L
                        && labeledParsed.label.length() <= 24
                        && !labeledParsed.label.contains("|")
                        && !labeledParsed.label.contains("\n")
                        && pinSorted.get(0).pinned && pinSorted.get(1).pinned
                        && "26120719_2".equals(pinSorted.get(0).snapshotId)
                        && "26111319_1".equals(pinSorted.get(1).snapshotId)
                        && pinPruned.size() == 1
                        && "26121019_3".equals(pinPruned.get(0).snapshotId)
                        && compBak.contains("comp_duet_ce.tar.gz")
                        && compBak.contains("nsenter -t 1 -m -- tar")
                        && compBak.contains("CW_COMP_SNAP|duet|")
                        && compRest.contains("comp_duet_ce.tar.gz")
                        && compRest.contains("chcon -hR \"$CE_CTX\"")
                        && compRest.contains("pm clear 'com.anthropic.aibo'")
                        && compRest.contains("CW_COMP_RESTORE|duet|restored")
                        && compRest.contains("CW_COMP_RESTORE|duet|cleared"));

        long gNow = 1_800_000_000_000L;
        String graceAu = IpGuardPolicy.formatRestoreGrace("au", gNow + IpGuardPolicy.RESTORE_GRACE_TTL_MS);
        check("IpGuardPolicy cross-region restore grace defers idle pre-arm locks only while target stopped and enforces fail-closed on launch or expiry",
                "AU|1800000180000".equals(graceAu)
                        && IpGuardPolicy.restoreGracePath("claude").endsWith("/claude.restoregrace")
                        && IpGuardPolicy.isRestoreGraceActive(graceAu, "AU", gNow + 10_000L)
                        && !IpGuardPolicy.isRestoreGraceActive(graceAu, "JP", gNow + 10_000L)
                        && !IpGuardPolicy.isRestoreGraceActive(graceAu, "AU", gNow + 200_000L)
                        && IpGuardPolicy.shouldDeferLockForRestoreGrace(graceAu, "AU", "JP", false, gNow + 10_000L)
                        && IpGuardPolicy.shouldDeferLockForRestoreGrace(graceAu, "AU", "HK", false, gNow + 10_000L)
                        && !IpGuardPolicy.shouldDeferLockForRestoreGrace(graceAu, "AU", "JP", true, gNow + 10_000L)
                        && !IpGuardPolicy.shouldDeferLockForRestoreGrace(graceAu, "AU", "AU", false, gNow + 10_000L)
                        && !IpGuardPolicy.shouldDeferLockForRestoreGrace(graceAu, "AU", "JP", false, gNow + 200_000L)
                        && IpGuardPolicy.isRestoreGraceSatisfied(graceAu, "AU", "AU", gNow + 10_000L)
                        && IpGuardPolicy.isRestoreGraceSatisfied(graceAu, "AU", "JP", gNow + 200_000L)
                        && !IpGuardPolicy.isRestoreGraceSatisfied(graceAu, "AU", "JP", gNow + 10_000L)
                        && !IpGuardPolicy.isRestoreGraceSatisfied(graceAu, "JP", "JP", gNow + 2_000L)
                        && IpGuardPolicy.isRestoreGraceSatisfied(graceAu, "JP", "JP", gNow + 20_000L));

        check("PersonaSnapshotCodec detects sandbox region clues and skips silent legacy backfill on cross-region conflict",
                "AU".equals(com.walter.claudewilson.model.PersonaSnapshotCodec.detectSandboxRegionIso("{\"country_code_hint\":\"au\"}"))
                        && "JP".equals(com.walter.claudewilson.model.PersonaSnapshotCodec.detectSandboxRegionIso("<string name=\"storefrontCacheKey\">JPN</string>"))
                        && "GB".equals(com.walter.claudewilson.model.PersonaSnapshotCodec.detectSandboxRegionIso("locale=en-GB"))
                        && "".equals(com.walter.claudewilson.model.PersonaSnapshotCodec.detectSandboxRegionIso("locale=en_US"))
                        && com.walter.claudewilson.model.PersonaSnapshotCodec.shouldBackfillLegacyIdentity("au", "AU")
                        && com.walter.claudewilson.model.PersonaSnapshotCodec.shouldBackfillLegacyIdentity("au", "")
                        && !com.walter.claudewilson.model.PersonaSnapshotCodec.shouldBackfillLegacyIdentity("jp", "AU")
                        && !com.walter.claudewilson.model.PersonaSnapshotCodec.shouldBackfillLegacyIdentity("", "AU"));

        // Cryptographic non-invertible dynamic signal verification (MEMS, Wi-Fi, BLE, GPS)
        com.walter.claudewilson.model.CryptoSignalNoise cnA =
                com.walter.claudewilson.model.CryptoSignalNoise.ephemeral();
        com.walter.claudewilson.model.CryptoSignalNoise cnB =
                com.walter.claudewilson.model.CryptoSignalNoise.ephemeral();
        float[] baseAcc = new float[]{0.02f, -0.01f, 9.81f};
        float[] baseGyr = new float[]{0.001f, -0.002f, 0.001f};
        float[] baseMag = new float[]{22.0f, -38.0f, 30.0f};
        float[] accBuf = new float[3];
        float[] gyrBuf = new float[3];
        float[] linBuf = new float[3];
        float[] rotBuf = new float[4];
        float[] baroBuf = new float[1];
        float[] proxBuf = new float[1];
        double sumAz = 0d, sumAz2 = 0d, sumBaro = 0d, sumBaro2 = 0d, sumLin = 0d, sumLin2 = 0d;
        boolean quatUnitOk = true, boundsOk = true, proxDiscreteOk = true;
        for (int i = 0; i < 128; i++) {
            long ts = 1_000_000_000L + i * 20_000_000L;
            cnA.synthesizeSensorValues(com.walter.claudewilson.model.CryptoSignalNoise.TYPE_ACCELEROMETER,
                    baseAcc, baseGyr, baseMag, 240f, 1012.5f, 5.0f, ts, accBuf);
            cnA.synthesizeSensorValues(com.walter.claudewilson.model.CryptoSignalNoise.TYPE_GYROSCOPE,
                    baseAcc, baseGyr, baseMag, 240f, 1012.5f, 5.0f, ts, gyrBuf);
            cnA.synthesizeSensorValues(com.walter.claudewilson.model.CryptoSignalNoise.TYPE_LINEAR_ACCELERATION,
                    baseAcc, baseGyr, baseMag, 240f, 1012.5f, 5.0f, ts, linBuf);
            cnA.synthesizeSensorValues(com.walter.claudewilson.model.CryptoSignalNoise.TYPE_ROTATION_VECTOR,
                    baseAcc, baseGyr, baseMag, 240f, 1012.5f, 5.0f, ts, rotBuf);
            cnA.synthesizeSensorValues(com.walter.claudewilson.model.CryptoSignalNoise.TYPE_PRESSURE,
                    baseAcc, baseGyr, baseMag, 240f, 1012.5f, 5.0f, ts, baroBuf);
            cnA.synthesizeSensorValues(com.walter.claudewilson.model.CryptoSignalNoise.TYPE_PROXIMITY,
                    baseAcc, baseGyr, baseMag, 240f, 1012.5f, 5.0f, ts, proxBuf);
            sumAz += accBuf[2]; sumAz2 += (double) accBuf[2] * accBuf[2];
            sumBaro += baroBuf[0]; sumBaro2 += (double) baroBuf[0] * baroBuf[0];
            sumLin += linBuf[0]; sumLin2 += (double) linBuf[0] * linBuf[0];
            double qNorm = Math.sqrt(rotBuf[0] * rotBuf[0] + rotBuf[1] * rotBuf[1]
                    + rotBuf[2] * rotBuf[2] + rotBuf[3] * rotBuf[3]);
            if (Math.abs(qNorm - 1.0d) > 1e-4d) quatUnitOk = false;
            if (Math.abs(accBuf[2] - 9.81f) > 0.08f || Math.abs(gyrBuf[0] - 0.001f) > 0.02f
                    || Math.abs(baroBuf[0] - 1012.5f) > 0.25f) boundsOk = false;
            if (proxBuf[0] != 5.0f) proxDiscreteOk = false;
        }
        double varAz = (sumAz2 / 128d) - Math.pow(sumAz / 128d, 2);
        double varBaro = (sumBaro2 / 128d) - Math.pow(sumBaro / 128d, 2);
        double varLin = (sumLin2 / 128d) - Math.pow(sumLin / 128d, 2);
        // Forward-secrecy ratchet diverges identical keys
        byte[] testK = com.walter.claudewilson.model.CryptoSignalNoise.deriveKey("test-ratchet", null, 7L);
        com.walter.claudewilson.model.CryptoSignalNoise r1 =
                com.walter.claudewilson.model.CryptoSignalNoise.fromKey(testK);
        com.walter.claudewilson.model.CryptoSignalNoise r2 =
                com.walter.claudewilson.model.CryptoSignalNoise.fromKey(testK);
        float samePre1 = r1.nextUniformSigned();
        float samePre2 = r2.nextUniformSigned();
        r1.rekey();
        float divPost1 = r1.nextUniformSigned();
        float divPost2 = r2.nextUniformSigned();
        // Wi-Fi band-accurate dynamic speed & RSSI + BLE dynamic RSSI + LocationPlan session unlinkability
        int rssiMin = 0, rssiMax = -100, bleMin = 0, bleMax = -100;
        boolean wifiBandsOk = true;
        for (int i = 0; i < 64; i++) {
            long en = 5_000_000_000L + i * 3_000_000_000L;
            int r = cnA.dynamicWifiRssi("AA:BB:CC:DD:EE:FF", -56, en);
            rssiMin = Math.min(rssiMin, r); rssiMax = Math.max(rssiMax, r);
            int s2 = cnA.dynamicWifiLinkSpeedMbps("AA:BB:CC:DD:EE:FF", 2437, r, en);
            int s5 = cnA.dynamicWifiLinkSpeedMbps("AA:BB:CC:DD:EE:FF", 5180, r, en);
            int s6 = cnA.dynamicWifiLinkSpeedMbps("AA:BB:CC:DD:EE:FF", 5975, r, en);
            if (s2 < 72 || s2 > 144 || s5 < 433 || s5 > 866 || s6 < 1200 || s6 > 2401) {
                wifiBandsOk = false;
            }
            int br = cnA.dynamicBleRssi("11:22:33:44:55:66", -68, en);
            bleMin = Math.min(bleMin, br); bleMax = Math.max(bleMax, br);
        }
        LocationPlan lp1 = new LocationPlan(-37.8136d, 144.9631d, 99L, false,
                com.walter.claudewilson.model.CryptoSignalNoise.randomKey32());
        LocationPlan lp2 = new LocationPlan(-37.8136d, 144.9631d, 99L, false,
                com.walter.claudewilson.model.CryptoSignalNoise.randomKey32());
        LocationFix lf1 = lp1.fix(1798000000000L, 42_000_000_000L);
        LocationFix lf2 = lp2.fix(1798000000000L, 42_000_000_000L);
        float[] accA = new float[3], accB = new float[3];
        cnA.synthesizeSensorValues(com.walter.claudewilson.model.CryptoSignalNoise.TYPE_ACCELEROMETER,
                baseAcc, baseGyr, baseMag, 240f, 1012.5f, 5.0f, 9_000_000_000L, accA);
        cnB.synthesizeSensorValues(com.walter.claudewilson.model.CryptoSignalNoise.TYPE_ACCELEROMETER,
                baseAcc, baseGyr, baseMag, 240f, 1012.5f, 5.0f, 9_000_000_000L, accB);
        check("CryptoSignalNoise produces non-invertible, forward-secure, non-zero-variance dynamic MEMS/Wi-Fi/BLE/GPS signals unlinkable across sessions",
                varAz > 1e-6d && varBaro > 1e-6d && varLin > 1e-6d
                        && quatUnitOk && boundsOk && proxDiscreteOk
                        && samePre1 == samePre2 && divPost1 != divPost2
                        && (accA[0] != accB[0] || accA[2] != accB[2])
                        && wifiBandsOk
                        && rssiMax > rssiMin && rssiMin >= -92 && rssiMax <= -28
                        && bleMax > bleMin && bleMin >= -98 && bleMax <= -35
                        && (lf1.latitude != lf2.latitude || lf1.longitude != lf2.longitude)
                        && lf1.satellites >= 8 && lf1.satellites <= 24);

        float[] nanAcc = new float[]{Float.NaN, Float.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY};
        float[] nanOut = new float[3];
        float[] nanScalar = new float[1];
        cnA.synthesizeSensorValues(com.walter.claudewilson.model.CryptoSignalNoise.TYPE_ACCELEROMETER,
                nanAcc, nanAcc, nanAcc, Float.NaN, Float.NaN, Float.NaN, -5L, nanOut);
        cnA.synthesizeSensorValues(com.walter.claudewilson.model.CryptoSignalNoise.TYPE_PRESSURE,
                nanAcc, nanAcc, nanAcc, Float.NaN, Float.NaN, Float.NaN, -5L, nanScalar);
        check("CryptoSignalNoise sanitizes non-finite sensor baselines and negative timestamps",
                Float.isFinite(nanOut[0]) && Float.isFinite(nanOut[1]) && Float.isFinite(nanOut[2])
                        && Math.abs(nanOut[2] - 9.81f) < 0.2f
                        && Float.isFinite(nanScalar[0]) && nanScalar[0] > 900f && nanScalar[0] < 1100f);

        long bootMs = 1_800_000_000_000L;
        String prevBootHb = (bootMs - 30_000L) + "|1|2|tun0";
        String jitterBootHb = (bootMs - 2_000L) + "|1|2|tun0";
        String curBootHb = (bootMs + 10_000L) + "|1|2|tun0";
        check("IpGuardPolicy distinguishes pre-reboot guard.hb from Doze sleep and blocks at 0ms post-reboot",
                IpGuardPolicy.isHeartbeatFromPreviousBoot(prevBootHb, bootMs)
                        && !IpGuardPolicy.isHeartbeatFromPreviousBoot(jitterBootHb, bootMs)
                        && !IpGuardPolicy.isHeartbeatFromPreviousBoot(curBootHb, bootMs)
                        && !IpGuardPolicy.isHeartbeatFromPreviousBoot("", bootMs)
                        && IpGuardPolicy.resolveGuardStaleAction(true, bootMs + 100L, bootMs + 100L,
                                IpGuardPolicy.GUARD_STALE_WAKE_GRACE_MS, true) == IpGuardPolicy.STALE_ACTION_KILL
                        && IpGuardPolicy.resolveGuardStaleAction(true, bootMs + 100L, bootMs + 100L,
                                IpGuardPolicy.GUARD_STALE_WAKE_GRACE_MS, false) == IpGuardPolicy.STALE_ACTION_IGNORE
                        && IpGuardPolicy.resolveGuardStaleAction(true, bootMs + 100L, bootMs + 15_000L,
                                IpGuardPolicy.GUARD_STALE_WAKE_GRACE_MS, false) == IpGuardPolicy.STALE_ACTION_OBSERVE);
    }

    private static void claude26121119DefensesWork() {
        byte[] drm1 = PersonaSynth.widevineDeviceUniqueId("fedcba9876543210", 1700000000000L);
        byte[] drm1Again = PersonaSynth.widevineDeviceUniqueId("fedcba9876543210", 1700000000000L);
        byte[] drmReinstall = PersonaSynth.widevineDeviceUniqueId("fedcba9876543210", 1700000099999L);
        byte[] drmNewPersona = PersonaSynth.widevineDeviceUniqueId("0123456789abcdef", 1700000000000L);
        check("Widevine synthetic deviceUniqueId is 32B deterministic and rotates on reinstall/persona switch",
                drm1.length == 32
                        && Arrays.equals(drm1, drm1Again)
                        && !Arrays.equals(drm1, drmReinstall)
                        && !Arrays.equals(drm1, drmNewPersona)
                        && PersonaSynth.widevineDeviceUniqueId("", 100L).length == 0);

        check("WifiManager capabilities disable WAPI/60GHz when device spoofed, and only block WAPI when unspoofed",
                Boolean.FALSE.equals(PersonaSynth.wifiCapabilitySupport("isWapiSupported", "US", 35, true))
                        && Boolean.FALSE.equals(PersonaSynth.wifiCapabilitySupport("isWapiSupported", "JP", 35, false))
                        && PersonaSynth.wifiCapabilitySupport("is6GHzBandSupported", "JP", 35, false) == null
                        && PersonaSynth.wifiCapabilitySupport("is5GHzBandSupported", "US", 35, false) == null
                        && PersonaSynth.wifiCapabilitySupport("isWapiSupported", "CN", 35, false) == null
                        && Boolean.TRUE.equals(PersonaSynth.wifiCapabilitySupport("isWapiSupported", "CN", 35, true))
                        && Boolean.FALSE.equals(PersonaSynth.wifiCapabilitySupport("is60GHzBandSupported", "US", 35, true))
                        && Boolean.TRUE.equals(PersonaSynth.wifiCapabilitySupport("is5GHzBandSupported", "US", 35, true))
                        && Boolean.TRUE.equals(PersonaSynth.wifiCapabilitySupport("is6GHzBandSupported", "US", 35, true))
                        && Boolean.TRUE.equals(PersonaSynth.wifiCapabilitySupport("isWpa3SaeSupported", "US", 35, true))
                        && PersonaSynth.wifiStandardSupport(6, 35)
                        && !PersonaSynth.wifiStandardSupport(7, 35)
                        && PersonaSynth.wifiStandardSupport(8, 35)
                        && !PersonaSynth.wifiStandardSupport(8, 33)
                        && PersonaSynth.WIFI_CAPABILITY_METHODS.length == 13);

        check("IME subtype filter strips zh_CN/ru_RU on overseas personas while keeping en_US/ja_JP",
                !PersonaSynth.isImeSubtypeAllowed("zh_CN", "zh-CN", "en-US", "US")
                        && !PersonaSynth.isImeSubtypeAllowed("zh_HK", "", "en-AU", "AU")
                        && !PersonaSynth.isImeSubtypeAllowed("ru_RU", "ru-RU", "ja-JP", "JP")
                        && PersonaSynth.isImeSubtypeAllowed("en_US", "en-US", "ja-JP", "JP")
                        && PersonaSynth.isImeSubtypeAllowed("ja_JP", "ja-JP", "ja-JP", "JP")
                        && PersonaSynth.isImeSubtypeAllowed("zh_TW", "zh-Hant-TW", "zh-TW", "TW")
                        && !PersonaSynth.isImeSubtypeAllowed("zh_CN", "zh-Hans-CN", "zh-TW", "TW"));

        check("IME allowlist & synthetic fallback strips arbitrary domestic/custom IMEs cleanly",
                PersonaSynth.isImePackageAllowed("com.google.android.inputmethod.latin", "US", "en-US")
                        && PersonaSynth.isImePackageAllowed("com.samsung.android.honeyboard", "JP", "ja-JP")
                        && !PersonaSynth.isImePackageAllowed("com.tencent.wetype", "US", "en-US")
                        && !PersonaSynth.isImePackageAllowed("com.sohu.inputmethod.sogou.xiaomi", "JP", "ja-JP")
                        && !PersonaSynth.isImePackageAllowed("com.osfans.trime", "AU", "en-AU")
                        && !PersonaSynth.isImePackageAllowed("org.fcitx.fcitx5.android", "GB", "en-GB")
                        && "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME".equals(
                                PersonaSynth.sanitizeSecureEnabledImes(
                                        "com.tencent.wetype/.WeTypeService:com.sohu.inputmethod.sogou/.SogouIME",
                                        "google", "US", "en-US"))
                        && "com.samsung.android.honeyboard/com.samsung.android.honeyboard.service.HoneyBoardService".equals(
                                PersonaSynth.sanitizeSecureDefaultIme(
                                        "com.tencent.wetype/.WeTypeService", "samsung", "AU", "en-AU"))
                        && "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME".equals(
                                PersonaSynth.sanitizeSecureEnabledImes(
                                        "com.tencent.wetype/.WeTypeService:com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME;12345",
                                        "google", "US", "en-US"))
                        && "ja_JP".equals(PersonaSynth.canonicalImeLocale("ja-JP", "JP")[0])
                        && "ja-JP".equals(PersonaSynth.canonicalImeLocale("ja-JP", "JP")[1]));

        // 30-day Target View diagnostics + Keystore2 attestation module Tier-2 mismatch warning
        java.util.Map<String, String> diagData = claudeData();
        diagData.put("target_widevine", "synth:L1/HDCP6 (e78869c0)");
        diagData.put("target_wifi_caps", "wapi=off caps=aligned(14)");
        diagData.put("target_ime_usb", "ime=overseas-allowlist usb=hidden");
        diagData.put("target_hw_ext", "model=24129PN74G bl/sku/radio=aligned tac=suppressed sim=synthetic");
        diagData.put("payload_device_spoofed", "true");
        diagData.put("keystore_module", "module=none keybox=absent claude=missing gms=missing");
        Snapshot cnSnap = base()
                .buildValues(samsung().toBuilder()
                        .brand("Xiaomi").manufacturer("Xiaomi").model("MI 6")
                        .device("sagit").product("sagit")
                        .fingerprint("Xiaomi/sagit/sagit:15/AQ3A/OS2.0.1.0.VNCCNXM:user/release-keys")
                        .build())
                .androidId(Text.of("e78869c09b9f27ab"))
                .build();
        RiskModel cnWarnModel = ClaudeChecklist.build(diagData, claudeHook(), cnSnap, "Asia/Tokyo", "JP", true);
        java.util.Map<String, DiagnosticClassifier.DimensionGroup> cnDims = DiagnosticClassifier.classify(cnWarnModel);
        CheckItem ksWarn = cnWarnModel.item("integrity.keystore_module");
        boolean foundKsWarn = false;
        for (DiagnosticClassifier.Entry e : cnDims.get(DiagnosticClassifier.DIM_INTEGRITY).entries) {
            if ("integrity.keystore_module".equals(e.item.id()) && DiagnosticClassifier.ST_WARN.equals(e.status)) {
                foundKsWarn = true;
            }
        }
        diagData.put("keystore_module", "module=TEESimulator keybox=present claude=gen gms=gen");
        RiskModel cnReadyModel = ClaudeChecklist.build(diagData, claudeHook(), cnSnap, "Asia/Tokyo", "JP", true);
        java.util.Map<String, DiagnosticClassifier.DimensionGroup> cnReadyDims = DiagnosticClassifier.classify(cnReadyModel);
        boolean foundKsOk = false;
        for (DiagnosticClassifier.Entry e : cnReadyDims.get(DiagnosticClassifier.DIM_INTEGRITY).entries) {
            if ("integrity.keystore_module".equals(e.item.id()) && DiagnosticClassifier.ST_OK.equals(e.status)) {
                foundKsOk = true;
            }
        }
        check("New 30-day Target View diagnostics route cleanly and flag domestic Tier-2 attestation risk when keystore module missing",
                ksWarn != null && ksWarn.value().contains("tier2-mismatch-risk")
                        && foundKsWarn
                        && foundKsOk
                        && DiagnosticClassifier.DIM_IDENTITY.equals(
                                DiagnosticClassifier.dimensionFor(cnWarnModel.item("target.widevine")))
                        && DiagnosticClassifier.DIM_NETLOC.equals(
                                DiagnosticClassifier.dimensionFor(cnWarnModel.item("target.wifi_caps")))
                        && DiagnosticClassifier.DIM_STEALTH.equals(
                                DiagnosticClassifier.dimensionFor(cnWarnModel.item("target.ime_usb")))
                        && DiagnosticClassifier.DIM_STEALTH.equals(
                                DiagnosticClassifier.dimensionFor(cnWarnModel.item("target.hw_ext"))));
    }

    private static void targetDomainSplitEgressRulesWork() {
        check("TargetRegistry defines Cloudflare trace probe domains per target without non-trace auth domains",
                TargetRegistry.CLAUDE.egressProbeDomains().equals(
                        Arrays.asList("claude.ai", "anthropic.com"))
                        && TargetRegistry.CHATGPT.egressProbeDomains().equals(
                                Arrays.asList("chatgpt.com", "openai.com"))
                        && !TargetRegistry.CHATGPT.egressProbeDomains().contains("auth0.com")
                        && TargetRegistry.findById("claude") == TargetRegistry.CLAUDE
                        && TargetRegistry.findById(" CHATGPT ") == TargetRegistry.CHATGPT
                        && TargetRegistry.findById("") == null
                        && TargetRegistry.findById("unknown") == null);

        List<String> targetHosts = Arrays.asList("claude.ai", "anthropic.com", "chatgpt.com", "openai.com");
        check("NetworkRules.isAllowedProbeHost allows neutral + registered target hosts and blocks suffix spoofs",
                NetworkRules.isAllowedProbeHost("claude.ai", targetHosts)
                        && NetworkRules.isAllowedProbeHost("api.anthropic.com", targetHosts)
                        && NetworkRules.isAllowedProbeHost("chatgpt.com", targetHosts)
                        && NetworkRules.isAllowedProbeHost("ip.net.coffee", targetHosts)
                        && !NetworkRules.isAllowedProbeHost("evilclaude.ai", targetHosts)
                        && !NetworkRules.isAllowedProbeHost("claude.ai.evil.com", targetHosts)
                        && !NetworkRules.isAllowedProbeHost("auth0.com", targetHosts)
                        && !NetworkRules.isAllowedProbeHost("", targetHosts)
                        && !NetworkRules.isAllowedProbeHost(null, targetHosts));

        check("NetworkRules trace & IP-scoped geoip URL builders preserve split-route IPs and reject injection",
                "https://claude.ai/cdn-cgi/trace".equals(NetworkRules.egressTraceUrl("claude.ai"))
                        && "https://chatgpt.com/cdn-cgi/trace".equals(NetworkRules.egressTraceUrl(" CHATGPT.COM "))
                        && NetworkRules.egressTraceUrl("bad host/path").isEmpty()
                        && NetworkRules.isValidIpLiteral("23.106.1.2")
                        && NetworkRules.isValidIpLiteral("2001:db8::1")
                        && !NetworkRules.isValidIpLiteral("23.106.1.2/../../etc")
                        && !NetworkRules.isValidIpLiteral("")
                        && "https://ipinfo.io/23.106.1.2/json".equals(NetworkRules.ipinfoLookupUrl("23.106.1.2"))
                        && "https://ipinfo.io/json".equals(NetworkRules.ipinfoLookupUrl(""))
                        && NetworkRules.ipApiLookupUrl("23.106.1.2").startsWith("http://ip-api.com/json/23.106.1.2?fields=")
                        && NetworkRules.ipApiLookupUrl("").startsWith("http://ip-api.com/json/?fields="));

        String qkClaude = IpGuardPolicy.shellQuickCheckCommand("com.walter.claudewilson", "claude");
        String qkChatgpt = IpGuardPolicy.shellQuickCheckCommand("com.walter.claudewilson", "chatgpt");
        String qkBadTarget = IpGuardPolicy.shellQuickCheckCommand("com.walter.claudewilson", "claude;rm -rf /");
        check("IpGuardPolicy.shellQuickCheckCommand scopes Bridge egress by validated target id",
                qkClaude.contains("com.walter.claudewilson.Bridge egress claude 2>/dev/null")
                        && qkChatgpt.contains("com.walter.claudewilson.Bridge egress chatgpt 2>/dev/null")
                        && qkBadTarget.contains("com.walter.claudewilson.Bridge egress 2>/dev/null")
                        && !qkBadTarget.contains("rm -rf"));

        // RSI universal scenario matrix for tool-agnostic Route, DNS & Footer verdicts
        int scVpnIn = NetworkRules.classifyRoute(true, 10250, "0-10249,10250-99999", false, 0, true, false);
        int scVpnExcl = NetworkRules.classifyRoute(true, 10250, "0-10249,10251-99999", false, 0, true, false);
        int scVpnGlobal = NetworkRules.classifyRoute(true, 10250, "", false, 0, true, false);
        int scTproxyOk = NetworkRules.classifyRoute(false, 10250, "", true, 0, false, false);
        int scTproxyExcl = NetworkRules.classifyRoute(false, 10250, "", true, 1, false, false);
        int scKernelTun = NetworkRules.classifyRoute(false, 10250, "", false, 0, true, false);
        int scExternal = NetworkRules.classifyRoute(false, 10250, "", false, 0, false, false);
        int scRestricted = NetworkRules.classifyRoute(false, 10250, "", false, 0, false, true);
        check("RSI route matrix separates true UID bypass from external links (soft-router/eSIM/region switch)",
                scVpnIn == NetworkRules.ROUTE_IN_VPN && NetworkRules.routeStateOf(scVpnIn) == 1 && !NetworkRules.isRouteBypassed(scVpnIn)
                        && scVpnExcl == NetworkRules.ROUTE_BYPASS_VPN && NetworkRules.routeStateOf(scVpnExcl) == 0 && NetworkRules.isRouteBypassed(scVpnExcl)
                        && scVpnGlobal == NetworkRules.ROUTE_VPN_ON && NetworkRules.routeStateOf(scVpnGlobal) == 1
                        && scTproxyOk == NetworkRules.ROUTE_TPROXY && NetworkRules.routeStateOf(scTproxyOk) == 1
                        && scTproxyExcl == NetworkRules.ROUTE_BYPASS_TPROXY && NetworkRules.routeStateOf(scTproxyExcl) == 0 && NetworkRules.isRouteBypassed(scTproxyExcl)
                        && scKernelTun == NetworkRules.ROUTE_KERNEL_TUN && NetworkRules.routeStateOf(scKernelTun) == 1
                        && scExternal == NetworkRules.ROUTE_EXTERNAL_LINK && NetworkRules.routeStateOf(scExternal) == -1 && !NetworkRules.isRouteBypassed(scExternal)
                        && scRestricted == NetworkRules.ROUTE_RESTRICTED_DIRECT && NetworkRules.routeStateOf(scRestricted) == 0 && !NetworkRules.isRouteBypassed(scRestricted));

        check("RSI footer alerts only report target-bypassed on proven UID exclusion and spare non-VPN links from Always-On nag",
                NetworkRules.classifyFooter(scVpnExcl, false, false, true, true) == NetworkRules.FOOTER_TARGET_BYPASSED
                        && NetworkRules.classifyFooter(scTproxyExcl, false, false, false, false) == NetworkRules.FOOTER_TARGET_BYPASSED
                        && NetworkRules.classifyFooter(scRestricted, true, false, false, false) == NetworkRules.FOOTER_RESTRICTED_EGRESS
                        && NetworkRules.classifyFooter(scExternal, false, false, false, false) == NetworkRules.FOOTER_NONE
                        && NetworkRules.classifyFooter(scKernelTun, false, false, false, false) == NetworkRules.FOOTER_NONE
                        && NetworkRules.classifyFooter(scVpnIn, false, true, true, true) == NetworkRules.FOOTER_PRIVATE_DNS_BYPASS
                        && NetworkRules.classifyFooter(scVpnIn, false, false, true, false) == NetworkRules.FOOTER_ALWAYS_ON_OFF
                        && NetworkRules.classifyFooter(scVpnIn, false, false, true, true) == NetworkRules.FOOTER_NONE);

        check("RSI DNS matrix treats non-restricted external links as neutral instead of false direct-leak red",
                NetworkRules.classifyDns(true, 3, 0, false, false, false) == NetworkRules.DNS_PRIVATE_BYPASS
                        && NetworkRules.dnsStateOf(NetworkRules.DNS_PRIVATE_BYPASS) == 0
                        && NetworkRules.classifyDns(false, 3, 3, false, false, false) == NetworkRules.DNS_FAKE_IP
                        && NetworkRules.dnsStateOf(NetworkRules.DNS_FAKE_IP) == 1
                        && NetworkRules.classifyDns(false, 3, 0, true, true, false) == NetworkRules.DNS_TPROXY
                        && NetworkRules.classifyDns(false, 3, 0, false, true, false) == NetworkRules.DNS_TUNNEL
                        && NetworkRules.classifyDns(false, 3, 0, false, false, false) == NetworkRules.DNS_EXTERNAL_OK
                        && NetworkRules.dnsStateOf(NetworkRules.DNS_EXTERNAL_OK) == -1
                        && NetworkRules.classifyDns(false, 3, 0, false, false, true) == NetworkRules.DNS_RESTRICTED_DIRECT
                        && NetworkRules.dnsStateOf(NetworkRules.DNS_RESTRICTED_DIRECT) == 0
                        && NetworkRules.classifyDns(false, 0, 0, false, false, false) == NetworkRules.DNS_UNREAD);

        // Immediate UI/daemon probe reconciliation: offline pre-arm lock + 0s auto-unlock on compliant return
        java.util.Set<String> cnRest = new java.util.LinkedHashSet<String>(Arrays.asList("CN", "HK"));
        IpGuardPolicy.Config strictCfg = IpGuardPolicy.Config.defaults();
        IpGuardPolicy.ProbeSync psLockCn = IpGuardPolicy.reconcileProbe(
                BodyguardPolicy.MODE_BLOCK_KILL, strictCfg, "AU", "203.0.113.10", "AU",
                false, false, "223.166.79.193", "CN", true, true, cnRest);
        IpGuardPolicy.ProbeSync psStayLockedCn = IpGuardPolicy.reconcileProbe(
                BodyguardPolicy.MODE_BLOCK_KILL, strictCfg, "AU", "203.0.113.10", "AU",
                true, true, "223.166.79.193", "CN", true, true, cnRest);
        IpGuardPolicy.ProbeSync psUnlockAu = IpGuardPolicy.reconcileProbe(
                BodyguardPolicy.MODE_BLOCK_KILL, strictCfg, "AU", "203.0.113.10", "AU",
                true, true, "203.0.113.20", "AU", true, true, cnRest);
        IpGuardPolicy.ProbeSync psKeepNonIpLock = IpGuardPolicy.reconcileProbe(
                BodyguardPolicy.MODE_BLOCK_KILL, strictCfg, "AU", "203.0.113.10", "AU",
                true, false, "203.0.113.10", "AU", true, true, cnRest);
        IpGuardPolicy.ProbeSync psFirstBase = IpGuardPolicy.reconcileProbe(
                BodyguardPolicy.MODE_BLOCK_KILL, strictCfg, "AU", "", "",
                false, false, "203.0.113.10", "AU", true, true, cnRest);
        IpGuardPolicy.ProbeSync psUnreachable = IpGuardPolicy.reconcileProbe(
                BodyguardPolicy.MODE_BLOCK_KILL, strictCfg, "AU", "203.0.113.10", "AU",
                false, false, "", "", true, true, cnRest);
        check("IpGuardPolicy.reconcileProbe pre-arm locks CN, 0s auto-unlocks AU, preserves non-IP locks & pins first baseline",
                psLockCn.action == IpGuardPolicy.SYNC_LOCK && "restricted".equals(psLockCn.kind)
                        && psStayLockedCn.action == IpGuardPolicy.SYNC_NONE
                        && psUnlockAu.action == IpGuardPolicy.SYNC_UNLOCK && psUnlockAu.rollBaseline
                        && psKeepNonIpLock.action == IpGuardPolicy.SYNC_NONE
                        && psFirstBase.action == IpGuardPolicy.SYNC_ROLL_BASELINE && psFirstBase.rollBaseline
                        && psUnreachable.action == IpGuardPolicy.SYNC_NONE
                        && IpGuardPolicy.isStaleLockResolved("", "egress:JP->AU")
                        && IpGuardPolicy.isStaleLockResolved("", "ip:flip:1.1.1.1->2.2.2.2")
                        && !IpGuardPolicy.isStaleLockResolved("", "api:TelephonyManager.getImei")
                        && !IpGuardPolicy.isStaleLockResolved("", "config:missing")
                        && IpGuardPolicy.isStaleLockResolved("AU", "egress:JP->AU")
                        && !IpGuardPolicy.isStaleLockResolved("JP", "egress:JP->AU"));

        // v1.0.32 anti-fraud & T1 native/TEE Level 2 self-tests
        check("RootArtifactPolicy detects ping TTL probes and strips custom/root kernel suffixes",
                RootArtifactPolicy.isPingProbeCommand(new String[]{"ping", "-n", "-c1", "-W1", "-t1", "api.claude.ai"})
                        && RootArtifactPolicy.isPingProbeCommand("ping6 -c 1 1.1.1.1")
                        && !RootArtifactPolicy.isPingProbeCommand(new String[]{"getprop", "ro.build.model"})
                        && RootArtifactPolicy.isServiceListCommand(new String[]{"service", "list"})
                        && RootArtifactPolicy.isServiceListCommand("/system/bin/service list")
                        && !RootArtifactPolicy.isServiceListCommand(new String[]{"service", "call", "activity"})
                        && RootArtifactPolicy.isDexOptCompileCommand(new String[]{"/system/bin/cmd", "package", "compile", "-m", "verify", "com.anthropic.claude"})
                        && RootArtifactPolicy.isHostnameCommand("hostname")
                        && "6.6.30-android15-8".equals(RootArtifactPolicy.sanitizeKernelRelease("6.6.30-android15-8-ksu-g1234567"))
                        && "5.15.148-android13-8".equals(RootArtifactPolicy.sanitizeKernelRelease("5.15.148-android13-8-lineage"))
                        && "6.6.30-android15-8".equals(RootArtifactPolicy.sanitizeKernelRelease("6.6.30-android15-8")));

        PersonaSynth.VulkanGpu vkS25 = PersonaSynth.vulkanGpuForModel("samsung", "SM-S938B", "SM8750");
        PersonaSynth.VulkanGpu vkPx9 = PersonaSynth.vulkanGpuForModel("google", "Pixel 9 Pro", "Tensor G4");
        PersonaSynth.VulkanGpu vkMtk = PersonaSynth.vulkanGpuForModel("xiaomi", "2407FPN8EG", "MT6989");
        check("PersonaSynth.vulkanGpuForModel maps Snapdragon/Tensor/MediaTek to coherent Vulkan GPU tuples",
                vkS25 != null && vkS25.vendorId == 0x5143 && "Adreno (TM) 830".equals(vkS25.deviceName)
                        && vkPx9 != null && vkPx9.vendorId == 0x13B5 && "Mali-G715".equals(vkPx9.deviceName)
                        && vkMtk != null && vkMtk.vendorId == 0x13B5 && vkMtk.deviceName.contains("Immortalis"));

        // TEE Level 2 five-field mismatch detection in ClaudeChecklist
        AttestationFacts attMismatch = new AttestationFacts(
                true, true, "TEE", 0, true, true, 150000, 202512L,
                "704,705,706,710,717", "brand=Xiaomi model=23127PN0CC device=houji", "abcd", "");
        Snapshot snapAtt = base().platform(new PlatformFacts(
                true, attMismatch, true, 0, true, true, true,
                Text.of("41.2.29"), Text.of("24.1.5"), false)).build();
        Map<String, String> ksRiskData = new LinkedHashMap<String, String>();
        ksRiskData.put("keystore_module", "module=none keybox=absent claude=missing gms=missing spoof_vars=absent rkp=none");
        ksRiskData.put("payload_device_spoofed", "true");
        ksRiskData.put("payload_device_model", "Pixel 9 Pro");
        CheckItem ksRisk = null;
        for (CheckItem ci : ClaudeChecklist.build(
                ksRiskData, Collections.<String, String>emptyMap(), snapAtt, "Asia/Tokyo", "", false).items()) {
            if ("integrity.keystore_module".equals(ci.id())) {
                ksRisk = ci;
                break;
            }
        }
        Map<String, String> ksReadyData = new LinkedHashMap<String, String>(ksRiskData);
        ksReadyData.put("keystore_module", "module=TEESimulator keybox=present claude=gen gms=gen spoof_vars=present rkp=rkp_mfr_auto");
        CheckItem ksReady = null;
        for (CheckItem ci : ClaudeChecklist.build(
                ksReadyData, Collections.<String, String>emptyMap(), snapAtt, "Asia/Tokyo", "", false).items()) {
            if ("integrity.keystore_module".equals(ci.id())) {
                ksReady = ci;
                break;
            }
        }
        check("ClaudeChecklist flags TEE Level 2 five-field model mismatch when TrickyStore is absent and clears when synced",
                ksRisk != null && ksRisk.value().contains("[tier2-mismatch-risk]")
                        && "sync1_tier2_mismatch_risk".equals(ksRisk.note())
                        && ksReady != null && !ksReady.value().contains("[tier2-mismatch-risk]"));

        byte[] greaseQuic = new byte[1200];
        greaseQuic[0] = (byte) 0xC0;
        greaseQuic[1] = 0x1A;
        greaseQuic[2] = 0x2A;
        greaseQuic[3] = 0x3A;
        greaseQuic[4] = 0x4A;
        greaseQuic[5] = 0x08;
        byte[] realQuic = new byte[1200];
        realQuic[0] = (byte) 0xC0;
        realQuic[4] = 0x01; // RFC 9000 QUIC v1
        byte[] shortDns = new byte[64];
        shortDns[0] = (byte) 0xC0;
        shortDns[1] = 0x1A;
        shortDns[2] = 0x2A;
        shortDns[3] = 0x3A;
        shortDns[4] = 0x4A;
        check("BodyguardPolicy.isGreaseQuicUdpProbe blocks 1200B GREASE QUIC probe while sparing RFC9000 QUIC v1 and short UDP",
                BodyguardPolicy.isGreaseQuicUdpProbe(greaseQuic, 0, greaseQuic.length)
                        && !BodyguardPolicy.isGreaseQuicUdpProbe(realQuic, 0, realQuic.length)
                        && !BodyguardPolicy.isGreaseQuicUdpProbe(shortDns, 0, shortDns.length)
                        && !BodyguardPolicy.isGreaseQuicUdpProbe(null, 0, 1200));

        PersonaSynth.SensorHardwareProfile shS25 = PersonaSynth.sensorProfileForModel("samsung", "SM-S938B", "SM8750");
        PersonaSynth.SensorHardwareProfile shPx9 = PersonaSynth.sensorProfileForModel("google", "Pixel 9 Pro", "Tensor G4");
        int[] cpuS25 = PersonaSynth.cpuMaxFreqsKhzForModel("samsung", "SM-S938B", "SM8750");
        int[] cpuPx9 = PersonaSynth.cpuMaxFreqsKhzForModel("google", "Pixel 9 Pro", "Tensor G4");
        check("v1.0.32 T1 cross-SoC sensor/CPU freq tuples and case-511 loopback port scan shield",
                shS25 != null && "QTI".equals(shS25.vendor) && shS25.accelName.contains("LSM6DSV")
                        && shPx9 != null && "Google".equals(shPx9.vendor) && shPx9.accelName.contains("BMI323")
                        && cpuS25 != null && cpuS25.length == 8 && cpuS25[7] == 4320000
                        && cpuPx9 != null && cpuPx9.length == 8 && cpuPx9[7] == 3100000
                        && BodyguardPolicy.isLoopbackHost("127.0.0.1")
                        && BodyguardPolicy.isLoopbackHost("::1")
                        && !BodyguardPolicy.isLoopbackHost("192.168.1.2")
                        && BodyguardPolicy.isSensitiveLoopbackProbePort(7897)
                        && BodyguardPolicy.isSensitiveLoopbackProbePort(27042)
                        && BodyguardPolicy.isSensitiveLoopbackProbePort(8022)
                        && !BodyguardPolicy.isSensitiveLoopbackProbePort(443));

        // Simulate expired keybox -> AOSP software keybox -> expiring -> renewed valid keybox
        String expiredPem = "-----BEGIN CERTIFICATE-----\n"
                + "MIIBnTCCAUOgAwIBAgIIXRP1fz4g5P4wCgYIKoZIzj0EAwIwQzELMAkGA1UEBhMC\n"
                + "VVMxETAPBgNVBAoTCE9FTSBUZXN0MSEwHwYDVQQDExhIYXJkd2FyZSBBdHRlc3Rh\n"
                + "dGlvbiBLZXkwHhcNMjQwMTAxMTAzNDIzWhcNMjQxMjMxMTAzNDIzWjBDMQswCQYD\n"
                + "VQQGEwJVUzERMA8GA1UEChMIT0VNIFRlc3QxITAfBgNVBAMTGEhhcmR3YXJlIEF0\n"
                + "dGVzdGF0aW9uIEtleTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABB69Tbp63ytd\n"
                + "heHVxm1Cnk5APeG2dHtVp1TSab2mpcFe5Cp2X0j7fxNg1eKNtbpQ57TEcfGDT00x\n"
                + "FBqZarnia6OjITAfMB0GA1UdDgQWBBS7jo47N2xdQUnUKYadeSkQzcgzeTAKBggq\n"
                + "hkjOPQQDAgNIADBFAiBJNw4JGFaAq4XY02lBO/1WO1XyQS/v5GvxFwAOaWZvoQIh\n"
                + "AMcAa1V5NvxKW69ru+ah4cCltZRDGXInQ55nPRdLISe6\n"
                + "-----END CERTIFICATE-----\n";
        String validPem = "-----BEGIN CERTIFICATE-----\n"
                + "MIIBnDCCAUOgAwIBAgIIdB01rhw6NMAwCgYIKoZIzj0EAwIwQzELMAkGA1UEBhMC\n"
                + "VVMxETAPBgNVBAoTCE9FTSBUZXN0MSEwHwYDVQQDExhIYXJkd2FyZSBBdHRlc3Rh\n"
                + "dGlvbiBLZXkwHhcNMjYwMTAxMTAzNDI0WhcNMzAxMjMxMTAzNDI0WjBDMQswCQYD\n"
                + "VQQGEwJVUzERMA8GA1UEChMIT0VNIFRlc3QxITAfBgNVBAMTGEhhcmR3YXJlIEF0\n"
                + "dGVzdGF0aW9uIEtleTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABL9VW9ArEN/L\n"
                + "Gw72pH5gxVqOZE12Rd9w40sE+3HTgwXSYhJPGZft5iucGCHePmupyv4c74hfSaI8\n"
                + "hfKcxCdzU5KjITAfMB0GA1UdDgQWBBSHcuqWRRNhJURpmPP6jRgoZ9rnsDAKBggq\n"
                + "hkjOPQQDAgNHADBEAiAIrEmXsNf0ljqpDY79VPVb1dTco4IacR6GQtq8x6EbSAIg\n"
                + "YTGSV+XuYXGyR/OJsMc7bOvPTqu7S9A5jnyWeok20Bw=\n"
                + "-----END CERTIFICATE-----\n";
        String aospSwPem = "-----BEGIN CERTIFICATE-----\n"
                + "MIIBvTCCAWOgAwIBAgIIIv/j8gF3Q30wCgYIKoZIzj0EAwIwUzELMAkGA1UEBhMC\n"
                + "VVMxDzANBgNVBAoTBkdvb2dsZTEzMDEGA1UEAxMqQW5kcm9pZCBLZXlzdG9yZSBT\n"
                + "b2Z0d2FyZSBBdHRlc3RhdGlvbiBSb290MB4XDTI2MDEwMTEwMzQyNVoXDTMwMTIz\n"
                + "MTEwMzQyNVowUzELMAkGA1UEBhMCVVMxDzANBgNVBAoTBkdvb2dsZTEzMDEGA1UE\n"
                + "AxMqQW5kcm9pZCBLZXlzdG9yZSBTb2Z0d2FyZSBBdHRlc3RhdGlvbiBSb290MFkw\n"
                + "EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEu1v2L50MeNCpUloSz850qzntRt+pDZMh\n"
                + "Z3LQ1m7lymQAyy8lqrMEvNROGMqqHSNUIfV6fEHpSh6SpGBEdRN2zqMhMB8wHQYD\n"
                + "VR0OBBYEFF0yypVxbeVfh1ALHnVEnJ3tOFyVMAoGCCqGSM49BAMCA0gAMEUCIQD9\n"
                + "Xirwc8NZwl0UCszcceNJr3oimHFACJLF5jaK4u7NRQIgVmfHGy6sETQ3TZ/PzAaN\n"
                + "C847JLxGG4TPOfjiqyv564A=\n"
                + "-----END CERTIFICATE-----\n";
        long now2026 = 1797936000000L; // 2026-12-22 UTC
        long near2030 = 1924732800000L; // 2030-12-29 UTC (2 days before 2030-12-31)
        String stExpired = ClaudeChecklist.inspectKeyboxCerts(expiredPem, now2026);
        String stValid = ClaudeChecklist.inspectKeyboxCerts(validPem, now2026);
        String stExpiring = ClaudeChecklist.inspectKeyboxCerts(validPem, near2030);
        String stAospSw = ClaudeChecklist.inspectKeyboxCerts(aospSwPem, now2026);
        java.util.Map<String, String> kbExpMap = new java.util.LinkedHashMap<String, String>(ksReadyData);
        kbExpMap.put("keystore_module", "module=teesim keybox=present claude=gen gms=gen teesim_cfg=present kb_state=" + stExpired);
        java.util.Map<String, String> kbSwMap = new java.util.LinkedHashMap<String, String>(ksReadyData);
        kbSwMap.put("keystore_module", "module=teesim keybox=present claude=gen gms=gen teesim_cfg=present kb_state=" + stAospSw);
        java.util.Map<String, String> kbOkMap = new java.util.LinkedHashMap<String, String>(ksReadyData);
        kbOkMap.put("keystore_module", "module=teesim keybox=present claude=gen gms=gen teesim_cfg=present kb_state=" + stValid);
        CheckItem ciExp = null, ciSw = null, ciOk = null;
        for (CheckItem ci : ClaudeChecklist.build(kbExpMap, Collections.<String, String>emptyMap(), snapAtt, "Asia/Tokyo", "", false).items()) {
            if ("integrity.keystore_module".equals(ci.id())) ciExp = ci;
        }
        for (CheckItem ci : ClaudeChecklist.build(kbSwMap, Collections.<String, String>emptyMap(), snapAtt, "Asia/Tokyo", "", false).items()) {
            if ("integrity.keystore_module".equals(ci.id())) ciSw = ci;
        }
        for (CheckItem ci : ClaudeChecklist.build(kbOkMap, Collections.<String, String>emptyMap(), snapAtt, "Asia/Tokyo", "", false).items()) {
            if ("integrity.keystore_module".equals(ci.id())) ciOk = ci;
        }
        check("ClaudeChecklist offline keybox.xml X.509 expiry/AOSP-root audit catches expired/AOSP certs and clears on valid renewal",
                "expired(2024-12-31)".equals(stExpired)
                        && "valid(2030-12-31)".equals(stValid)
                        && "expiring(2030-12-31)".equals(stExpiring)
                        && "aosp-sw".equals(stAospSw)
                        && ciExp != null && ciExp.value().contains("[keybox-expired]") && "keybox_cert_expired".equals(ciExp.note())
                        && ciSw != null && ciSw.value().contains("[keybox-aosp-sw]") && "keybox_aosp_software_root".equals(ciSw.note())
                        && ciOk != null && !ciOk.value().contains("[keybox-") && !ciOk.value().contains("[tier2-mismatch-risk]"));

        // KeyboxValidator offline import pre-flight + DiagnosticClassifier severity checks
        String xmlWrapHead = "<?xml version=\"1.0\"?>\n<AndroidAttestation><NumberOfKeyboxes>1</NumberOfKeyboxes>"
                + "<Keybox DeviceID=\"mock\"><Key algorithm=\"ecdsa\"><PrivateKey format=\"pem\">MOCK_PRIV</PrivateKey>"
                + "<CertificateChain><NumberOfCertificates>1</NumberOfCertificates><Certificate format=\"pem\">\n";
        String xmlWrapTail = "</Certificate></CertificateChain></Key></Keybox></AndroidAttestation>\n";
        KeyboxValidator.Result vrOk = KeyboxValidator.validate(xmlWrapHead + validPem + xmlWrapTail, now2026);
        KeyboxValidator.Result vrExpiring = KeyboxValidator.validate(xmlWrapHead + validPem + xmlWrapTail, near2030);
        KeyboxValidator.Result vrExpired = KeyboxValidator.validate(xmlWrapHead + expiredPem + xmlWrapTail, now2026);
        KeyboxValidator.Result vrAosp = KeyboxValidator.validate(xmlWrapHead + aospSwPem + xmlWrapTail, now2026);
        KeyboxValidator.Result vrBadXml = KeyboxValidator.validate("<foo>not a keybox</foo>", now2026);
        KeyboxValidator.Result vrEmpty = KeyboxValidator.validate("   ", now2026);
        String indentedValidPem = "                    "
                + validPem.replace("\n", "\n                    ");
        KeyboxValidator.Result vrIndented = KeyboxValidator.validate(
                xmlWrapHead + indentedValidPem + xmlWrapTail, now2026);
        check("KeyboxValidator offline import accepts valid/expiring/indented hardware keybox and blocks expired/AOSP/malformed files",
                KeyboxValidator.CODE_OK.equals(vrOk.code()) && vrOk.importAllowed()
                        && KeyboxValidator.CODE_OK.equals(vrIndented.code()) && vrIndented.importAllowed()
                        && "2030-12-31".equals(vrIndented.expiryDate())
                        && "2030-12-31".equals(vrOk.expiryDate()) && vrOk.certCount() == 1
                        && KeyboxValidator.CODE_EXPIRING_SOON.equals(vrExpiring.code()) && vrExpiring.importAllowed()
                        && KeyboxValidator.CODE_EXPIRED.equals(vrExpired.code()) && !vrExpired.importAllowed()
                        && "2024-12-31".equals(vrExpired.expiryDate())
                        && KeyboxValidator.CODE_AOSP_SW.equals(vrAosp.code()) && !vrAosp.importAllowed()
                        && KeyboxValidator.CODE_INVALID_XML.equals(vrBadXml.code()) && !vrBadXml.importAllowed()
                        && KeyboxValidator.CODE_EMPTY_OR_TOO_LARGE.equals(vrEmpty.code()) && !vrEmpty.importAllowed());

        check("KeyboxValidator diagnoses all 8 module states accurately",
                KeyboxValidator.DIAG_KEYBOX_EXPIRED.equals(KeyboxValidator.diagnoseModuleStatus(ciExp.value()))
                        && KeyboxValidator.DIAG_KEYBOX_AOSP_SW.equals(KeyboxValidator.diagnoseModuleStatus(ciSw.value()))
                        && KeyboxValidator.DIAG_READY.equals(KeyboxValidator.diagnoseModuleStatus(ciOk.value()))
                        && KeyboxValidator.DIAG_MODULE_MISSING.equals(KeyboxValidator.diagnoseModuleStatus("module=none keybox=missing"))
                        && KeyboxValidator.DIAG_KEYBOX_MISSING.equals(KeyboxValidator.diagnoseModuleStatus("module=teesim keybox=absent"))
                        && KeyboxValidator.DIAG_READY.equals(KeyboxValidator.diagnoseModuleStatus("module=tricky_store keybox=present claude=listed gms=listed kb_state=valid(2030-12-31)"))
                        && KeyboxValidator.DIAG_KEYBOX_EXPIRING.equals(KeyboxValidator.diagnoseModuleStatus("module=teesim keybox=present kb_state=expiring(2030-12-31) [keybox-expiring-soon]"))
                        && KeyboxValidator.DIAG_TIER2_MISMATCH.equals(KeyboxValidator.diagnoseModuleStatus("module=tricky_store keybox=present claude=none [tier2-mismatch-risk]"))
                        && "2030-12-31".equals(KeyboxValidator.extractExpiryDate(ciOk.value()))
                        && "teesim".equals(KeyboxValidator.extractField(ciOk.value(), "module")));

        java.util.Map<String, DiagnosticClassifier.DimensionGroup> diagExp = DiagnosticClassifier.classify(
                ClaudeChecklist.build(kbExpMap, Collections.<String, String>emptyMap(), snapAtt, "Asia/Tokyo", "", false));
        java.util.Map<String, DiagnosticClassifier.DimensionGroup> diagSw = DiagnosticClassifier.classify(
                ClaudeChecklist.build(kbSwMap, Collections.<String, String>emptyMap(), snapAtt, "Asia/Tokyo", "", false));
        java.util.Map<String, DiagnosticClassifier.DimensionGroup> diagOk = DiagnosticClassifier.classify(
                ClaudeChecklist.build(kbOkMap, Collections.<String, String>emptyMap(), snapAtt, "Asia/Tokyo", "", false));
        String stDiagExp = "", stDiagSw = "", stDiagOk = "";
        for (DiagnosticClassifier.Entry e : diagExp.get(DiagnosticClassifier.DIM_INTEGRITY).entries) {
            if ("integrity.keystore_module".equals(e.item.id())) stDiagExp = e.status;
        }
        for (DiagnosticClassifier.Entry e : diagSw.get(DiagnosticClassifier.DIM_INTEGRITY).entries) {
            if ("integrity.keystore_module".equals(e.item.id())) stDiagSw = e.status;
        }
        for (DiagnosticClassifier.Entry e : diagOk.get(DiagnosticClassifier.DIM_INTEGRITY).entries) {
            if ("integrity.keystore_module".equals(e.item.id())) stDiagOk = e.status;
        }
        check("DiagnosticClassifier escalates expired/AOSP keybox to ST_RISK and clears healthy keybox to ST_OK",
                DiagnosticClassifier.ST_RISK.equals(stDiagExp)
                        && DiagnosticClassifier.ST_RISK.equals(stDiagSw)
                        && DiagnosticClassifier.ST_OK.equals(stDiagOk));

        // Real hardware issuer_cap + native TEE passthrough (e.g. Samsung locked BL temp-root)
        String samNativeRaw = "module=tricky_store keybox=present claude=missing gms=listed "
                + "spoof_vars=absent teesim_cfg=absent rkp=none issuer_cap=samsung_knox "
                + "tee_broken=false vboot=green kb_state=aosp-sw";
        java.util.Map<String, String> samNativeData = new java.util.LinkedHashMap<String, String>(ksReadyData);
        samNativeData.put("payload_device_spoofed", "false");
        samNativeData.put("keystore_module", samNativeRaw);
        CheckItem ciSamNative = null;
        for (CheckItem ci : ClaudeChecklist.build(samNativeData, Collections.<String, String>emptyMap(),
                snapAtt, "Asia/Tokyo", "", false).items()) {
            if ("integrity.keystore_module".equals(ci.id())) ciSamNative = ci;
        }
        String stSamNative = "";
        for (DiagnosticClassifier.Entry e : DiagnosticClassifier.classify(
                ClaudeChecklist.build(samNativeData, Collections.<String, String>emptyMap(),
                        snapAtt, "Asia/Tokyo", "", false)).get(DiagnosticClassifier.DIM_INTEGRITY).entries) {
            if ("integrity.keystore_module".equals(e.item.id())) stSamNative = e.status;
        }
        String mi6Raw = "module=tricky_store keybox=present claude=listed gms=listed "
                + "issuer_cap=no_rkp_hal tee_broken=unknown vboot=orange kb_state=aosp-sw";
        String qcomRaw = "module=teesim keybox=absent claude=gen issuer_cap=qcom_rkp_candidate tee_broken=true vboot=orange";
        String mtkRaw = "module=teesim keybox=absent claude=gen issuer_cap=mtk_rkp_candidate tee_broken=false vboot=orange";
        String otherRaw = "module=teesim keybox=absent claude=gen issuer_cap=other_rkp_hal tee_broken=false vboot=orange";
        check("KeyboxValidator & ClaudeChecklist separate native intact TEE passthrough from active keybox and probe issuer_cap",
                ciSamNative != null && ciSamNative.value().contains("[native-tee-direct]")
                        && DiagnosticClassifier.ST_OK.equals(stSamNative)
                        && KeyboxValidator.DIAG_NATIVE_TEE_DIRECT.equals(KeyboxValidator.diagnoseModuleStatus(samNativeRaw, false))
                        && KeyboxValidator.DIAG_KEYBOX_AOSP_SW.equals(KeyboxValidator.diagnoseModuleStatus(samNativeRaw, true))
                        && KeyboxValidator.ISSUER_SAMSUNG_KNOX.equals(KeyboxValidator.issuerCapability(samNativeRaw))
                        && KeyboxValidator.DIAG_KEYBOX_AOSP_SW.equals(KeyboxValidator.diagnoseModuleStatus(mi6Raw, false))
                        && KeyboxValidator.ISSUER_NO_RKP_HAL.equals(KeyboxValidator.issuerCapability(mi6Raw))
                        && KeyboxValidator.ISSUER_QCOM_CANDIDATE.equals(KeyboxValidator.issuerCapability(qcomRaw))
                        && KeyboxValidator.ISSUER_MTK_CANDIDATE.equals(KeyboxValidator.issuerCapability(mtkRaw))
                        && KeyboxValidator.ISSUER_OTHER_RKP.equals(KeyboxValidator.issuerCapability(otherRaw)));

        // Live daemon liveness check: dead daemon with stale module dir must report DAEMON_STOPPED when spoofing/targeting
        String deadDaemonRaw = "module=tricky_store_dir daemon=dead keybox=present claude=missing gms=listed "
                + "issuer_cap=samsung_knox tee_broken=false vboot=green kb_state=aosp-sw";
        java.util.Map<String, String> deadSpoofData = new java.util.LinkedHashMap<String, String>(ksReadyData);
        deadSpoofData.put("payload_device_spoofed", "true");
        deadSpoofData.put("keystore_module", deadDaemonRaw);
        CheckItem ciDeadSpoof = null;
        for (CheckItem ci : ClaudeChecklist.build(deadSpoofData, Collections.<String, String>emptyMap(),
                snapAtt, "Asia/Tokyo", "", false).items()) {
            if ("integrity.keystore_module".equals(ci.id())) ciDeadSpoof = ci;
        }
        String stDeadSpoof = "";
        for (DiagnosticClassifier.Entry e : DiagnosticClassifier.classify(
                ClaudeChecklist.build(deadSpoofData, Collections.<String, String>emptyMap(),
                        snapAtt, "Asia/Tokyo", "", false)).get(DiagnosticClassifier.DIM_INTEGRITY).entries) {
            if ("integrity.keystore_module".equals(e.item.id())) stDeadSpoof = e.status;
        }
        PersonaSynth.ModelSpoofCoherence cohDead = PersonaSynth.evaluateModelSpoofCoherence(
                "samsung", "SM-S938B", "SM8750", 35, "samsung", "SM-S928U", "SM8650", "15",
                KeyboxValidator.DIAG_DAEMON_STOPPED);
        check("Attestation daemon liveness detects DAEMON_STOPPED on spoofed/targeted dead daemon while preserving native-tee-direct",
                KeyboxValidator.DIAG_NATIVE_TEE_DIRECT.equals(KeyboxValidator.diagnoseModuleStatus(deadDaemonRaw, false))
                        && KeyboxValidator.DIAG_DAEMON_STOPPED.equals(KeyboxValidator.diagnoseModuleStatus(deadDaemonRaw, true))
                        && ciDeadSpoof != null && ciDeadSpoof.value().contains("[daemon-stopped]")
                        && DiagnosticClassifier.ST_WARN.equals(stDeadSpoof)
                        && cohDead.keyboxDowngrade);

        // Companion visibility exemption (ALLOWLIST must keep Claude <-> Duet visible, hide ChatGPT)
        check("AppVisibilityPolicy keeps companion Claude <-> Duet mutually visible in ALLOWLIST mode",
                AppVisibilityPolicy.isEssentialPackage("com.anthropic.claude", "com.anthropic.aibo")
                        && AppVisibilityPolicy.isEssentialPackage("com.anthropic.aibo", "com.anthropic.claude")
                        && !AppVisibilityPolicy.isEssentialPackage("com.openai.chatgpt", "com.anthropic.aibo")
                        && !AppVisibilityPolicy.isHidden(
                                AppVisibilityPolicy.MODE_ALLOWLIST,
                                Collections.<String>emptySet(), Collections.<String>emptySet(),
                                false, "com.anthropic.claude", false, "com.anthropic.aibo")
                        && !AppVisibilityPolicy.isHidden(
                                AppVisibilityPolicy.MODE_ALLOWLIST,
                                Collections.<String>emptySet(), Collections.<String>emptySet(),
                                false, "com.anthropic.aibo", false, "com.anthropic.claude")
                        && AppVisibilityPolicy.isHidden(
                                AppVisibilityPolicy.MODE_ALLOWLIST,
                                Collections.<String>emptySet(), Collections.<String>emptySet(),
                                false, "com.openai.chatgpt", false, "com.anthropic.aibo"));

        // v1.0.32 Diagnostic parity: Claude trusted_cookie/active_shields/companion_duet + ChatGPT 5 items
        java.util.Map<String, String> v32DiagData = new java.util.LinkedHashMap<String, String>();
        v32DiagData.put("trusted_cookie", "4");
        v32DiagData.put("target_active_shields", "udp-grease=shield loopback=shield tcp-rtt=aligned cmd=neutralized browser=chrome");
        v32DiagData.put("companion_duet", "v=1.261218.17 cfg=synced pb=0 proc=stopped");
        v32DiagData.put("target_widevine", "synth:L1/HDCP6 (12345678)");
        v32DiagData.put("target_wifi_caps", "wapi=off caps=aligned(14)");
        v32DiagData.put("target_ime_usb", "ime=overseas-allowlist usb=hidden");
        v32DiagData.put("target_hw_ext", "model=Pixel 9 Pro bl/sku/radio/vk/cpu/soc/uname=aligned sim=synthetic");
        RiskModel claudeV32Model = ClaudeChecklist.build(v32DiagData, Collections.<String, String>emptyMap(),
                snapAtt, "Asia/Tokyo", "", false);
        java.util.Map<String, DiagnosticClassifier.DimensionGroup> claudeDims =
                DiagnosticClassifier.classify(claudeV32Model);
        boolean hasTrustedCookieDim = false;
        for (DiagnosticClassifier.Entry e : claudeDims.get(DiagnosticClassifier.DIM_ACCOUNT).entries) {
            if ("transport.trusted_cookie".equals(e.item.id()) && "present".equals(e.item.value())) {
                hasTrustedCookieDim = true;
            }
        }
        boolean hasActiveShieldsDim = false;
        for (DiagnosticClassifier.Entry e : claudeDims.get(DiagnosticClassifier.DIM_STEALTH).entries) {
            if ("target.active_shields".equals(e.item.id()) && e.item.value().contains("udp-grease=shield")) {
                hasActiveShieldsDim = true;
            }
        }
        boolean hasCompDuetDim = false;
        for (DiagnosticClassifier.Entry e : claudeDims.get(DiagnosticClassifier.DIM_PERMS).entries) {
            if ("target.companion_duet".equals(e.item.id()) && e.item.value().contains("cfg=synced")) {
                hasCompDuetDim = true;
            }
        }
        RiskModel chatgptV32Model = ChatGptChecklist.build(v32DiagData, Collections.<String, String>emptyMap(),
                snapAtt, "Asia/Tokyo", "", 1798010000L, false);
        check("ClaudeChecklist & ChatGptChecklist surface v1.0.32 trusted_cookie, active_shields, companion_duet, and hw parity",
                hasTrustedCookieDim && hasActiveShieldsDim && hasCompDuetDim
                        && chatgptV32Model.item("target.widevine") != null
                        && chatgptV32Model.item("target.wifi_caps") != null
                        && chatgptV32Model.item("target.ime_usb") != null
                        && chatgptV32Model.item("target.hw_ext") != null
                        && chatgptV32Model.item("target.active_shields") != null);

        // B1-B4 Backup & Restore White-Box + Black-Box (EP/BVA/DT/NEG/OA)
        String duetBkCmd = TargetVersionPolicy.buildFullBackupCommand(
                "com.anthropic.aibo", "/data/local/tmp/claudewilson/apks/duet/26121817_1");
        String duetResFull = TargetVersionPolicy.buildFullRestoreCommand(
                "com.anthropic.aibo", "/data/local/tmp/claudewilson/apks/duet/26121817_1", 26121817L, true);
        String duetResClean = TargetVersionPolicy.buildFullRestoreCommand(
                "com.anthropic.aibo", "/data/local/tmp/claudewilson/apks/duet/26121817_1", 26121817L, false);
        int preCheckPos = duetResFull.indexOf("CW_ERR|corrupt_data_ce");
        int wipePos = duetResFull.indexOf("find \"$CE\" -mindepth 1");
        check("BK-EP-01 & BK-NEG-01: backup skips empty CE tar and verifies tar -tzf; restore pre-validates archive before wiping CE",
                duetBkCmd.contains("CE_FILES=$(")
                        && duetBkCmd.contains("CW_ERR|corrupt_backup_ce")
                        && duetBkCmd.contains("tar -tzf")
                        && preCheckPos > 0 && wipePos > preCheckPos
                        && duetResFull.contains("CW_ERR|extract_data_ce"));
        check("RSI-RESTORE-TAR-NS-01: backup & restore use nsenter/plain tar helpers (never toybox tar -C /proc/1/root), rollback CE on failure, and preserve SELinux MLS context",
                duetBkCmd.contains("nsenter -t 1 -m -- tar -czpf")
                        && duetBkCmd.contains("cw_tar_c ")
                        && duetResFull.contains("nsenter -t 1 -m -- tar -xzpf")
                        && duetResFull.contains("cw_tar_x ")
                        && !duetResFull.contains("tar -xzpf '/data/local/tmp/claudewilson/apks/duet/26121817_1'/data_ce.tar.gz -C \"$CE\"")
                        && !duetResFull.contains("tar -xzf '/data/local/tmp/claudewilson/apks/duet/26121817_1'/data_de.tar.gz -C \"$DE\"")
                        && duetResFull.contains("PREV=\"$CE/.cw_prev_$$\"")
                        && duetResFull.contains("find \"$PREV\" -mindepth 1 -maxdepth 1 -exec mv {} \"$CE/\"")
                        && duetResFull.contains("CE_CTX=$(stat -c %C \"$CE\"")
                        && duetResFull.contains("chcon -hR \"$CE_CTX\""));
        String emptyProbeCmd = TargetVersionPolicy.buildHasBackupableDataCommand("com.anthropic.claude");
        check("RSI-BACKUP-EMPTY-GUARD-01: empty-data pre-check excludes cache/code_cache/lib and counts non-dir user files",
                emptyProbeCmd.contains("/data/user/0/com.anthropic.claude")
                        && emptyProbeCmd.contains("! -path \"$CE/cache\"")
                        && emptyProbeCmd.contains("! -path \"$CE/code_cache\"")
                        && emptyProbeCmd.contains("! -path \"$CE/lib\"")
                        && emptyProbeCmd.contains("! -type d"));
        check("BK-DT-01 & BK-OA-01: restore branches cleanly across same_ver_data / downgrade / clean and isolates target dirs",
                duetResFull.contains("MODE='same_ver_data'")
                        && duetResFull.contains("MODE='downgrade_reinstall'")
                        && duetResClean.contains("MODE='clean'")
                        && !duetResClean.contains("data_ce.tar.gz")
                        && !TargetVersionPolicy.targetApksDir("duet").equals(TargetVersionPolicy.targetApksDir("claude"))
                        && !TargetVersionPolicy.targetApksDir("duet").equals(TargetVersionPolicy.targetApksDir("chatgpt")));
        TargetVersionPolicy.SnapshotMeta sDuet = new TargetVersionPolicy.SnapshotMeta(
                "26121817_1000", "duet", "com.anthropic.aibo", 26121817L, "1.261218.17",
                4, 60_000_000L, 0L, false, 1000L, "abc");
        check("BK-BVA-01: APK-only snapshot reports hasData=false and recent dedup window matches within 15s",
                sDuet.isValid() && !sDuet.hasData
                        && TargetVersionPolicy.findRecentSnapshot(
                                Collections.singletonList(sDuet), 26121817L, 5000L, 15_000L) != null
                        && TargetVersionPolicy.findRecentSnapshot(
                                Collections.singletonList(sDuet), 26121817L, 20_000L, 15_000L) == null);
        TargetVersionPolicy.SnapshotMeta sOld = new TargetVersionPolicy.SnapshotMeta(
                "26121819_1000", "claude", "com.anthropic.claude", 26121819L, "1.261218.19",
                5, 80_000_000L, 1_000_000L, true, 1000L, "sha1");
        TargetVersionPolicy.SnapshotMeta sNew = new TargetVersionPolicy.SnapshotMeta(
                "26121819_2000", "claude", "com.anthropic.claude", 26121819L, "1.261218.19",
                5, 80_000_000L, 2_000_000L, true, 2000L, "sha2");
        TargetVersionPolicy.SnapshotMeta sPrev = new TargetVersionPolicy.SnapshotMeta(
                "26121019_500", "claude", "com.anthropic.claude", 26121019L, "1.261210.19",
                5, 80_000_000L, 1_000_000L, true, 500L, "sha0");
        java.util.List<TargetVersionPolicy.SnapshotMeta> badgeList =
                java.util.Arrays.asList(sNew, sOld, sPrev);
        // 1. User restores EARLIER snapshot sOld -> ONLY sOld gets BADGE_CURRENT, newer sNew gets BADGE_SAME_VERSION
        TargetVersionPolicy.ActiveSnapshotState actOld = TargetVersionPolicy.parseActiveSnapshot(
                TargetVersionPolicy.formatActiveSnapshot(sOld.snapshotId, 26121819L, 99999L, true));
        String resolvedOld = TargetVersionPolicy.resolveActiveSnapshotId(actOld, badgeList, 26121819L, 99999L);
        // 2. External reinstall changes lastUpdateTime -> neither sOld nor sNew falsely claims BADGE_CURRENT
        String resolvedStaleLut = TargetVersionPolicy.resolveActiveSnapshotId(actOld, badgeList, 26121819L, 88888L);
        // 3. External upgrade changes versionCode -> invalidated
        String resolvedStaleVer = TargetVersionPolicy.resolveActiveSnapshotId(actOld, badgeList, 26122519L, 99999L);
        // 4. DataClean / cleared marker -> neither claims BADGE_CURRENT
        String resolvedCleared = TargetVersionPolicy.resolveActiveSnapshotId(
                TargetVersionPolicy.ActiveSnapshotState.none(), badgeList, 26121819L, 99999L);
        check("BK-BADGE-01: Current badge dynamically follows actual restored/backed-up runtime snapshot (even older ones) and invalidates on drift/wipe",
                "26121819_1000".equals(resolvedOld)
                        && TargetVersionPolicy.snapshotBadge(sOld, resolvedOld, 26121819L, 26121019L) == TargetVersionPolicy.BADGE_CURRENT
                        && TargetVersionPolicy.snapshotBadge(sNew, resolvedOld, 26121819L, 26121019L) == TargetVersionPolicy.BADGE_SAME_VERSION
                        && TargetVersionPolicy.snapshotBadge(sPrev, resolvedOld, 26121819L, 26121019L) == TargetVersionPolicy.BADGE_AUDITED
                        && resolvedStaleLut.isEmpty()
                        && resolvedStaleVer.isEmpty()
                        && resolvedCleared.isEmpty()
                        && TargetVersionPolicy.snapshotBadge(sNew, resolvedCleared, 26121819L, 26121019L) == TargetVersionPolicy.BADGE_SAME_VERSION
                        && TargetVersionPolicy.snapshotBadge(sOld, resolvedCleared, 26121819L, 26121019L) == TargetVersionPolicy.BADGE_SAME_VERSION);

        // ---- v1.0.32 Staging 3D Closed-Loop & Ring Buffer (Forward + Reverse + Stress) ----
        // 1. StagingDeltaState fixes: ChatGPT global_device_uuid, no_backup/PersistedInstallation,
        //    RevenueCat, Block Store, resp caches, Claude exit_census, rum-switch, Duet companion prefs.
        String pStatNew =
                "/data/data/com.openai.chatgpt/files/datastore/global_device_uuid.json|100:64\n"
                + "/data/data/com.openai.chatgpt/files/datastore/global_app_settings.json|101:256\n"
                + "/data/data/com.openai.chatgpt/no_backup/PersistedInstallation.abc.json|102:567\n"
                + "/data/data/com.openai.chatgpt/shared_prefs/com_revenuecat_purchases_preferences.xml|103:512\n"
                + "/data/data/com.openai.chatgpt/no_backup/last_logged_out_auth_block_store_attempt_v1|104:0\n"
                + "/data/data/com.openai.chatgpt/files/sessions/u/p/u_models_response.json|105:2048\n"
                + "/data/data/com.openai.chatgpt/cache/datadog-x/logs-v2/1798032748526|106:4096\n"
                + "/data/data/com.openai.chatgpt/cache/datadog-x/datastore_v0/rum/anonymous_id_key|107:36\n";
        Map<String, String> cgMap = StagingDeltaState.parsePathStatManifest(pStatNew, "chatgpt");
        check("STG-FIX-01: ChatGPT stat manifest maps global_device_uuid, no_backup FID, RevenueCat, BlockStore, resp cache, Datadog",
                "100:64".equals(cgMap.get("device_uuid"))
                        && "101:256".equals(cgMap.get("app_settings"))
                        && "102:567".equals(cgMap.get("firebase_fid"))
                        && "103:512".equals(cgMap.get("revenuecat_prefs"))
                        && "104:0".equals(cgMap.get("block_store_attempt"))
                        && "105:2048".equals(cgMap.get("chatgpt_resp_cache"))
                        && "106:4096".equals(cgMap.get("datadog_rum"))
                        && "107:36".equals(cgMap.get("datadog_anonymous"))
                        && StagingDeltaState.diagnosticArchiveChanged(Collections.singleton("revenuecat_prefs"))
                        && StagingDeltaState.diagnosticArchiveChanged(Collections.singleton("block_store_attempt")));

        String pStatClaude =
                "/data/data/com.anthropic.claude/files/datastores/process_exit_census.preferences_pb|201:48\n"
                + "/data/data/com.anthropic.claude/no_backup/rum-switch/off_26121819_0_off_0_0_|202:0\n"
                + "/data/data/com.anthropic.aibo/shared_prefs/device_id_prefs.xml|203:180\n";
        Map<String, String> clMap = StagingDeltaState.parsePathStatManifest(pStatClaude, "claude");
        check("STG-FIX-02: Claude stat manifest maps exit_census, rum_switch, and companion Duet shared_prefs",
                "201:48".equals(clMap.get("process_exit_census"))
                        && "202:0".equals(clMap.get("rum_switch"))
                        && "203:180".equals(clMap.get("companion_duet"))
                        && StagingDeltaState.diagnosticArchiveChanged(Collections.singleton("process_exit_census"))
                        && StagingDeltaState.diagnosticArchiveChanged(Collections.singleton("rum_switch"))
                        && StagingDeltaState.diagnosticArchiveChanged(Collections.singleton("companion_duet")));

        // 2. DiagnosticArchiveParser & Checklist 3D closed-loop verification
        Map<String, String> stgRaw = new LinkedHashMap<String, String>();
        stgRaw.put("revenuecat_prefs", "<string name=\"storefrontCacheKey\">US</string>");
        stgRaw.put("block_store_attempt", "1798000000:0");
        stgRaw.put("process_exit_census", "1798000100:48\nreported_through_epoch_ms");
        stgRaw.put("rum_switch", "off_26121819_0_off_0_0_");
        stgRaw.put("companion_duet", "v=1.261218.17 cfg=synced did=a1b2c3d4 ck=1 pb=0 proc=stopped");
        DiagnosticArchiveParser.Bundle stgBundle = DiagnosticArchiveParser.parse("chatgpt", stgRaw, 1798010000000L);
        Map<String, String> stgSigs = new LinkedHashMap<String, String>();
        for (DiagnosticArchiveParser.DimSignal s : stgBundle.dimSignals) {
            stgSigs.put(s.signalKey, s.signalValue);
        }
        StringBuilder stgMd = new StringBuilder();
        DiagnosticArchiveParser.appendMarkdown(stgMd, stgBundle.httpEvents, stgBundle.dimSignals);
        check("STG-3D-01: DiagnosticArchiveParser parses all 5 new staging signals into DimSignal + Markdown",
                "US".equals(stgSigs.get("revenuecat_storefront"))
                        && stgSigs.containsKey("block_store_attempt")
                        && "reported (48B)".equals(stgSigs.get("process_exit_census"))
                        && "off_26121819_0_off_0_0_".equals(stgSigs.get("datadog_rum_switch"))
                        && stgSigs.get("companion_duet_state").contains("did=a1b2c3d4")
                        && stgMd.toString().contains("revenuecat_storefront")
                        && stgMd.toString().contains("process_exit_census"),
                "sigs=" + stgSigs);

        // DiagnosticClassifier flags restricted RevenueCat storefront (CN) as WARN while US is OK
        Map<String, String> rcDataCn = new LinkedHashMap<String, String>();
        rcDataCn.put("revenuecat_storefront", "CN");
        rcDataCn.put("block_store_attempt", "attempted");
        RiskModel rcModelCn = ChatGptChecklist.build(rcDataCn, Collections.<String, String>emptyMap(),
                snapAtt, "America/Los_Angeles", "US", 1798010000L, false);
        Map<String, DiagnosticClassifier.DimensionGroup> rcClsCn = DiagnosticClassifier.classify(rcModelCn);
        String rcStCn = "";
        for (DiagnosticClassifier.Entry e : rcClsCn.get(DiagnosticClassifier.DIM_IDENTITY).entries) {
            if ("sdk.revenuecat.storefront".equals(e.item.id())) rcStCn = e.status;
        }
        Map<String, String> rcDataUs = Collections.singletonMap("revenuecat_storefront", "US");
        RiskModel rcModelUs = ChatGptChecklist.build(rcDataUs, Collections.<String, String>emptyMap(),
                snapAtt, "America/Los_Angeles", "US", 1798010000L, false);
        String rcStUs = "";
        for (DiagnosticClassifier.Entry e : DiagnosticClassifier.classify(rcModelUs)
                .get(DiagnosticClassifier.DIM_IDENTITY).entries) {
            if ("sdk.revenuecat.storefront".equals(e.item.id())) rcStUs = e.status;
        }
        check("STG-3D-02: DiagnosticClassifier warns on restricted RevenueCat storefront (CN) and passes US",
                DiagnosticClassifier.ST_WARN.equals(rcStCn) && DiagnosticClassifier.ST_OK.equals(rcStUs),
                "cn=" + rcStCn + " us=" + rcStUs);

        // Play Integrity token/verdict dynamically resolves to ST_OK under native-tee-direct or T2 ready,
        // and ST_RISK under expired/public test keybox (no longer static dead boundary).
        Map<String, String> piNativeData = Collections.singletonMap("keystore_module",
                "module=tricky_store keybox=present claude=missing kb_state=aosp-sw [native-tee-direct]");
        RiskModel piNativeClaude = ClaudeChecklist.build(piNativeData, Collections.<String, String>emptyMap(),
                snapAtt, "Australia/Melbourne", "AU", false);
        RiskModel piNativeGpt = ChatGptChecklist.build(piNativeData, Collections.<String, String>emptyMap(),
                snapAtt, "America/Los_Angeles", "US", 1798010000L, false);
        Map<String, String> piT2OkData = Collections.singletonMap("keystore_module",
                "module=tricky_store keybox=present claude=gen kb_state=valid");
        RiskModel piT2OkClaude = ClaudeChecklist.build(piT2OkData, Collections.<String, String>emptyMap(),
                snapAtt, "Asia/Seoul", "KR", false);
        Map<String, String> piT2BadData = Collections.singletonMap("keystore_module",
                "module=tricky_store keybox=present claude=gen kb_state=aosp-sw");
        RiskModel piT2BadClaude = ClaudeChecklist.build(piT2BadData, Collections.<String, String>emptyMap(),
                snapAtt, "Asia/Seoul", "KR", false);
        check("PI-T2-01: Play Integrity token & verdict resolve to ST_OK under native-tee-direct/T2-ready and ST_RISK under aosp-sw",
                DiagnosticClassifier.ST_OK.equals(diagStatus(DiagnosticClassifier.classify(piNativeClaude),
                        DiagnosticClassifier.DIM_INTEGRITY, "integrity.play_token"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(DiagnosticClassifier.classify(piNativeGpt),
                        DiagnosticClassifier.DIM_INTEGRITY, "integrity.verdict"))
                        && DiagnosticClassifier.ST_OK.equals(diagStatus(DiagnosticClassifier.classify(piT2OkClaude),
                        DiagnosticClassifier.DIM_INTEGRITY, "integrity.play_token"))
                        && DiagnosticClassifier.ST_RISK.equals(diagStatus(DiagnosticClassifier.classify(piT2BadClaude),
                        DiagnosticClassifier.DIM_INTEGRITY, "integrity.play_token")));

        // 3. Ring Buffer & Spool Forward + Reverse + Stress Tests
        // 3a. Forward: spool append + ring rotation at MAX_SPOOL_BYTES preserves newline boundaries & newest frames
        byte[] spoolBuf = new byte[0];
        int capTest = 4096;
        int keepTest = 1024;
        for (int i = 0; i < 120; i++) {
            String ln = TelemetryRingCodec.encodeLine("claude", 1798000000000L + i, "Firelog",
                    Collections.singletonMap("country", "AU_" + i), null) + "\n";
            spoolBuf = TelemetryRingCodec.compactSpoolTail(spoolBuf,
                    ln.getBytes(java.nio.charset.StandardCharsets.UTF_8), capTest, keepTest);
            if (spoolBuf.length > capTest) {
                check("RING-FWD-01: Spool compact never exceeds cap", false, "len=" + spoolBuf.length);
                break;
            }
        }
        String spoolText = new String(spoolBuf, java.nio.charset.StandardCharsets.UTF_8);
        List<TelemetryRingCodec.Record> spoolRecs = TelemetryRingCodec.decodeBatch(spoolText);
        boolean startsClean = spoolText.startsWith(TelemetryRingCodec.MAGIC);
        String newestCountry = spoolRecs.isEmpty() ? "" : spoolRecs.get(spoolRecs.size() - 1).fields.get("country");
        check("RING-FWD-01: Spool ring compaction bounds <=cap, snaps to clean CWTM1 line boundary, keeps newest frame",
                spoolBuf.length <= capTest && startsClean && "AU_119".equals(newestCountry) && spoolRecs.size() >= 10,
                "len=" + spoolBuf.length + " recs=" + spoolRecs.size() + " newest=" + newestCountry);

        // 3b. Reverse: partial line mid-stream, truncated spool reset, oversized no-newline line, stale future seq, tiny maxBytes
        String partialBody = TelemetryRingCodec.encodeLine("duet", 1798000001000L, "Firelog",
                Collections.singletonMap("locale", "en-AU"), null) + "\nCWTM1|duet|1798000002000|Firelog|cou";
        int partialBytes = partialBody.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        TelemetryRingCodec.SpoolSlice slPartial = TelemetryRingCodec.consumeSpoolSlice(
                partialBody, 0L, partialBytes + 50L);
        int completeLineBytes = (partialBody.substring(0, partialBody.indexOf('\n') + 1))
                .getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        TelemetryRingCodec.SpoolSlice slRotated = TelemetryRingCodec.consumeSpoolSlice("", 400000L, 128000L);
        StringBuilder hugeGarbage = new StringBuilder(60000);
        for (int i = 0; i < 60000; i++) hugeGarbage.append('X');
        TelemetryRingCodec.SpoolSlice slOversized = TelemetryRingCodec.consumeSpoolSlice(
                hugeGarbage.toString(), 0L, 120000L);
        byte[] singleOversizedAppend = TelemetryRingCodec.compactSpoolTail(
                new byte[0], hugeGarbage.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8), 4096, 1024);
        TelemetryRingCodec.RingBuffer revRing = new TelemetryRingCodec.RingBuffer(16);
        revRing.offerBatch(null);
        revRing.offerBatch(new byte[0]);
        revRing.offerBatch("CORRUPT_FRAME_NO_MAGIC".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        revRing.offerBatch(TelemetryRingCodec.encodeProbe("chatgpt"));
        String validL = TelemetryRingCodec.encodeLine("chatgpt", 1798000003000L, "Statsig",
                Collections.singletonMap("locale", "ko-KR"), null);
        revRing.offerBatch(TelemetryRingCodec.encodeBatchFrame(Collections.singletonList(validL)));
        TelemetryRingCodec.DrainBatch futureCursor = revRing.drainSince(999999L, 4096);
        TelemetryRingCodec.DrainBatch tinyCap = revRing.drainSince(-5L, 10);
        check("RING-REV-01: Reverse handling for partial line, rotated spool reset, oversized no-newline line, corrupt frames, and stale future cursor",
                slPartial.records.size() == 1 && slPartial.nextOffset == completeLineBytes && !slPartial.cursorReset
                        && slRotated.cursorReset && slRotated.nextOffset == 0L
                        && slOversized.records.isEmpty() && slOversized.nextOffset == 60000L
                        && singleOversizedAppend.length == 0
                        && revRing.size() == 1
                        && futureCursor.recordCount == 0 && futureCursor.nextSeq == 1L
                        && tinyCap.recordCount == 1 && tinyCap.nextSeq == 1L,
                "pOff=" + slPartial.nextOffset + "/" + completeLineBytes
                        + " rot=" + slRotated.cursorReset + " ovOff=" + slOversized.nextOffset
                        + " fut=" + futureCursor.nextSeq + " tiny=" + tinyCap.recordCount);

        // Regression for real-device bug: RootShell trailing-'\n' strip on 1-line & EOF auto-compact chunk
        String stripped1Line = TelemetryRingCodec.encodeLine("duet", 1798099999000L, "Firelog",
                Collections.singletonMap("model", "EOF_STRIP_1"), null);
        long strippedSize = stripped1Line.getBytes(java.nio.charset.StandardCharsets.UTF_8).length + 1L;
        TelemetryRingCodec.SpoolSlice slStripped1 = TelemetryRingCodec.consumeSpoolSlice(
                stripped1Line, 0L, strippedSize);
        String strippedMulti = stripped1Line + "\n" + stripped1Line;
        long compactFileSize = 420000L;
        long compactReq = compactFileSize - (strippedMulti.getBytes(java.nio.charset.StandardCharsets.UTF_8).length + 1L);
        TelemetryRingCodec.SpoolSlice slStrippedCompact = TelemetryRingCodec.consumeSpoolSlice(
                strippedMulti, compactReq, compactFileSize);
        check("RING-REV-02: Trailing-newline stripped at EOF still decodes 1-line & triggers >=384KB auto-compact",
                slStripped1.records.size() == 1 && slStripped1.nextOffset == strippedSize
                        && slStrippedCompact.records.size() == 2
                        && slStrippedCompact.nextOffset == compactFileSize
                        && slStrippedCompact.shouldCompact,
                "s1=" + slStripped1.records.size() + "/" + slStripped1.nextOffset + "vs" + strippedSize
                        + " sc=" + slStrippedCompact.records.size() + "/" + slStrippedCompact.shouldCompact);

        // 3c. Stress: 50,000 frames into RingBuffer(256) + 2MB continuous spool stream across all 3 targets
        TelemetryRingCodec.RingBuffer stressRing = new TelemetryRingCodec.RingBuffer(256);
        String[] targets3 = {"claude", "duet", "chatgpt"};
        int totalStressFrames = 50000;
        for (int b = 0; b < totalStressFrames; b += 50) {
            List<String> lines = new ArrayList<String>(50);
            for (int j = 0; j < 50; j++) {
                int seqNum = b + j;
                lines.add(TelemetryRingCodec.encodeLine(targets3[seqNum % 3],
                        1798000000000L + seqNum, "Firelog",
                        Collections.singletonMap("mcc_mnc", "50501_" + seqNum), null));
            }
            stressRing.offerBatch(TelemetryRingCodec.encodeBatchFrame(lines));
        }
        TelemetryRingCodec.DrainBatch stressDrain = stressRing.drainSince(0L, 1024 * 1024);
        List<TelemetryRingCodec.Record> stressRecs = TelemetryRingCodec.decodeBatch(stressDrain.payload);
        String firstKept = stressRecs.isEmpty() ? "" : stressRecs.get(0).fields.get("mcc_mnc");
        String lastKept = stressRecs.isEmpty() ? "" : stressRecs.get(stressRecs.size() - 1).fields.get("mcc_mnc");
        byte[] stressSpool = new byte[0];
        int maxObservedSpool = 0;
        long totalStreamedBytes = 0L;
        for (int k = 0; k < 4200; k++) {
            StringBuilder chunk = new StringBuilder(900);
            for (int r = 0; r < 10; r++) {
                int id = k * 10 + r;
                chunk.append(TelemetryRingCodec.encodeLine(targets3[id % 3],
                        1798010000000L + id, "Firelog",
                        Collections.singletonMap("country", "AU_" + id), null)).append('\n');
            }
            byte[] cb = chunk.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
            totalStreamedBytes += cb.length;
            stressSpool = TelemetryRingCodec.compactSpoolTail(stressSpool, cb,
                    TelemetryRingCodec.MAX_SPOOL_BYTES, TelemetryRingCodec.SPOOL_ROTATE_KEEP_BYTES);
            if (stressSpool.length > maxObservedSpool) maxObservedSpool = stressSpool.length;
        }
        List<TelemetryRingCodec.Record> finalSpoolRecs = TelemetryRingCodec.decodeBatch(
                new String(stressSpool, java.nio.charset.StandardCharsets.UTF_8));
        String lastSpoolVal = finalSpoolRecs.isEmpty() ? ""
                : finalSpoolRecs.get(finalSpoolRecs.size() - 1).fields.get("country");
        check("RING-STRESS-01: 50K-frame RAM ring & >2MB disk spool ring stay strictly bounded with exact newest-window preservation",
                stressRing.size() == 256
                        && stressDrain.recordCount == 256
                        && stressDrain.droppedCount == (totalStressFrames - 256)
                        && "50501_49744".equals(firstKept)
                        && "50501_49999".equals(lastKept)
                        && totalStreamedBytes > 2_000_000L
                        && maxObservedSpool <= TelemetryRingCodec.MAX_SPOOL_BYTES
                        && "AU_41999".equals(lastSpoolVal),
                "ringSize=" + stressRing.size() + " drop=" + stressDrain.droppedCount
                        + " first=" + firstKept + " last=" + lastKept
                        + " streamed=" + totalStreamedBytes + " maxSpool=" + maxObservedSpool
                        + " lastSpool=" + lastSpoolVal);

        // Fix #5: IpGuardPolicy daemon heartbeat (Android 15 SELinux /sys/class/net fallback)
        long hbNow = 1798085000000L;
        String hbOk = IpGuardPolicy.formatGuardHeartbeat(hbNow - 15_000L, true);
        String hbDown = IpGuardPolicy.formatGuardHeartbeat(hbNow - 5_000L, false);
        String hbStale = IpGuardPolicy.formatGuardHeartbeat(hbNow - 95_000L, true);
        String hbEdge = IpGuardPolicy.formatGuardHeartbeat(hbNow - 90_000L, true);
        check("IPG-HB-01: fresh tun=1 passes, tun=0 triggers net:vpn-down, >90s triggers net:guard-stale, ==90s & missing pass",
                "".equals(IpGuardPolicy.evaluateGuardHeartbeat(hbOk, hbNow, IpGuardPolicy.GUARD_HEARTBEAT_STALE_MS))
                        && IpGuardPolicy.SIGNAL_VPN_DOWN.equals(
                                IpGuardPolicy.evaluateGuardHeartbeat(hbDown, hbNow, IpGuardPolicy.GUARD_HEARTBEAT_STALE_MS))
                        && IpGuardPolicy.SIGNAL_GUARD_STALE.equals(
                                IpGuardPolicy.evaluateGuardHeartbeat(hbStale, hbNow, IpGuardPolicy.GUARD_HEARTBEAT_STALE_MS))
                        && "".equals(IpGuardPolicy.evaluateGuardHeartbeat(hbEdge, hbNow, IpGuardPolicy.GUARD_HEARTBEAT_STALE_MS))
                        && "".equals(IpGuardPolicy.evaluateGuardHeartbeat("", hbNow, IpGuardPolicy.GUARD_HEARTBEAT_STALE_MS))
                        && IpGuardPolicy.isStaleLockResolved("AU", IpGuardPolicy.SIGNAL_GUARD_STALE)
                        && RootArtifactPolicy.hidden(IpGuardPolicy.GUARD_HEARTBEAT_PATH)
                        && IpGuardPolicy.shellStopCommand().contains(IpGuardPolicy.GUARD_HEARTBEAT_PATH),
                "ok=" + hbOk + " down=" + hbDown + " stale=" + hbStale);

        // Architecture A + B: kernel default-deny tunnel-only firewall (cw_bg_tun_lock) & EXPECT_VPN_SVC
        IpGuardPolicy.Config tunCfgOn = new IpGuardPolicy.Config(true, true, IpGuardPolicy.DRIFT_KILL, true);
        IpGuardPolicy.Config tunCfgNoDrop = new IpGuardPolicy.Config(false, true, IpGuardPolicy.DRIFT_KILL, true);
        String tunApply = IpGuardPolicy.shellApplyTunLockUidsCommand(java.util.Arrays.asList("10391", "10412", "bad;rm"));
        String tunClear = IpGuardPolicy.shellClearTunLockCommand();
        String syncWithVpn = IpGuardPolicy.shellSyncCommand(BodyguardPolicy.MODE_BLOCK_KILL, tunCfgOn,
                "com.walter.claudewilson", "claude", "com.anthropic.claude", "Claude", "AU",
                java.util.Collections.singleton("CN"));
        check("IPG-AB-01: shouldEngageTunLock strictly requires BLOCK_KILL + killOnDrop + expectTun",
                IpGuardPolicy.shouldEngageTunLock(BodyguardPolicy.MODE_BLOCK_KILL, tunCfgOn, true)
                        && !IpGuardPolicy.shouldEngageTunLock(BodyguardPolicy.MODE_BLOCK_KILL, tunCfgOn, false)
                        && !IpGuardPolicy.shouldEngageTunLock(BodyguardPolicy.MODE_OBSERVE, tunCfgOn, true)
                        && !IpGuardPolicy.shouldEngageTunLock(BodyguardPolicy.MODE_OFF, tunCfgOn, true)
                        && !IpGuardPolicy.shouldEngageTunLock(BodyguardPolicy.MODE_BLOCK_KILL, tunCfgNoDrop, true),
                "policy gating");
        check("IPG-AB-02: cw_bg_tun_lock permits lo/tun+/wg+/warp+, rejects only numeric target UIDs, cleans on stop/uninstall, sync writes EXPECT_VPN_SVC",
                tunApply.contains("iptables ip6tables")
                        && tunApply.contains("-N " + IpGuardPolicy.IPTABLES_TUN_LOCK_CHAIN)
                        && tunApply.contains("-o lo -j RETURN")
                        && tunApply.contains("-o tun+ -j RETURN")
                        && tunApply.contains("-o wg+ -j RETURN")
                        && tunApply.contains("-m owner --uid-owner 10391 -j REJECT")
                        && tunApply.contains("-m owner --uid-owner 10412 -j REJECT")
                        && !tunApply.contains("bad;rm")
                        && tunClear.contains("-X " + IpGuardPolicy.IPTABLES_TUN_LOCK_CHAIN)
                        && IpGuardPolicy.shellUnblockAllCommand().contains(IpGuardPolicy.IPTABLES_TUN_LOCK_CHAIN)
                        && IpGuardPolicy.shellStopCommand().contains(IpGuardPolicy.IPTABLES_TUN_LOCK_CHAIN)
                        && IpGuardPolicy.shellUninstallCleanupCommand(java.util.Collections.singleton("claude"))
                                .contains(IpGuardPolicy.IPTABLES_TUN_LOCK_CHAIN)
                        && syncWithVpn.contains("EXPECT_VPN_SVC=$EXP_VPN_SVC"),
                "tunApply=" + tunApply.substring(0, Math.min(120, tunApply.length())));

        // RSI Tree #1 (Identity Rebirth): DataCleanPolicy domain matching & strict clean output verification
        java.util.List<String> claudeDoms = DataCleanPolicy.parseDomainsCsv("claude.ai, anthropic.com, BAD DOMAIN");
        check("RSI-REBIRTH-01: IndexedDB & QuotaManager storage_key domain matching rejects suffix spoofs",
                claudeDoms.size() == 2
                        && DataCleanPolicy.matchesIndexedDbDir("https_claude.ai_0.indexeddb.leveldb", claudeDoms)
                        && DataCleanPolicy.matchesIndexedDbDir("https_console.anthropic.com_0.indexeddb.blob", claudeDoms)
                        && !DataCleanPolicy.matchesIndexedDbDir("https_evilclaude.ai_0.indexeddb.leveldb", claudeDoms)
                        && !DataCleanPolicy.matchesIndexedDbDir("https_m.youtube.com_0.indexeddb.leveldb", claudeDoms)
                        && DataCleanPolicy.matchesStorageKey("https://claude.ai/", claudeDoms)
                        && DataCleanPolicy.matchesStorageKey("https://auth.anthropic.com/^0https://claude.ai", claudeDoms)
                        && !DataCleanPolicy.matchesStorageKey("https://notclaude.ai/", claudeDoms),
                "doms=" + claudeDoms);
        check("RSI-REBIRTH-02: DataCleanPolicy.verifyCleanOutput rejects residual cookies/webstorage/rebirth_state",
                DataCleanPolicy.verifyCleanOutput(
                        "CLEAR pkg=com.anthropic.claude user=0 rc=0 out=Success\n"
                                + "INTERNAL user=0 ce=0 de=0 ext=0\n"
                                + "REBIRTH_STATE REBIRTH_STATE_REMAIN=0\n"
                                + "BROWSER_CLEAN user=0 pkg=com.android.chrome COOKIES_DELETED=4 COOKIES_REMAIN=0\n"
                                + "WEBSTORAGE_CLEAN user=0 pkg=com.android.chrome WEB_STORAGE_DELETED=2 WEB_STORAGE_REMAIN=0\nDONE")
                        && !DataCleanPolicy.verifyCleanOutput(
                                "CLEAR pkg=com.anthropic.claude user=0 rc=0 out=Success\n"
                                        + "INTERNAL user=0 ce=0 de=0 ext=0\n"
                                        + "REBIRTH_STATE REBIRTH_STATE_REMAIN=1\nDONE")
                        && !DataCleanPolicy.verifyCleanOutput(
                                "CLEAR pkg=com.anthropic.claude user=0 rc=0 out=Success\n"
                                        + "INTERNAL user=0 ce=0 de=0 ext=0\n"
                                        + "WEBSTORAGE_CLEAN user=0 pkg=com.android.chrome WEB_STORAGE_DELETED=1 WEB_STORAGE_REMAIN=1\nDONE"),
                "clean output verification");

        // RSI-REBIRTH-03 & 04: Multi-engine browser coverage (Samsung Internet, Firefox/Gecko TCP, Opera, WebView, dynamic discovery)
        java.util.List<String> mergedBrowsers = DataCleanPolicy.mergeBrowserPackages(
                java.util.Arrays.asList("com.custom.mybrowser", "bad;rm", "com.sec.android.app.sbrowser"));
        check("RSI-REBIRTH-03: Gecko storage/cookie matchers cover direct & Total Cookie Protection partitioned keys while rejecting spoofs",
                DataCleanPolicy.matchesGeckoStorageDir("https+++claude.ai", claudeDoms)
                        && DataCleanPolicy.matchesGeckoStorageDir("https+++auth.anthropic.com+443", claudeDoms)
                        && DataCleanPolicy.matchesGeckoStorageDir("https+++challenges.cloudflare.com^partitionKey=%28https%2Cclaude.ai%29", claudeDoms)
                        && !DataCleanPolicy.matchesGeckoStorageDir("https+++evilclaude.ai", claudeDoms)
                        && !DataCleanPolicy.matchesGeckoStorageDir("https+++www.googletagmanager.com^partitionKey=%28https%2Cgemini.google%29", claudeDoms)
                        && DataCleanPolicy.matchesGeckoCookieRow(".claude.ai", "", claudeDoms)
                        && DataCleanPolicy.matchesGeckoCookieRow(".cloudflare.com", "^partitionKey=(https,claude.ai)", claudeDoms)
                        && !DataCleanPolicy.matchesGeckoCookieRow(".cloudflare.com", "^partitionKey=(https,google.com)", claudeDoms)
                        && !DataCleanPolicy.matchesGeckoCookieRow(".evilclaude.ai", "", claudeDoms),
                "gecko matchers");
        check("RSI-REBIRTH-04: Multi-browser catalog & dynamic merge cover Chrome, Samsung Internet, Firefox/Gecko, Opera, WebView, and custom browsers",
                mergedBrowsers.size() >= 30
                        && "com.custom.mybrowser".equals(mergedBrowsers.get(0))
                        && !mergedBrowsers.contains("bad;rm")
                        && mergedBrowsers.contains("com.sec.android.app.sbrowser")
                        && mergedBrowsers.contains("org.mozilla.firefox")
                        && mergedBrowsers.contains("com.opera.browser")
                        && mergedBrowsers.contains("com.duckduckgo.mobile.android")
                        && TargetRegistry.isFallbackCompanionBrowser("com.sec.android.app.sbrowser.beta")
                        && TargetRegistry.isFallbackCompanionBrowser("org.mozilla.fenix")
                        && TargetRegistry.isFallbackCompanionBrowser("com.duckduckgo.mobile.android"),
                "browsers=" + mergedBrowsers.size());

        // RSI Tree #2 (Model Spoofing): Single-Source GPU (Vulkan+GLES+WebGL), ModelSpoofCoherence, & TrickyStorePolicy
        PersonaSynth.VulkanGpu p9Gpu = PersonaSynth.vulkanGpuForModel("google", "Pixel 9 Pro", "Tensor G4");
        PersonaSynth.VulkanGpu s25Gpu = PersonaSynth.vulkanGpuForModel("samsung", "SM-S938B", "SM8750");
        PersonaSynth.ModelSpoofCoherence cohCross = PersonaSynth.evaluateModelSpoofCoherence(
                "samsung", "SM-S938B", "SM8750", 35,
                "google", "Pixel 9 Pro", "Tensor G4", "14",
                KeyboxValidator.DIAG_KEYBOX_AOSP_SW);
        PersonaSynth.ModelSpoofCoherence cohSame = PersonaSynth.evaluateModelSpoofCoherence(
                "samsung", "SM-S938B", "SM8750", 35,
                "samsung", "SM-S928B", "SM8650", "15",
                KeyboxValidator.DIAG_READY);
        check("RSI-SPOOF-01: Single-source GPU tuple aligns Vulkan/GLES/WebGL and coherence detects cross-SoC/SDK-inversion/keybox-downgrade",
                p9Gpu != null && "ARM".equals(p9Gpu.glVendor) && "Mali-G715".equals(p9Gpu.glRenderer)
                        && s25Gpu != null && "Qualcomm".equals(s25Gpu.glVendor) && "Adreno (TM) 830".equals(s25Gpu.glRenderer)
                        && cohCross.crossSoc && cohCross.sdkInversion && cohCross.keyboxDowngrade && cohCross.hasRisk()
                        && !cohSame.crossSoc && !cohSame.sdkInversion && !cohSame.keyboxDowngrade && !cohSame.hasRisk(),
                "p9=" + (p9Gpu == null ? "null" : p9Gpu.glVendor + "/" + p9Gpu.glRenderer));

        java.util.List<String> claudeAttestPkgs = TrickyStorePolicy.activeAttestationPackages(TargetRegistry.CLAUDE, null);
        java.util.List<String> gptAttestPkgs = TrickyStorePolicy.activeAttestationPackages(TargetRegistry.CHATGPT, null);
        String origTeesim = "{\"version\": 1, \"profiles\": {\"custom_bank\": {\"keybox\": \"bank.xml\", \"apps\": [\"com.bank.app\"]}, "
                + "\"default\": {\"keybox\": \"my_real.xml\", \"serial\": \"ABC123\", \"apps\": [\"com.user.extra\"]}}}";
        String mergedTeesim = TrickyStorePolicy.mergeTeesimConfigJson(origTeesim,
                "google", "caiman", "caiman", "Google", "Pixel 9 Pro", "2026-12-05", "15", claudeAttestPkgs);
        String alignedFp = TrickyStorePolicy.alignFingerprintRelease(
                "google/caiman/caiman:14/AD1A.240530.047/12000000:user/release-keys",
                TrickyStorePolicy.resolveAttestationRelease("14", "15"));
        check("RSI-SPOOF-02: TrickyStorePolicy scopes active target group, preserves TEESimulator custom profiles/keybox/serial/apps, and prevents SDK inversion",
                claudeAttestPkgs.contains("com.anthropic.claude")
                        && claudeAttestPkgs.contains("com.anthropic.aibo")
                        && !claudeAttestPkgs.contains("com.openai.chatgpt")
                        && gptAttestPkgs.contains("com.openai.chatgpt")
                        && !gptAttestPkgs.contains("com.anthropic.claude")
                        && mergedTeesim.contains("\"custom_bank\"")
                        && mergedTeesim.contains("\"my_real.xml\"")
                        && mergedTeesim.contains("\"ABC123\"")
                        && mergedTeesim.contains("\"com.user.extra\"")
                        && mergedTeesim.contains("\"com.anthropic.aibo\"")
                        && mergedTeesim.contains("\"osVersion\": \"15\"")
                        && alignedFp.contains(":15/"),
                "fp=" + alignedFp);

        // Sixth-sense #1: Companion mutual visibility (Claude <-> Duet allowed in allowlist; ChatGPT stays hidden)
        java.util.Set<String> emptyAllow = java.util.Collections.emptySet();
        check("RSI-COMP-VIS-01: Claude and companion Duet see each other in allowlist mode while ChatGPT stays hidden",
                TargetRegistry.isSameTargetGroup("com.anthropic.claude", "com.anthropic.aibo")
                        && TargetRegistry.isSameTargetGroup("com.anthropic.aibo", "com.anthropic.claude")
                        && !TargetRegistry.isSameTargetGroup("com.anthropic.claude", "com.openai.chatgpt")
                        && !AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, emptyAllow, null, false,
                                "com.anthropic.claude", false, "com.anthropic.aibo")
                        && !AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, emptyAllow, null, false,
                                "com.anthropic.aibo", false, "com.anthropic.claude")
                        && AppVisibilityPolicy.isHidden(AppVisibilityPolicy.MODE_ALLOWLIST, emptyAllow, null, false,
                                "com.openai.chatgpt", false, "com.anthropic.claude"),
                "companion allowlist visibility");

        // Sixth-sense #3: Dynamic TUN/TPROXY state transition & 3-field guard.hb parsing
        String hb3Vpn = IpGuardPolicy.formatGuardHeartbeat(hbNow - 5_000L, true, IpGuardPolicy.HB_TUN_VPN_SVC);
        String hb3Down = IpGuardPolicy.formatGuardHeartbeat(hbNow - 5_000L, false, IpGuardPolicy.HB_TUN_VPN_SVC);
        String hb3Tproxy = IpGuardPolicy.formatGuardHeartbeat(hbNow - 5_000L, true, IpGuardPolicy.HB_TUN_NONE);
        String hb3Stale = IpGuardPolicy.formatGuardHeartbeat(hbNow - 95_000L, true, IpGuardPolicy.HB_TUN_ROOT);
        check("RSI-DYN-TUN-01: resolveDynamicExpectTun promotes on TUN, clears on TPROXY, holds on sudden drop; 3-field guard.hb parses cleanly",
                IpGuardPolicy.resolveDynamicExpectTun(false, true, false)
                        && !IpGuardPolicy.resolveDynamicExpectTun(true, false, true)
                        && IpGuardPolicy.resolveDynamicExpectTun(true, false, false)
                        && !IpGuardPolicy.resolveDynamicExpectTun(false, false, true)
                        && IpGuardPolicy.parseGuardHeartbeatTunMode(hb3Vpn) == IpGuardPolicy.HB_TUN_VPN_SVC
                        && IpGuardPolicy.parseGuardHeartbeatTunMode(hb3Tproxy) == IpGuardPolicy.HB_TUN_NONE
                        && IpGuardPolicy.parseGuardHeartbeatTunMode(hb3Stale) == IpGuardPolicy.HB_TUN_ROOT
                        && IpGuardPolicy.parseGuardHeartbeatTunMode(hbOk) == -1
                        && "".equals(IpGuardPolicy.evaluateGuardHeartbeat(hb3Vpn, hbNow, IpGuardPolicy.GUARD_HEARTBEAT_STALE_MS))
                        && IpGuardPolicy.SIGNAL_VPN_DOWN.equals(
                                IpGuardPolicy.evaluateGuardHeartbeat(hb3Down, hbNow, IpGuardPolicy.GUARD_HEARTBEAT_STALE_MS))
                        && IpGuardPolicy.SIGNAL_GUARD_STALE.equals(
                                IpGuardPolicy.evaluateGuardHeartbeat(hb3Stale, hbNow, IpGuardPolicy.GUARD_HEARTBEAT_STALE_MS)),
                "hb3Vpn=" + hb3Vpn + " hb3Tproxy=" + hb3Tproxy);

        // Name-agnostic kernel tun_flags + target-UID route detection & dynamic cw_bg_tun_lock allowlist
        String rtTun0 = IpGuardPolicy.parseRouteDevice("1.1.1.1 dev tun0 table tun0 src 198.18.0.1 uid 10391\n    cache");
        String rtMeta = IpGuardPolicy.parseRouteDevice("1.1.1.1 dev meta0 table 100 src 172.19.0.1 uid 10391");
        String rtWlan = IpGuardPolicy.parseRouteDevice("1.1.1.1 via 192.168.1.1 dev wlan0 table wlan0 src 192.168.1.4 uid 10229");
        String rtUnreach = IpGuardPolicy.parseRouteDevice("RTNETLINK answers: Network is unreachable");
        String hb4Meta = IpGuardPolicy.formatGuardHeartbeat(hbNow - 5_000L, true, IpGuardPolicy.HB_TUN_ROOT, "meta0");
        String hb4Bad = IpGuardPolicy.formatGuardHeartbeat(hbNow - 5_000L, true, IpGuardPolicy.HB_TUN_ROOT, "epdg0");
        check("RSI-TUN-FLAGS-01: parseRouteDevice and isActiveTargetTunnelIface detect custom TUN via tun_flags, exclude epdg/wlan0, and parse 4-field guard.hb",
                "tun0".equals(rtTun0)
                        && "meta0".equals(rtMeta)
                        && "wlan0".equals(rtWlan)
                        && rtUnreach.isEmpty()
                        && IpGuardPolicy.isActiveTargetTunnelIface("meta0", true, true)
                        && IpGuardPolicy.isActiveTargetTunnelIface("sing0", true, true)
                        && !IpGuardPolicy.isActiveTargetTunnelIface("meta0", true, false)
                        && !IpGuardPolicy.isActiveTargetTunnelIface("epdg0", true, true)
                        && !IpGuardPolicy.isActiveTargetTunnelIface("wlan0", true, true)
                        && !IpGuardPolicy.isActiveTargetTunnelIface("rmnet_data0", true, true)
                        && !IpGuardPolicy.isActiveTargetTunnelIface("bad;rm", true, true)
                        && IpGuardPolicy.parseGuardHeartbeatTunMode(hb4Meta) == IpGuardPolicy.HB_TUN_ROOT
                        && "meta0".equals(IpGuardPolicy.parseGuardHeartbeatTunIface(hb4Meta))
                        && IpGuardPolicy.parseGuardHeartbeatTunIface(hb4Bad).isEmpty()
                        && "".equals(IpGuardPolicy.evaluateGuardHeartbeat(hb4Meta, hbNow, IpGuardPolicy.GUARD_HEARTBEAT_STALE_MS))
                        && IpGuardPolicy.classifyNetlinkLine("Deleted 27: meta0: <POINTOPOINT,NOARP> state DOWN", "meta0")
                                == IpGuardPolicy.NETLINK_TUN_DROP,
                "rtMeta=" + rtMeta + " hb4Meta=" + hb4Meta);

        String tunApplyCustom = IpGuardPolicy.shellApplyTunLockUidsCommand(
                java.util.Arrays.asList("10391"),
                java.util.Arrays.asList("meta0", "tun0", "epdg0", "wlan0", "bad;rm"));
        String quickGpt = IpGuardPolicy.shellQuickCheckCommand("com.walter.claudewilson", "chatgpt");
        check("RSI-TUN-FLAGS-02: cw_bg_tun_lock allows zt+ and validated custom active TUN while rejecting physical/unsafe ifaces; sync & quick-check use tun_flags + UID route",
                tunApplyCustom.contains("-o zt+ -j RETURN")
                        && tunApplyCustom.contains("-o meta0 -j RETURN")
                        && !tunApplyCustom.contains("-o tun0 -j RETURN")
                        && !tunApplyCustom.contains("-o epdg0")
                        && !tunApplyCustom.contains("-o wlan0")
                        && !tunApplyCustom.contains("bad;rm")
                        && syncWithVpn.contains("ip route get 1.1.1.1 uid")
                        && syncWithVpn.contains("/tun_flags")
                        && syncWithVpn.contains("DEVTYPE=wireguard")
                        && quickGpt.contains("com.openai.chatgpt")
                        && quickGpt.contains("/tun_flags"),
                "tunApplyCustom=" + tunApplyCustom);

        // Doze 12h wake-up guard-stale policy: 10s grace -> OBSERVE when TRANSPORT_VPN is UP, KILL when dead without VPN proof
        long wakeT0 = 1_800_000_000_000L;
        check("RSI-DOZE-STALE-01: resolveGuardStaleAction ignores during wake grace, downgrades to OBSERVE when TRANSPORT_VPN is UP, and kills when daemon dead without VPN proof",
                IpGuardPolicy.resolveGuardStaleAction(true, wakeT0, wakeT0 + 3_000L, IpGuardPolicy.GUARD_STALE_WAKE_GRACE_MS)
                        == IpGuardPolicy.STALE_ACTION_IGNORE
                        && IpGuardPolicy.resolveGuardStaleAction(false, wakeT0, wakeT0 + 9_999L, IpGuardPolicy.GUARD_STALE_WAKE_GRACE_MS)
                                == IpGuardPolicy.STALE_ACTION_IGNORE
                        && IpGuardPolicy.resolveGuardStaleAction(true, wakeT0, wakeT0 + 10_000L, IpGuardPolicy.GUARD_STALE_WAKE_GRACE_MS)
                                == IpGuardPolicy.STALE_ACTION_OBSERVE
                        && IpGuardPolicy.resolveGuardStaleAction(false, wakeT0, wakeT0 + 10_000L, IpGuardPolicy.GUARD_STALE_WAKE_GRACE_MS)
                                == IpGuardPolicy.STALE_ACTION_KILL,
                "doze stale policy");

        // Plan B: snapshot restore surgical browser-only cleanup verifier
        check("RSI-RESTORE-BROWSER-01: DataCleanPolicy.verifyBrowserCleanOutput enforces DONE and zero residual cookies/webstorage",
                DataCleanPolicy.verifyBrowserCleanOutput(
                        "BROWSER_CLEAN user=0 pkg=com.android.chrome COOKIES_DELETED=2 COOKIES_REMAIN=0\n"
                                + "WEBSTORAGE_CLEAN user=0 pkg=com.android.chrome WEB_STORAGE_DELETED=1 WEB_STORAGE_REMAIN=0\nDONE")
                        && DataCleanPolicy.verifyBrowserCleanOutput("DONE")
                        && !DataCleanPolicy.verifyBrowserCleanOutput("")
                        && !DataCleanPolicy.verifyBrowserCleanOutput(
                                "BROWSER_CLEAN user=0 pkg=com.android.chrome COOKIES_DELETED=0 COOKIES_REMAIN=1\nDONE")
                        && !DataCleanPolicy.verifyBrowserCleanOutput(
                                "WEBSTORAGE_CLEAN user=0 pkg=org.mozilla.firefox WEB_STORAGE_DELETED=0 WEB_STORAGE_REMAIN=1\nDONE"),
                "browser-only clean verifier");

        // 3-mode Scenario Playbook state machine (New Account / Existing Account / Banned Rebirth)
        com.walter.claudewilson.model.PlaybookPolicy.Result pbNewDom =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.NEW_ACCOUNT,
                                true, "JP", "203.0.113.10", false, "",
                                false, false, false,
                                true, "JP", 0,
                                true, false, false, true));
        com.walter.claudewilson.model.PlaybookPolicy.Result pbNewGlobal =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.NEW_ACCOUNT,
                                true, "AU", "203.0.113.11", false, "",
                                false, false, false,
                                true, "AU", 0,
                                false, false, true, true));
        com.walter.claudewilson.model.PlaybookPolicy.Result pbExist =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.EXISTING_ACCOUNT,
                                true, "AU", "203.0.113.11", false, "",
                                false, false, false,
                                true, "AU", 0,
                                false, false, true, true));
        com.walter.claudewilson.model.PlaybookPolicy.Result pbRebirthSameIp =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH,
                                true, "US", "203.0.113.50", false, "203.0.113.50",
                                false, true, false,
                                true, "US", 0,
                                false, false, false, true));
        com.walter.claudewilson.model.PlaybookPolicy.Result pbRebirthCleanNext =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH,
                                true, "US", "203.0.113.51", false, "203.0.113.50",
                                false, true, false,
                                true, "US", 0,
                                false, true, false, true));
        com.walter.claudewilson.model.PlaybookPolicy.Result pbRebirthDone =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH,
                                true, "US", "203.0.113.51", false, "203.0.113.50",
                                false, true, true,
                                true, "US", 0,
                                false, true, true, true));
        com.walter.claudewilson.model.PlaybookPolicy.Result pbRebirthSkipped =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH,
                                true, "US", "203.0.113.51", false, "203.0.113.50",
                                false, true, true,
                                false, "", 0,
                                false, true, false, true, true));
        check("RSI-PLAYBOOK-01: PlaybookPolicy evaluates ordered 3-mode workflows (domestic spoof, existing forbidClean, rebirth clean-first & IP-same block & honest skip)",
                pbNewDom.totalCount == 4 && pbNewDom.doneCount == 3
                        && pbNewDom.currentStep != null
                        && pbNewDom.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.SPOOF_DEVICE_KEY
                        && "DOMESTIC".equals(pbNewDom.currentStep.tag)
                        && pbNewGlobal.allDone && pbNewGlobal.doneCount == 4
                        && pbExist.forbidClean && pbExist.totalCount == 3
                        && pbExist.currentStep != null
                        && pbExist.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.BACKUP_CURRENT
                        && pbRebirthSameIp.totalCount == 5
                        && pbRebirthSameIp.currentStep != null
                        && pbRebirthSameIp.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.CLEAN_AND_ROTATE
                        && pbRebirthSameIp.steps.get(1).id == com.walter.claudewilson.model.PlaybookPolicy.StepId.CHANGE_EXIT_IP
                        && pbRebirthSameIp.steps.get(1).status == com.walter.claudewilson.model.PlaybookPolicy.StepStatus.BLOCKED
                        && "IP_SAME".equals(pbRebirthSameIp.steps.get(1).tag)
                        && pbRebirthCleanNext.currentStep != null
                        && pbRebirthCleanNext.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.CLEAN_AND_ROTATE
                        && pbRebirthCleanNext.steps.get(2).status == com.walter.claudewilson.model.PlaybookPolicy.StepStatus.BLOCKED
                        && "KEYBOX".equals(pbRebirthCleanNext.steps.get(2).tag)
                        && pbRebirthSkipped.steps.get(2).status == com.walter.claudewilson.model.PlaybookPolicy.StepStatus.SKIPPED
                        && "KEYBOX".equals(pbRebirthSkipped.steps.get(2).tag)
                        && pbRebirthSkipped.currentStep != null
                        && pbRebirthSkipped.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.ALIGN_PERSONA
                        && pbRebirthDone.allDone && pbRebirthDone.doneCount == 5
                        && com.walter.claudewilson.model.PlaybookPolicy.Mode.parse("rebirth")
                                == com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH
                        && com.walter.claudewilson.model.PlaybookPolicy.Mode.parse("existing")
                                == com.walter.claudewilson.model.PlaybookPolicy.Mode.EXISTING_ACCOUNT
                        && com.walter.claudewilson.model.PlaybookPolicy.Mode.parse("unknown")
                                == com.walter.claudewilson.model.PlaybookPolicy.Mode.NEW_ACCOUNT,
                "playbook policy");

        // Chained Scenario Tests (RSI-CHAIN-01 .. RSI-CHAIN-06): cross-module sequential state transitions
        // RSI-CHAIN-01: Reverse-order & repeated-clean infinite-loop regression (CS-01..CS-06)
        String cs1Tainted = com.walter.claudewilson.model.PlaybookPolicy.resolveTaintedIpOnClean(
                "203.0.113.10", "", "", "203.0.113.10|AU");
        String cs2Tainted = com.walter.claudewilson.model.PlaybookPolicy.resolveTaintedIpOnClean(
                "203.0.113.20", "", "", "203.0.113.10|AU");
        String cs3Tainted = com.walter.claudewilson.model.PlaybookPolicy.resolveTaintedIpOnClean(
                "203.0.113.20", "203.0.113.10", "", "");
        String cs4Tainted = com.walter.claudewilson.model.PlaybookPolicy.resolveTaintedIpOnClean(
                "203.0.113.20", "", "203.0.113.10", "");
        String cs5Tainted = com.walter.claudewilson.model.PlaybookPolicy.resolveTaintedIpOnClean(
                "", "", "", "");
        com.walter.claudewilson.model.PlaybookPolicy.Result cs2Eval =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH,
                                true, "JP", "203.0.113.20", false, cs2Tainted,
                                false, true, true, true, "JP", 0, false, false, true, true, false));
        com.walter.claudewilson.model.PlaybookPolicy.Result cs6SameIp =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH,
                                true, "AU", "203.0.113.10", false, cs1Tainted,
                                false, true, true, true, "AU", 0, false, false, true, true, false));
        check("RSI-CHAIN-01: resolveTaintedIpOnClean prevents switch-IP-then-clean infinite loop while still blocking true same-IP rebirth",
                "203.0.113.10".equals(cs1Tainted)
                        && "203.0.113.10".equals(cs2Tainted)
                        && "203.0.113.10".equals(cs3Tainted)
                        && "203.0.113.10".equals(cs4Tainted)
                        && "".equals(cs5Tainted)
                        && cs2Eval.steps.get(0).status == com.walter.claudewilson.model.PlaybookPolicy.StepStatus.DONE
                        && cs2Eval.steps.get(1).status == com.walter.claudewilson.model.PlaybookPolicy.StepStatus.DONE
                        && cs2Eval.currentStep != null
                        && cs2Eval.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.SPOOF_DEVICE_KEY
                        && cs6SameIp.steps.get(0).status == com.walter.claudewilson.model.PlaybookPolicy.StepStatus.DONE
                        && cs6SameIp.currentStep != null
                        && cs6SameIp.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.CHANGE_EXIT_IP
                        && cs6SameIp.currentStep.status == com.walter.claudewilson.model.PlaybookPolicy.StepStatus.BLOCKED
                        && "IP_SAME".equals(cs6SameIp.currentStep.tag),
                "cs1=" + cs1Tainted + " cs2=" + cs2Tainted + " cs3=" + cs3Tainted + " cs4=" + cs4Tainted);

        // RSI-CHAIN-02: Full 5-step BANNED_REBIRTH chain (Clean -> Switch IP -> Skip/Setup Model+Key -> Align Persona -> Arm Bodyguard)
        String rbTainted = "";
        // Step 0: initial dirty banned account on IP1
        com.walter.claudewilson.model.PlaybookPolicy.Result rStep1 =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH,
                                true, "AU", "198.51.100.1", false, rbTainted,
                                false, true, false, true, "AU", 0, false, false, true, false, false));
        // Execute Step 1 (Clean on IP1) -> taints IP1
        rbTainted = com.walter.claudewilson.model.PlaybookPolicy.resolveTaintedIpOnClean(
                "198.51.100.1", "", rbTainted, "198.51.100.1|AU");
        com.walter.claudewilson.model.PlaybookPolicy.Result rStep2Blocked =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH,
                                true, "AU", "198.51.100.1", false, rbTainted,
                                false, true, true, true, "AU", 0, false, false, true, false, false));
        // Execute Step 2 (Switch VPN to IP2 in JP)
        com.walter.claudewilson.model.PlaybookPolicy.Result rStep3 =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH,
                                true, "JP", "198.51.100.2", false, rbTainted,
                                false, true, true, true, "AU", 0, false, false, true, false, false));
        // Execute Step 3 (Skip Model/Key honestly) -> advances to Step 4 (Align AU->JP)
        com.walter.claudewilson.model.PlaybookPolicy.Result rStep4 =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH,
                                true, "JP", "198.51.100.2", false, rbTainted,
                                false, true, true, true, "AU", 0, false, false, true, false, true));
        // Execute Step 4 (Align Persona to JP) -> advances to Step 5 (Arm Bodyguard)
        com.walter.claudewilson.model.PlaybookPolicy.Result rStep5 =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH,
                                true, "JP", "198.51.100.2", false, rbTainted,
                                false, true, true, true, "JP", 0, false, false, true, false, true));
        // Execute Step 5 (Arm BLOCK_KILL) -> allDone 5/5!
        com.walter.claudewilson.model.PlaybookPolicy.Result rDone =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.BANNED_REBIRTH,
                                true, "JP", "198.51.100.2", false, rbTainted,
                                false, true, true, true, "JP", 0, false, false, true, true, true));
        check("RSI-CHAIN-02: Full 5-step BANNED_REBIRTH sequential chain advances strictly 1->2->3->4->5->allDone without regression",
                rStep1.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.CLEAN_AND_ROTATE
                        && rStep2Blocked.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.CHANGE_EXIT_IP
                        && rStep2Blocked.currentStep.status == com.walter.claudewilson.model.PlaybookPolicy.StepStatus.BLOCKED
                        && rStep3.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.SPOOF_DEVICE_KEY
                        && rStep4.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.ALIGN_PERSONA
                        && "JP->AU".equals(rStep4.currentStep.tag)
                        && rStep5.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.ARM_BODYGUARD
                        && rDone.allDone && rDone.doneCount == 5,
                "rebirth 5-step chain");

        // RSI-CHAIN-03: EXISTING_ACCOUNT chain (No backup -> Backup -> Align -> Arm) keeps forbidClean=true
        com.walter.claudewilson.model.PlaybookPolicy.Result ex1 =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.EXISTING_ACCOUNT,
                                true, "US", "198.51.100.9", false, "",
                                false, false, false, false, "", 0, false, false, true, false, false));
        com.walter.claudewilson.model.PlaybookPolicy.Result ex2 =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.EXISTING_ACCOUNT,
                                true, "US", "198.51.100.9", false, "",
                                true, false, false, false, "", 0, false, false, true, false, false));
        com.walter.claudewilson.model.PlaybookPolicy.Result ex3 =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.EXISTING_ACCOUNT,
                                true, "US", "198.51.100.9", false, "",
                                true, false, false, true, "US", 0, false, false, true, true, false));
        check("RSI-CHAIN-03: EXISTING_ACCOUNT chain enforces Backup->Align->Arm with forbidClean invariant across all steps",
                ex1.forbidClean && ex1.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.BACKUP_CURRENT
                        && ex2.forbidClean && ex2.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.ALIGN_PERSONA
                        && ex3.forbidClean && ex3.allDone && ex3.doneCount == 3,
                "existing account chain");

        // RSI-CHAIN-04: NEW_ACCOUNT chain with restricted exit -> switch to non-restricted -> domestic OEM skip -> arm
        com.walter.claudewilson.model.PlaybookPolicy.Result nw1 =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.NEW_ACCOUNT,
                                true, "CN", "114.114.114.114", true, "",
                                false, false, false, false, "", 0, true, false, false, false, false));
        com.walter.claudewilson.model.PlaybookPolicy.Result nw2 =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.NEW_ACCOUNT,
                                true, "SG", "198.51.100.77", false, "",
                                false, false, false, true, "SG", 0, true, false, false, false, true));
        com.walter.claudewilson.model.PlaybookPolicy.Result nw3 =
                com.walter.claudewilson.model.PlaybookPolicy.evaluate(
                        new com.walter.claudewilson.model.PlaybookPolicy.Input(
                                com.walter.claudewilson.model.PlaybookPolicy.Mode.NEW_ACCOUNT,
                                true, "SG", "198.51.100.77", false, "",
                                false, false, false, true, "SG", 0, true, false, false, true, true));
        check("RSI-CHAIN-04: NEW_ACCOUNT chain blocks restricted exit, advances past honest domestic skip, and finishes on Arm Bodyguard",
                nw1.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.PROBE_EXIT
                        && nw1.currentStep.status == com.walter.claudewilson.model.PlaybookPolicy.StepStatus.BLOCKED
                        && "RESTRICTED".equals(nw1.currentStep.tag)
                        && nw2.steps.get(2).status == com.walter.claudewilson.model.PlaybookPolicy.StepStatus.SKIPPED
                        && nw2.currentStep.id == com.walter.claudewilson.model.PlaybookPolicy.StepId.ARM_BODYGUARD
                        && nw3.allDone && nw3.doneCount == 4,
                "new account chain");

        // RSI-CHAIN-05: Repeated clean after already switching IP (user double-clicks Clean on fresh IP)
        String dblTainted = com.walter.claudewilson.model.PlaybookPolicy.resolveTaintedIpOnClean(
                "198.51.100.2", "198.51.100.1", "198.51.100.1", "");
        String tplTainted = com.walter.claudewilson.model.PlaybookPolicy.resolveTaintedIpOnClean(
                "198.51.100.3", "", dblTainted, "");
        check("RSI-CHAIN-05: Repeated DataClean on fresh IPs never overwrites original tainted IP (zero infinite loop)",
                "198.51.100.1".equals(dblTainted) && "198.51.100.1".equals(tplTainted),
                "dbl=" + dblTainted + " tpl=" + tplTainted);

        // RSI-CHAIN-06: Doze wake + IP drift lock + auto-unlock + Playbook READY consistency chain
        int dozeObs = IpGuardPolicy.resolveGuardStaleAction(true, wakeT0, wakeT0 + 12_000L, IpGuardPolicy.GUARD_STALE_WAKE_GRACE_MS);
        IpGuardPolicy.Config chainCfg = new IpGuardPolicy.Config(true, true, "KILL", "WARN", true);
        java.util.Set<String> chainRest = new java.util.HashSet<String>(java.util.Arrays.asList("CN", "HK", "MO", "RU"));
        IpGuardPolicy.Verdict vDrift = IpGuardPolicy.evaluateForTarget(
                "BLOCK_KILL", chainCfg, "AU", "198.51.100.10", "AU", "198.51.100.20", "JP", false, false, "", chainRest);
        boolean canUnlockBack = IpGuardPolicy.canAutoUnlockIpLock(
                chainCfg, "198.51.100.10", "AU", "198.51.100.11", "AU", false, false, chainRest);
        check("RSI-CHAIN-06: Doze VPN-UP observe -> AU->JP drift kill -> return AU auto-unlock consistency chain",
                dozeObs == IpGuardPolicy.STALE_ACTION_OBSERVE && vDrift.isKill() && canUnlockBack,
                "doze=" + dozeObs + " drift=" + vDrift.action + " unlock=" + canUnlockBack);
    }

    // ---- harness -----------------------------------------------------------------------

    private static void expect(String name, Finding finding, Status status, Reason reason) {
        check(name, finding.status() == status && finding.reason() == reason,
                "got " + finding.status() + "/" + finding.reason() + " (observed="
                        + finding.observed() + ")");
    }

    private static void check(String name, boolean condition) {
        check(name, condition, "condition=false");
    }

    private static void check(String name, boolean condition, String detail) {
        checks++;
        if (!condition) {
            FAILURES.add(name + ": " + detail);
        }
    }

    private static void report() {
        System.out.println("selftest: " + (checks - FAILURES.size()) + "/" + checks
                + " checks passed");
        for (String failure : FAILURES) {
            System.out.println("  FAILED " + failure);
        }
        System.exit(FAILURES.isEmpty() ? 0 : 1);
    }
}
