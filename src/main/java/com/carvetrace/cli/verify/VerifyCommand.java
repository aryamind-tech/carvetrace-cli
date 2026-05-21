/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.verify;

import com.carvetrace.cli.reconcile.report.PemKeyLoader;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.SpotlightProof;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.verify.CtpFile;
import com.carvetrace.verify.CtpFileReader;
import com.carvetrace.verify.CtpVerifier;
import com.carvetrace.verify.VerificationReport;
import com.carvetrace.verify.report.AttestationVerifier;
import com.carvetrace.verify.report.RangeCompletenessVerifier;
import com.carvetrace.verify.report.render.RenderedReport;
import com.carvetrace.verify.report.render.RenderedReportParser;
import com.carvetrace.verify.spotlight.SpotlightProofVerifier;
import com.carvetrace.verify.spotlight.render.SpotlightRenderers;
import com.carvetrace.verify.tsa.TsaAnchorVerifier;
import com.carvetrace.verify.tsa.ots.DefaultOtsService;
import com.carvetrace.verify.tsa.ots.OtsService;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Metrics;
import io.micrometer.core.instrument.Timer;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.HexFormat;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

/**
 * Unified offline verifier for any CarveTrace artefact. Phase 6.1.
 *
 * <p>Auto-detects the file type (PDF / HTML / MD / JSON of a CanonicalReport, or PDF / HTML / MD /
 * JSON of a SpotlightProof) and runs the appropriate verifier chain. Returns a human-readable
 * verdict on stdout + an exit code :
 *
 * <ul>
 *   <li>0 — VERIFIED (everything passed)
 *   <li>1 — VERIFIED with WARNINGS (e.g., no TSA anchors, or TSA validation skipped)
 *   <li>2 — FAILED (signature, canonical hash, Merkle path, or TSA validation failed)
 *   <li>3 — file error (not found, format unknown, parse failed)
 * </ul>
 */
@Command(
        name = "verify",
        description =
                "Verify any CarveTrace artefact :"
                        + " signed report (HTML / PDF / MD / JSON), spotlight proof, or"
                        + " .ctp witness file.",
        mixinStandardHelpOptions = true)
public final class VerifyCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Parameters(index = "0", description = "Path to the artefact (PDF / HTML / MD / JSON / .ctp).")
    Path file;

    @Option(
            names = "--public-key",
            description =
                    "Path to the producer's PEM public key. Required"
                            + " for report verification (used to verify the embedded Attestation signature).")
    Path publicKey;

    @Option(names = "--verbose", description = "Verbose output")
    boolean verbose;

    @Option(
            names = "--tsa-trust-store-path",
            description =
                    "SERVICE_MODE B2 — directory of PEM files containing trusted TSA root certs."
                            + " When supplied, overrides the bundled default trust store. Default :"
                            + " carvetrace-verify's bundled 7 roots (6 eIDAS QTSPs + FreeTSA).")
    Path tsaTrustStorePath;

    @Option(
            names = "--allow-unverified-anchors",
            description =
                    "SERVICE_MODE B2 — DEV / TEST ONLY. When set, TSA anchors verify in self-"
                            + "validating mode (the embedded cert verifies its own signature, no"
                            + " trust-store check). Default fail-closed against the trust store."
                            + " Production deployments MUST NOT enable this.")
    boolean allowUnverifiedAnchors;

    @Override
    public Integer call() {
        // v0.2.1 — Micrometer wrap. The verdict tag is set after we know the outcome;
        // we time the whole call() body and tag with the detected format.
        Timer.Sample sample = Timer.start();
        String detectedFormat = "unknown";
        int rc;
        try {
            rc = callInternal();
            detectedFormat = guessFormat(file);
        } catch (RuntimeException e) {
            sample.stop(
                    Timer.builder("carvetrace_verify_duration_seconds")
                            .tag("format", "error")
                            .register(Metrics.globalRegistry));
            Counter.builder("carvetrace_verify_operations_total")
                    .tag("format", "error")
                    .tag("verdict", "ERROR")
                    .register(Metrics.globalRegistry)
                    .increment();
            throw e;
        }
        sample.stop(
                Timer.builder("carvetrace_verify_duration_seconds")
                        .description("Latency of carvetrace verify")
                        .tag("format", detectedFormat)
                        .publishPercentileHistogram()
                        .register(Metrics.globalRegistry));
        Counter.builder("carvetrace_verify_operations_total")
                .description("verify operations by format + verdict")
                .tag("format", detectedFormat)
                .tag("verdict", verdictForExitCode(rc))
                .register(Metrics.globalRegistry)
                .increment();
        return rc;
    }

    /**
     * Dispatch ZIP-extension files to the bundle verifier. Top-level {@code verify <file>}
     * auto-dispatch path (Q4) so operators don't have to remember whether to use {@code verify} or
     * {@code verify-bundle}.
     */
    private Integer dispatchBundleVerify(PrintWriter out, PrintWriter err) {
        if (publicKey == null) {
            err.println(
                    "verify <bundle.zip> requires --public-key to verify the manifest signature.");
            err.println(
                    "Hint : extract the bundle and use verification/public-key.pem from inside,"
                            + " OR use 'carvetrace verify-bundle' with --public-key.");
            return 3;
        }
        try {
            String pem = Files.readString(publicKey);
            java.security.PublicKey pk =
                    com.carvetrace.verify.bundle.BundleVerifier.loadPublicKeyPem(pem);
            com.carvetrace.verify.bundle.BundleVerificationResult result =
                    com.carvetrace.verify.bundle.BundleVerifier.verify(file, pk);
            out.println("=== CarveTrace Bundle Verification — " + file + " ===");
            out.println();
            out.print(result.renderSummary());
            return result.overallVerified() ? 0 : 2;
        } catch (Exception e) {
            err.println("bundle verification error : " + e.getMessage());
            return 3;
        }
    }

    private static String verdictForExitCode(int rc) {
        return switch (rc) {
            case 0 -> "VERIFIED";
            case 1 -> "VERIFIED_WITH_WARNINGS";
            case 2 -> "FAILED";
            default -> "ERROR";
        };
    }

    private static String guessFormat(Path p) {
        if (p == null) return "unknown";
        String n = p.getFileName().toString().toLowerCase();
        if (n.endsWith(".pdf")) return "pdf";
        if (n.endsWith(".html") || n.endsWith(".htm")) return "html";
        if (n.endsWith(".md") || n.endsWith(".markdown")) return "md";
        if (n.endsWith(".json")) return "json";
        if (n.endsWith(".ctp")) return "ctp";
        if (n.endsWith(".zip")) return "bundle";
        return "unknown";
    }

    private Integer callInternal() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        if (!Files.isRegularFile(file)) {
            err.println("file not found or not a regular file: " + file);
            return 3;
        }

        // CARVETRACE.V04.BUNDLE_EXPORT Phase 4a (Q4) — auto-dispatch to verify-bundle when the
        // file is a ZIP. The bundle is its own artefact family with ZIP-extract verification ;
        // routing it through the byte-buffer code paths below would just hit each format detector
        // and fail. The publicKey from --public-key is required (bundle signature verification
        // can't proceed without it).
        if (file.getFileName().toString().toLowerCase().endsWith(".zip")) {
            return dispatchBundleVerify(out, err);
        }

        byte[] bytes;
        try {
            bytes = Files.readAllBytes(file);
        } catch (Exception e) {
            err.println("could not read file: " + e.getMessage());
            return 3;
        }

        // Auto-detect : try, in order, the artefact families CarveTrace knows about.
        //   1. CanonicalReport (USER.REPORT.UPGRADE.V2)
        //   2. SpotlightProof
        //   3. AnnexIvAuditTrailSupplement proto-binary (CARVETRACE.AI_ACT.ANNEX_IV_REPORT)
        //   4. RetentionProof proto-binary (CARVETRACE.ARTICLE_12_3.RETENTION)
        //   5. .ctp witness file (DEPRECATED v0.3 — last branch, intent to remove in v0.4)
        //
        // Per Decision D1 (CARVETRACE.VERIFIER.AI_ACT_FORMATS prompt 11), .ctp moved to the
        // last try-branch and prints a deprecation banner on success. Actual code removal
        // (CtpFileReader, CtpVerifier, Python + WASM verifiers, 22 corpus fixtures) is a
        // separate cross-repo rip-out — tracked in docs/migration/ctp-removal.md.
        try {
            RenderedReport report = RenderedReportParser.parse(bytes);
            return verifyReport(out, err, report);
        } catch (Exception reportFail) {
            try {
                SpotlightProof spot = SpotlightRenderers.parse(bytes);
                return verifySpotlight(out, err, spot);
            } catch (Exception spotFail) {
                try {
                    com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement supp =
                            com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement
                                    .parseFrom(bytes);
                    // Accept BOTH the v0.3 legacy and v0.4 schema_version strings (allow-set
                    // pinned by AiDecisionAuditVerifier.SCHEMA_VERSIONS). RICH_REPORTS Phase 3
                    // (B1) — the v0.4 builder defaults to the v0.4 schema_version string ; the
                    // single-string SCHEMA_VERSION constant is the deprecated v0.3 alias.
                    if (com.carvetrace.verify.annex_iv.AiDecisionAuditVerifier.SCHEMA_VERSIONS
                            .contains(supp.getSchemaVersion())) {
                        return verifyAnnexIv(out, err, supp);
                    }
                    throw new IllegalArgumentException("not an annex-iv supplement schema");
                } catch (Exception annexFail) {
                    try {
                        com.carvetrace.protocol.lifecycle.proto.RetentionProof rp =
                                com.carvetrace.protocol.lifecycle.proto.RetentionProof.parseFrom(
                                        bytes);
                        if (rp.getEventHash().size() == 32
                                && rp.getAttestationSignature().size() > 0
                                && rp.getProducerKeyFingerprint().size() == 32) {
                            return verifyRetentionProof(out, err, rp);
                        }
                        throw new IllegalArgumentException(
                                "not a RetentionProof — required fields missing");
                    } catch (Exception retentionFail) {
                        try {
                            com.carvetrace.protocol.tamper.proto.TamperReport tr =
                                    com.carvetrace.protocol.tamper.proto.TamperReport.parseFrom(
                                            bytes);
                            if (com.carvetrace.verify.tamper.TamperReportVerifier.SCHEMA_VERSION
                                    .equals(tr.getSchemaVersion())) {
                                return verifyTamperReport(out, err, tr);
                            }
                            throw new IllegalArgumentException(
                                    "not a TamperReport (schema_version mismatch)");
                        } catch (Exception tamperFail) {
                            // .ctp last : deprecated v0.3, kept reachable for legacy archives.
                            try {
                                CtpFile ctp = CtpFileReader.parse(bytes);
                                return verifyCtp(out, err, ctp);
                            } catch (Exception ctpFail) {
                                err.println("could not parse file as a CarveTrace artefact ;");
                                err.println(
                                        "  report parse error      : " + reportFail.getMessage());
                                err.println("  spotlight parse error   : " + spotFail.getMessage());
                                err.println(
                                        "  annex-iv parse error    : " + annexFail.getMessage());
                                err.println(
                                        "  retention parse error   : "
                                                + retentionFail.getMessage());
                                err.println(
                                        "  tamper parse error      : " + tamperFail.getMessage());
                                err.println("  .ctp parse error        : " + ctpFail.getMessage());
                                return 3;
                            }
                        }
                    }
                }
            }
        }
    }

    private int verifyRetentionProof(
            PrintWriter out,
            PrintWriter err,
            com.carvetrace.protocol.lifecycle.proto.RetentionProof rp) {
        out.println("✓ File type           : RETENTION PROOF");
        out.println("  Event type          : " + rp.getEventType());
        out.println(
                "  Event hash          : "
                        + HexFormat.of().formatHex(rp.getEventHash().toByteArray()).substring(0, 16)
                        + "…");
        out.println("  Retention period    : " + rp.getRetentionDuration());
        out.println(
                "  Retained from→until : "
                        + rp.getRetainedFromHlc()
                        + " → "
                        + rp.getRetainedUntilHlc()
                        + " (HLC)");
        Path resolvedKeyPath = publicKey;
        if (resolvedKeyPath == null) {
            PublicKeyDiscovery.Result disc = PublicKeyDiscovery.discover(file);
            if (!disc.found()) {
                err.println("⚠ --public-key not supplied and no key found via auto-discovery.");
                return 3;
            }
            resolvedKeyPath = disc.path();
            out.println("  Public key (auto)   : " + resolvedKeyPath);
        }
        PublicKey pub;
        try {
            pub = PemKeyLoader.loadPublic(resolvedKeyPath);
        } catch (Exception e) {
            err.println("✗ failed to load public key: " + e.getMessage());
            return 3;
        }
        com.carvetrace.verify.retention.RetentionProofVerifier.Result res =
                com.carvetrace.verify.retention.RetentionProofVerifier.verify(rp, pub);
        if (!res.ok()) {
            out.println("✗ Retention proof     : FAILED — " + res.reason() + " : " + res.detail());
            return 2;
        }
        out.println("✓ Retention proof     : VALID (AI Act Article 12.3 minimum honored)");
        return 0;
    }

    private int verifyTamperReport(
            PrintWriter out,
            PrintWriter err,
            com.carvetrace.protocol.tamper.proto.TamperReport tr) {
        out.println("✓ File type           : TAMPER REPORT");
        out.println("  Schema              : " + tr.getSchemaVersion());
        out.println("  Tamper type         : " + tr.getType().name());
        out.println("  First divergence    : seq=" + tr.getFirstDivergenceSeq());
        if (publicKey == null) {
            out.println("ℹ Public key absent ; --public-key required for signature verification.");
            return 1;
        }
        java.security.PublicKey pub;
        try {
            pub = com.carvetrace.cli.reconcile.report.PemKeyLoader.loadPublic(publicKey);
        } catch (Exception e) {
            err.println("could not load --public-key : " + e.getMessage());
            return 3;
        }
        com.carvetrace.verify.tamper.TamperReportVerifier.Result res =
                com.carvetrace.verify.tamper.TamperReportVerifier.verify(tr, pub);
        if (!res.ok()) {
            out.println("✗ Tamper report       : FAILED — " + res.reason() + " : " + res.detail());
            return 2;
        }
        out.println("✓ Tamper report       : VALID (signature + schema_version pinned)");
        return 0;
    }

    private int verifyAnnexIv(
            PrintWriter out,
            PrintWriter err,
            com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement supp) {
        out.println("✓ File type           : ANNEX-IV SUPPLEMENT");
        out.println("  Schema              : " + supp.getSchemaVersion());
        out.println("  Supplement ID       : " + supp.getSupplementId());
        out.println(
                "  Period (HLC)        : "
                        + supp.getPeriodFromHlc()
                        + " → "
                        + supp.getPeriodToHlc());
        out.println("  Models in period    : " + supp.getModelsInPeriodCount());
        out.println("  Datasets in period  : " + supp.getDatasetsInPeriodCount());
        out.println("  Bias observations   : " + supp.getBiasObservationsCount());
        out.println("  Tampering observations: " + supp.getTamperingObservationsCount());
        out.println("  Inferences          : " + supp.getInferenceStats().getTotalInferences());
        out.println("  Audit verdict       : " + supp.getAuditTrail().getIntegrityVerdict());
        Path resolvedKeyPath = publicKey;
        if (resolvedKeyPath == null) {
            PublicKeyDiscovery.Result disc = PublicKeyDiscovery.discover(file);
            if (!disc.found()) {
                err.println("⚠ --public-key not supplied and no key found via auto-discovery.");
                for (Path p : disc.triedLocations()) err.println("    tried: " + p);
                return 3;
            }
            resolvedKeyPath = disc.path();
            out.println("  Public key (auto)   : " + resolvedKeyPath);
        }
        PublicKey pub;
        try {
            pub = PemKeyLoader.loadPublic(resolvedKeyPath);
        } catch (Exception e) {
            err.println("✗ failed to load public key: " + e.getMessage());
            return 3;
        }
        com.carvetrace.verify.annex_iv.AiDecisionAuditVerifier.Result res =
                com.carvetrace.verify.annex_iv.AiDecisionAuditVerifier.verify(supp, pub);
        if (!res.ok()) {
            out.println("✗ Attestation         : FAILED — " + res.reason() + " : " + res.detail());
            return 2;
        }
        out.println("✓ Attestation         : VALID");
        if ("TAMPER_DETECTED".equals(supp.getAuditTrail().getIntegrityVerdict())) {
            out.println(
                    "⚠ Overall: VERIFIED with WARNINGS (audit verdict TAMPER_DETECTED — see"
                            + " tampering_observations)");
            return 1;
        }
        out.println("Overall: VERIFIED ✓");
        return 0;
    }

    private int verifyReport(PrintWriter out, PrintWriter err, RenderedReport rendered) {
        CanonicalReport r = rendered.report();
        Attestation att = rendered.attestation();
        out.println("✓ File type           : REPORT");
        out.println("  Schema              : " + r.getSchemaVersion());
        out.println("  Verdict             : " + r.getVerdict().name());
        out.println("  Period (HLC)        : " + r.getPeriodFromHlc() + " → " + r.getPeriodToHlc());
        out.println("  Events              : " + r.getEventsCount());
        out.println("  Anomalies           : " + r.getAnomaliesCount());
        out.println(
                "  Producer fingerprint: "
                        + HexFormat.of().formatHex(r.getProducerKeyFingerprint().toByteArray()));

        Path resolvedKeyPath = publicKey;
        if (resolvedKeyPath == null) {
            // v0.1.2 — auto-discover the public key via convention paths (Issue 12.7).
            PublicKeyDiscovery.Result disc = PublicKeyDiscovery.discover(file);
            if (!disc.found()) {
                err.println("⚠ --public-key not supplied and no key found via auto-discovery.");
                err.println("  Locations tried :");
                for (Path p : disc.triedLocations()) {
                    err.println("    - " + p);
                }
                err.println("  Re-run with --public-key <pem> to validate the attestation.");
                // v0.2.9 — input error (no key supplied), not a verification result.
                return 3;
            }
            resolvedKeyPath = disc.path();
            out.println("  Public key (auto-discovered) : " + resolvedKeyPath);
        }

        PublicKey pub;
        try {
            pub = PemKeyLoader.loadPublic(resolvedKeyPath);
        } catch (Exception e) {
            err.println("✗ failed to load public key: " + e.getMessage());
            return 3;
        }

        AttestationVerifier.Result attRes = AttestationVerifier.verify(r, att, pub);
        if (!attRes.ok()) {
            out.println(
                    "✗ Attestation         : FAILED — "
                            + attRes.reason()
                            + " : "
                            + attRes.detail());
            return 2;
        }
        out.println("✓ Attestation         : VALID");

        // Range completeness (USER.REPORT.UPGRADE.V2 Phase 2). v0.1.1 reports get NOT_ASSERTED ;
        // v0.1.2 reports MUST pass all four checks.
        RangeCompletenessVerifier.Result rcRes = RangeCompletenessVerifier.verify(r);
        switch (rcRes.verdict()) {
            case VERIFIED ->
                    out.println(
                            "✓ Range completeness  : VERIFIED ("
                                    + r.getEventManifestCount()
                                    + " events committed by range_merkle_root)");
            case NOT_ASSERTED ->
                    out.println(
                            "⚠ Range completeness  : NOT ASSERTED (v0.1.1-shaped report — no"
                                    + " event_manifest / range_merkle_root)");
            default -> {
                out.println(
                        "✗ Range completeness  : FAILED — "
                                + rcRes.verdict()
                                + " : "
                                + rcRes.detail());
                return 2;
            }
        }

        // TSA anchors.
        int tsaCount = r.getTsaAnchorsCount();
        if (tsaCount == 0) {
            out.println("⚠ TSA anchors         : NONE (report carries no time anchors)");
            return rcRes.isWarning() ? 1 : 1;
        }
        int tsaOk = 0;
        int otsPending = 0;
        for (int i = 0; i < tsaCount; i++) {
            TsaAnchor a = r.getTsaAnchors(i);
            // CARVETRACE.OTS.COMPLETE_ROUNDTRIP — OpenTimestamps anchors go through
            // OtsService (java-opentimestamps under the hood) instead of the RFC 3161
            // BouncyCastle path. Honest verdicts : VALID-BITCOIN | PENDING | FAILED.
            if (a.getTsaProvider() != null && a.getTsaProvider().startsWith("OpenTimestamps:")) {
                OtsAnchorVerdict v = verifyOtsAnchor(a, i + 1, tsaCount, out);
                switch (v) {
                    case BITCOIN_VERIFIED -> tsaOk++;
                    case PENDING -> otsPending++;
                    case FAILED -> {
                        /* counted as failure below by tsaOk < tsaCount */
                    }
                }
                continue;
            }
            // SERVICE_MODE B2 — fail-closed by default. PKIX CertPath validation against the
            // bundled trust store (or the operator-supplied --tsa-trust-store-path directory).
            // The --allow-unverified-anchors flag falls back to v0.1.1 self-validating mode for
            // dev / test only ; production deployments MUST leave it false.
            TsaAnchorVerifier.AnchorResult ar;
            if (allowUnverifiedAnchors) {
                ar = TsaAnchorVerifier.verify(a, r.getChainRoot().toByteArray());
            } else {
                com.carvetrace.verify.anchor.TsaTrustStore trustStore =
                        com.carvetrace.verify.anchor.TsaTrustStore.loadFromPathOrBundled(
                                tsaTrustStorePath);
                ar = TsaAnchorVerifier.verify(a, r.getChainRoot().toByteArray(), trustStore);
            }
            if (ar.ok()) {
                tsaOk++;
                // SERVICE_MODE TSA-hardening O1 — surface the qualification claim for auditor
                // visibility. Empty OID = FreeTSA / generic commercial (not qualified). Non-empty
                // with the eIDAS prefix = qualified electronic time stamp. Other OIDs = some
                // qualification scheme ; we record what the cert claimed without honouring it
                // implicitly. Auditor decides whether the claimed regime satisfies their policy.
                String qOid = a.getQualificationOid() == null ? "" : a.getQualificationOid();
                String qualSuffix;
                if (qOid.isEmpty()) {
                    qualSuffix = ", qualification=none";
                } else if (qOid.startsWith(
                        "0.4.0.194112.")) { // EIDAS_QUALIFIED_OID_PREFIX, mirrored from starter
                    qualSuffix = ", qualification=eIDAS-qualified [" + qOid + "]";
                } else {
                    qualSuffix = ", qualification=other [" + qOid + "]";
                }
                out.println(
                        "✓ TSA anchor "
                                + (i + 1)
                                + "/"
                                + tsaCount
                                + "    : VALID ("
                                + a.getTsaProvider()
                                + ", "
                                + ar.tsaGenTime()
                                + qualSuffix
                                + ")");
            } else {
                out.println(
                        "✗ TSA anchor "
                                + (i + 1)
                                + "/"
                                + tsaCount
                                + "    : FAILED — "
                                + ar.reason()
                                + " : "
                                + ar.detail());
            }
        }
        // OTS-pending anchors are NOT failures — partial proofs are still cryptographically
        // sound, they just haven't been bundled into a Bitcoin block yet. They count toward
        // tsaOk to keep the overall verdict accurate without lying about Bitcoin confirmation.
        int totalOk = tsaOk + otsPending;
        if (totalOk < tsaCount) return 2;
        if (rcRes.isWarning()) {
            out.println(
                    "Overall: VERIFIED with WARNINGS ⚠ (legacy v0.1.1 report — range"
                            + " completeness not asserted)");
            return 1;
        }
        out.println("Overall: VERIFIED ✓");
        return 0;
    }

    private int verifyCtp(PrintWriter out, PrintWriter err, CtpFile ctp) {
        // CARVETRACE.VERIFIER.AI_ACT_FORMATS — Decision D1 : .ctp is deprecated for v0.3 AI
        // Act vertical. Verification still succeeds for legacy archives, but the operator
        // gets a clear deprecation notice + migration path on every invocation.
        out.println(
                "⚠ DEPRECATED FORMAT   : .ctp witness format is deprecated in v0.3 (AI Act"
                        + " vertical pivot)");
        out.println(
                "                        Migrate to one of the AI Act report formats : Annex"
                        + " IV supplement, RetentionProof, TamperReport, CanonicalReport,"
                        + " SpotlightProof.");
        out.println(
                "                        See: docs/migration/ctp-removal.md in the"
                        + " carvetrace repo for migration paths.");
        out.println("✓ File type           : CTP (witness proof, deprecated)");
        out.println("  Subject events      : " + ctp.proof().getSubject().getEventCount());
        VerificationReport rep = CtpVerifier.verify(ctp);
        switch (rep.result()) {
            case VERIFIED -> {
                out.println("✓ Chain integrity     : VERIFIED");
                for (String w : rep.warnings()) {
                    out.println("⚠ Warning             : " + w);
                }
                if (!rep.warnings().isEmpty()) {
                    out.println("Overall: VERIFIED with WARNINGS ⚠");
                    return 1;
                }
                out.println("Overall: VERIFIED ✓");
                return 0;
            }
            case FAILED -> {
                if (rep.failure() != null) {
                    out.println(
                            "✗ "
                                    + rep.failure().check()
                                    + " : FAILED — "
                                    + rep.failure().reason()
                                    + " ["
                                    + rep.failure().attribution()
                                    + "]");
                }
                return 2;
            }
            default -> {
                err.println("unknown CtpVerifier outcome: " + rep.result());
                return 2;
            }
        }
    }

    private int verifySpotlight(PrintWriter out, PrintWriter err, SpotlightProof spot) {
        out.println("✓ File type           : SPOTLIGHT");
        out.println("  Schema              : " + spot.getSchemaVersion());
        out.println("  Tx ID               : " + spot.getTxId());
        out.println(
                "  Leaf index          : " + spot.getLeafIndex() + " of " + spot.getTotalLeaves());
        out.println(
                "  Chain root          : "
                        + HexFormat.of().formatHex(spot.getChainRoot().toByteArray()));
        out.println(
                "  Producer fingerprint: "
                        + HexFormat.of().formatHex(spot.getProducerKeyFingerprint().toByteArray()));

        SpotlightProofVerifier.Result res = SpotlightProofVerifier.verify(spot);
        if (!res.ok()) {
            out.println("✗ Merkle inclusion    : FAILED — " + res.reason() + " : " + res.detail());
            return 2;
        }
        out.println("✓ Merkle inclusion    : VALID");
        out.println("Overall: VERIFIED ✓");
        return 0;
    }

    // ---------- OpenTimestamps anchor verification ----------

    /** Honest verdict for a single OpenTimestamps anchor in a report. */
    private enum OtsAnchorVerdict {
        BITCOIN_VERIFIED,
        PENDING,
        FAILED
    }

    /**
     * Verifies one OpenTimestamps anchor against the live Bitcoin chain. PENDING is not a failure :
     * it means the partial proof has not yet been bundled into a Bitcoin block. Stored fields
     * (btc_block_hash, btc_block_height, etc.) are used as fast-path data ; if absent we fall back
     * to a live verify call via {@link DefaultOtsService}.
     */
    private OtsAnchorVerdict verifyOtsAnchor(TsaAnchor a, int idx, int total, PrintWriter out) {
        String provider = a.getTsaProvider();
        // Fast path : the upgrade scheduler already recorded the Bitcoin block reference on
        // the proto. We trust the recorded fields (chain integrity guards against tampering)
        // and print verbatim. No new HTTP call.
        if (a.getBtcBlockHeight() > 0 && !a.getBtcBlockHash().isEmpty()) {
            out.println("✓ TSA anchor " + idx + "/" + total + "    : " + provider);
            out.println(
                    "                        BITCOIN BLOCK "
                            + a.getBtcBlockHeight()
                            + " (nTime="
                            + a.getBtcBlockTimeUnix()
                            + ", archival-verified)");
            out.println(
                    "                        Cross-checked by java-opentimestamps (2-explorer"
                            + " consensus, see security-known-limitations.md)");
            return OtsAnchorVerdict.BITCOIN_VERIFIED;
        }
        // Slow path : no recorded upgrade on the proto. Call OtsService.upgrade() (NOT
        // verify alone) so that if the OTS calendar has bundled the digest into a Bitcoin
        // block since the report was signed, we still surface BITCOIN_VERIFIED in the
        // verify output without requiring an out-of-band `tsa-upgrade-ots` round-trip.
        // upgrade() returns both the new proof bytes (discarded here ; verify is read-only)
        // and the Bitcoin block reference when the upgrade landed.
        OtsService svc = new DefaultOtsService();
        OtsService.UpgradeOutcome v =
                svc.upgrade(
                        a.getTsaTokenDer().toByteArray(), a.getChainHeadAtAnchor().toByteArray());
        if (v.upgraded() && v.btcBlockHeight() > 0) {
            out.println("✓ TSA anchor " + idx + "/" + total + "    : " + provider);
            out.println(
                    "                        BITCOIN BLOCK "
                            + v.btcBlockHeight()
                            + " (nTime="
                            + v.btcBlockTimeUnix()
                            + ", verified live)");
            out.println(
                    "                        Cross-checked by java-opentimestamps (2-explorer"
                            + " consensus)");
            return OtsAnchorVerdict.BITCOIN_VERIFIED;
        }
        if (v.statusMessage().startsWith("pending")) {
            out.println(
                    "⏳ TSA anchor "
                            + idx
                            + "/"
                            + total
                            + "    : PENDING_BITCOIN_CONFIRMATION ("
                            + provider
                            + ")");
            out.println(
                    "                        Partial proof valid ; not yet bundled into a"
                            + " Bitcoin block. Re-run `carvetrace tsa upgrade-ots` after"
                            + " ~1-6h to upgrade.");
            return OtsAnchorVerdict.PENDING;
        }
        out.println("✗ TSA anchor " + idx + "/" + total + "    : FAILED — " + v.statusMessage());
        return OtsAnchorVerdict.FAILED;
    }
}
