/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.annexiv;

import com.carvetrace.cli.reconcile.carve.RocksDbCarveDataReader;
import com.carvetrace.cli.reconcile.report.CanonicalReportFromReconcileAdapter;
import com.carvetrace.cli.reconcile.report.PemKeyLoader;
import com.carvetrace.cli.report.EventTypeClassifier;
import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.BiasMonitoringEvent;
import com.carvetrace.protocol.ai.proto.DatasetReferenceEvent;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.protocol.annex_iv.proto.AuditTrailIntegrity;
import com.carvetrace.protocol.annex_iv.proto.BiasMonitoringSummary;
import com.carvetrace.protocol.annex_iv.proto.DatasetReferenceSummary;
import com.carvetrace.protocol.annex_iv.proto.HumanOversightStatistics;
import com.carvetrace.protocol.annex_iv.proto.InferenceStatistics;
import com.carvetrace.protocol.annex_iv.proto.ModelRegistrationSummary;
import com.carvetrace.protocol.annex_iv.proto.TamperingObservation;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.evidence_ai.proto.ModelRegistrationEvent;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.verify.MerkleTree;
import com.carvetrace.verify.annex_iv.AiDecisionAuditBuilder;
import com.carvetrace.verify.annex_iv.AiDecisionAuditSigner;
import com.google.protobuf.ByteString;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace ai-act-report} — generate a signed {@code AnnexIvAuditTrailSupplement} over a
 * producer's chain period. CARVETRACE.AI_ACT.ANNEX_IV_REPORT Phase 3.
 *
 * <p>HONEST SCOPE NOTICE : this command produces the SECTION of an AI Act Annex IV documentation
 * that CarveTrace can attest cryptographically (system list, dataset list, oversight stats, audit
 * trail integrity). The narrative sections (system description, intended purpose, risk-management
 * methodology) MUST be authored by the operator. CarveTrace provides the cryptographically signed
 * audit-trail evidence that complements your Annex IV documentation ; it does NOT produce the full
 * Annex IV file.
 */
@Command(
        name = "decision-audit-report",
        // CARVETRACE.V04.REBRAND Phase 3 — generic name primary, two historical aliases.
        // "ai-act-report" was the v0.3-intermediate shipped name ; "annex-iv-supplement" is
        // the original v0.3 name. Deprecation WARN differentiation lives in
        // CarveTraceCli.main() per command.
        aliases = {"ai-act-report", "annex-iv-supplement"},
        description =
                "Generate a signed AI decision audit report covering a period of the producer's"
                        + " chain. The output is the audit-trail SECTION of an operator-authored"
                        + " AI Act Annex IV file (or equivalent framework deliverable) ;"
                        + " CarveTrace does not produce the full Annex IV."
                        + " (Aliases: 'ai-act-report' [deprecated v0.4], 'annex-iv-supplement'"
                        + " [deprecated v0.3], both removed in v0.5 ; Sunset 2027-01-01.)",
        mixinStandardHelpOptions = true)
public class AiDecisionAuditReportCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(names = "--carve-data", required = true, description = "RocksDB data dir.")
    Path carveData;

    @Option(names = "--producer-id", defaultValue = "default")
    String producerId;

    @Option(names = "--producer-display-name", defaultValue = "")
    String producerDisplayName;

    @Option(names = "--operator-org-id", defaultValue = "")
    String operatorOrgId;

    @Option(names = "--shard-id", defaultValue = "0")
    int shardId;

    @Option(names = "--source-name", defaultValue = "")
    String sourceName;

    @Option(names = "--since", description = "ISO-8601 instant — only events with hlc >= since.")
    String sinceStr;

    @Option(names = "--until", description = "ISO-8601 instant — only events with hlc <= until.")
    String untilStr;

    @Option(names = "--signing-key", required = true, description = "PKCS#8 PEM EC private key.")
    Path signingKey;

    @Option(names = "--output", required = true, description = "Output path.")
    Path output;

    @Option(
            names = "--format",
            description = "html | pdf | markdown | json | proto (default: pdf)",
            defaultValue = "pdf")
    String format;

    @Option(names = "--read-only", description = "Open RocksDB read-only (default: secondary).")
    boolean readOnly;

    @Option(
            names = "--tsa-anchors-dir",
            description = "Directory of .tsaa proto files to embed (TSA anchors).")
    Path tsaAnchorsDir;

    @Option(
            names = "--low-confidence-threshold",
            defaultValue = "0.5",
            description = "AI inference confidence below this counts as low-confidence.")
    double lowConfidenceThreshold;

    @Option(names = "--supplement-id", defaultValue = "")
    String supplementId;

    @Option(
            names = "--parent-canonical-hash",
            defaultValue = "",
            description =
                    "Hex of the parent CanonicalReport canonical_hash (binds the supplement"
                            + " to a specific periodic report).")
    String parentCanonicalHashHex;

    @Option(
            names = "--track-emission",
            description =
                    "After writing the report, append a ReportEmittedEvent to the chain so"
                            + " /reports/history can list this report. Requires the live producer"
                            + " writer to be stopped (RocksDB single-writer constraint).")
    boolean trackEmission;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        if (!Files.isDirectory(carveData)) {
            err.println("carve-data dir not found: " + carveData);
            return 3;
        }
        Optional<Instant> since;
        Optional<Instant> until;
        try {
            since =
                    sinceStr == null || sinceStr.isBlank()
                            ? Optional.empty()
                            : Optional.of(Instant.parse(sinceStr));
            until =
                    untilStr == null || untilStr.isBlank()
                            ? Optional.empty()
                            : Optional.of(Instant.parse(untilStr));
        } catch (DateTimeParseException e) {
            err.println("--since / --until must be ISO-8601: " + e.getMessage());
            return 3;
        }
        try {
            return doRun(out, err, since, until);
        } catch (Exception e) {
            err.println("ai-act-report failed: " + e.getMessage());
            return 3;
        }
    }

    private int doRun(
            PrintWriter out, PrintWriter err, Optional<Instant> since, Optional<Instant> until)
            throws Exception {
        PrivateKey priv = PemKeyLoader.loadPrivate(signingKey);
        PublicKey pub = PemKeyLoader.publicFromPrivate(priv);
        byte[] fingerprint = PemKeyLoader.fingerprintOf(pub);
        String fmt = format.toLowerCase(Locale.ROOT);
        if (!List.of("html", "pdf", "markdown", "json", "proto").contains(fmt)) {
            err.println("unknown --format: " + format);
            return 3;
        }

        // Walk the chain, classify each event, accumulate the 6 sections.
        long minHlc = Long.MAX_VALUE;
        long maxHlc = Long.MIN_VALUE;
        long totalEvents = 0;
        EventHash lastSeenHash = null;
        EventHash firstParent = null;
        long firstSeq = 0;
        long lastSeq = 0;
        byte[] lastEventHash = new byte[32];
        List<byte[]> eventHashLeaves = new ArrayList<>();
        List<ModelRegistrationSummary> models = new ArrayList<>();
        List<DatasetReferenceSummary> datasets = new ArrayList<>();
        List<BiasMonitoringSummary> biases = new ArrayList<>();
        List<TamperingObservation> tamperings = new ArrayList<>();
        long inferenceCount = 0;
        long inferenceLowConfidence = 0;
        double inferenceConfidenceSum = 0.0;
        Map<String, Long> inferencesByModel = new LinkedHashMap<>();
        Map<String, Long> decisionsByOutcome = new LinkedHashMap<>();
        long inferencesWithOversight = 0;
        long oversightApprove = 0;
        long oversightOverride = 0;
        long oversightReject = 0;
        Set<String> distinctReviewers = new HashSet<>();

        // CARVETRACE.UI.PROD_GRADE_ESSENTIAL — biometric + operator stat accumulators
        long biometricTotal = 0;
        long biometricWithOversight = 0;
        long biometricRealTimePublic = 0;
        Map<String, Long> biometricByOutcome = new LinkedHashMap<>();
        Map<String, Long> biometricByModality = new LinkedHashMap<>();
        Map<String, Long> biometricByRefDb = new LinkedHashMap<>();
        Set<String> distinctMatcherHashes = new HashSet<>();

        long sessionTotal = 0;
        long sessionWithOperator = 0;
        long sessionWithoutOperator = 0;
        Map<String, Long> sessionsByOperatorType = new LinkedHashMap<>();
        Map<String, Long> sessionsByOperatorPseudonym = new LinkedHashMap<>();

        RocksDbCarveDataReader.OpenMode mode =
                readOnly
                        ? RocksDbCarveDataReader.OpenMode.READ_ONLY
                        : RocksDbCarveDataReader.OpenMode.SECONDARY;
        try (RocksDbCarveDataReader reader =
                new RocksDbCarveDataReader(carveData, "<no-tx-id>", mode)) {
            Iterator<RocksDbCarveDataReader.IndexedCarveEvent> it = reader.events(since, until);
            while (it.hasNext()) {
                RocksDbCarveDataReader.IndexedCarveEvent ix = it.next();
                CarveEvent e = ix.event();
                if (e.hlc() < minHlc) minHlc = e.hlc();
                if (e.hlc() > maxHlc) maxHlc = e.hlc();
                totalEvents++;
                if (lastSeenHash != null && !lastSeenHash.equals(e.parentHash())) {
                    // Chain-link tampering observed.
                    tamperings.add(
                            TamperingObservation.newBuilder()
                                    .setDetectedAtHlc(e.hlc())
                                    .setDetectionType("chain_link_broken")
                                    .setFirstDivergenceSeq(ix.chainPosition())
                                    .setResolved(false)
                                    .build());
                }
                lastSeenHash = e.hash();
                lastEventHash = e.hash().toByteArray();
                if (firstParent == null) {
                    firstParent = e.parentHash();
                    firstSeq = ix.chainPosition();
                }
                lastSeq = ix.chainPosition();
                eventHashLeaves.add(lastEventHash);

                String type = EventTypeClassifier.DEFAULT.classify(e.schemaHash(), e.payload());
                switch (type) {
                    case "ai.model.registration" -> {
                        ModelRegistrationEvent mr = ModelRegistrationEvent.parseFrom(e.payload());
                        models.add(
                                ModelRegistrationSummary.newBuilder()
                                        .setRegistrationEventHash(
                                                ByteString.copyFrom(lastEventHash))
                                        .setModelId(mr.getModelId())
                                        .setModelVersion(mr.getVersion())
                                        .setModelVersionHash(mr.getModelHash())
                                        .setApplicableToDomain(mr.getApplicableToDomain())
                                        .setEffectiveFromHlc(mr.getEffectiveFromHlc())
                                        .setEffectiveUntilHlc(mr.getEffectiveUntilHlc())
                                        .setRegistrationStatus(mr.getRegistrationStatus())
                                        .build());
                    }
                    case "ai.dataset.reference" -> {
                        DatasetReferenceEvent dr = DatasetReferenceEvent.parseFrom(e.payload());
                        datasets.add(
                                DatasetReferenceSummary.newBuilder()
                                        .setReferenceEventHash(ByteString.copyFrom(lastEventHash))
                                        .setDatasetId(dr.getDatasetId())
                                        .setDatasetVersion(dr.getDatasetVersion())
                                        .setDatasetHash(dr.getDatasetHash())
                                        .setDatasetRole(dr.getDatasetRole())
                                        .setContainsPersonalData(dr.getContainsPersonalData())
                                        .build());
                    }
                    case "ai.bias.monitoring" -> {
                        BiasMonitoringEvent bm = BiasMonitoringEvent.parseFrom(e.payload());
                        int within = 0;
                        for (var m : bm.getMetricsList()) if (m.getWithinThreshold()) within++;
                        biases.add(
                                BiasMonitoringSummary.newBuilder()
                                        .setMonitoringEventHash(ByteString.copyFrom(lastEventHash))
                                        .setModelId(bm.getModelId())
                                        .setMonitoringPeriodFromHlc(bm.getMonitoringPeriodFromHlc())
                                        .setMonitoringPeriodToHlc(bm.getMonitoringPeriodToHlc())
                                        .setMetricsCount(bm.getMetricsCount())
                                        .setWithinThresholdCount(within)
                                        .setActionTaken(bm.getActionTaken())
                                        .build());
                    }
                    case "ai.inference" -> {
                        AiInferenceEvent ai = AiInferenceEvent.parseFrom(e.payload());
                        inferenceCount++;
                        inferenceConfidenceSum += ai.getConfidence();
                        if (ai.getConfidence() < lowConfidenceThreshold) inferenceLowConfidence++;
                        String mid = ai.getModelId().isEmpty() ? "<unknown>" : ai.getModelId();
                        inferencesByModel.merge(mid, 1L, Long::sum);
                        String dec = ai.getDecision().isEmpty() ? "<unknown>" : ai.getDecision();
                        decisionsByOutcome.merge(dec, 1L, Long::sum);
                    }
                    case "ai.oversight.review" -> {
                        // Could be the proto HumanOversightEvent or the text-format
                        // OversightEmitter payload. Try proto first.
                        boolean parsed = false;
                        try {
                            HumanOversightEvent ho = HumanOversightEvent.parseFrom(e.payload());
                            if (ho.getInferenceEventHash().size() == 32) {
                                inferencesWithOversight++;
                                switch (ho.getAction().getNumber()) {
                                    case 1 -> oversightApprove++;
                                    case 2 -> oversightOverride++;
                                    case 3 -> oversightReject++;
                                    default -> {}
                                }
                                if (ho.getReviewerKeyFingerprint().size() == 32) {
                                    distinctReviewers.add(
                                            bytesToHex(
                                                    ho.getReviewerKeyFingerprint().toByteArray()));
                                }
                                parsed = true;
                            }
                        } catch (Exception ignored) {
                            // fall through to text parse below
                        }
                        if (!parsed) {
                            // OversightEmitter text format. We can't easily parse the action
                            // enum from text without complex parsing ; just count as an
                            // oversight occurrence without action distribution.
                            inferencesWithOversight++;
                        }
                    }
                    case "ai.biometric.match" -> {
                        com.carvetrace.protocol.ai.proto.BiometricMatchEvent bme =
                                com.carvetrace.protocol.ai.proto.BiometricMatchEvent.parseFrom(
                                        e.payload());
                        biometricTotal++;
                        biometricByOutcome.merge(bme.getOutcome().name(), 1L, Long::sum);
                        if (!bme.getInputModality().isEmpty()) {
                            biometricByModality.merge(bme.getInputModality(), 1L, Long::sum);
                        }
                        if (!bme.getReferenceDatabaseId().isEmpty()) {
                            biometricByRefDb.merge(bme.getReferenceDatabaseId(), 1L, Long::sum);
                        }
                        if (bme.getDecisionReferencedOversight().size() == 32) {
                            biometricWithOversight++;
                        }
                        if (bme.getRealTimeInPublic()) biometricRealTimePublic++;
                        if (bme.getModelVersionHash().size() == 32) {
                            distinctMatcherHashes.add(
                                    bytesToHex(bme.getModelVersionHash().toByteArray()));
                        }
                    }
                    case "ai.session.started" -> {
                        com.carvetrace.protocol.ai.proto.AiSessionEvent envelope =
                                com.carvetrace.protocol.ai.proto.AiSessionEvent.parseFrom(
                                        e.payload());
                        if (envelope.getEventCase()
                                == com.carvetrace.protocol.ai.proto.AiSessionEvent.EventCase
                                        .STARTED) {
                            sessionTotal++;
                            com.carvetrace.protocol.ai.proto.AiSessionStarted started =
                                    envelope.getStarted();
                            if (started.hasOperator()) {
                                sessionWithOperator++;
                                com.carvetrace.protocol.ai.proto.OperatorIdentity op =
                                        started.getOperator();
                                sessionsByOperatorType.merge(op.getType().name(), 1L, Long::sum);
                                if (!op.getOperatorPseudonym().isEmpty()) {
                                    sessionsByOperatorPseudonym.merge(
                                            op.getOperatorPseudonym(), 1L, Long::sum);
                                }
                            } else {
                                sessionWithoutOperator++;
                            }
                        }
                    }
                    default -> {
                        // unknown / unclassified event — ignored for statistical sections
                    }
                }
            }
        }
        if (totalEvents == 0) {
            err.println("no events in the requested period");
            return 3;
        }
        byte[] preChainHead = firstParent != null ? firstParent.toByteArray() : new byte[32];
        byte[] rangeRoot = MerkleTree.computeRoot(eventHashLeaves);

        AuditTrailIntegrity audit =
                AuditTrailIntegrity.newBuilder()
                        .setRangeMerkleRoot(ByteString.copyFrom(rangeRoot))
                        .setRangeFirstSeq(firstSeq)
                        .setRangeLastSeq(lastSeq)
                        .setPreRangeChainHead(ByteString.copyFrom(preChainHead))
                        .setPostRangeChainHead(ByteString.copyFrom(lastEventHash))
                        .setChainRootAtGeneration(ByteString.copyFrom(lastEventHash))
                        .setTotalEventsInPeriod(totalEvents)
                        .setIntegrityVerdict(tamperings.isEmpty() ? "VERIFIED" : "TAMPER_DETECTED")
                        .build();

        double avgConfidence = inferenceCount == 0 ? 0.0 : inferenceConfidenceSum / inferenceCount;
        InferenceStatistics.Builder isb =
                InferenceStatistics.newBuilder()
                        .setTotalInferences(inferenceCount)
                        .setAvgConfidenceScore(avgConfidence)
                        .setLowConfidenceCount((int) inferenceLowConfidence);
        inferencesByModel.forEach(isb::putInferencesByModel);
        decisionsByOutcome.forEach(isb::putDecisionsByOutcome);

        double oversightRatio =
                inferenceCount == 0 ? 0.0 : 100.0 * inferencesWithOversight / inferenceCount;
        HumanOversightStatistics.Builder hosb =
                HumanOversightStatistics.newBuilder()
                        .setTotalInferencesInPeriod(inferenceCount)
                        .setInferencesWithOversight(inferencesWithOversight)
                        .setOversightActionsApprove(oversightApprove)
                        .setOversightActionsOverride(oversightOverride)
                        .setOversightActionsReject(oversightReject)
                        .setOversightRatioPercent(oversightRatio);
        distinctReviewers.forEach(hosb::addDistinctReviewerFingerprints);

        List<TsaAnchor> tsaAnchors =
                tsaAnchorsDir != null
                        ? CanonicalReportFromReconcileAdapter.loadAnchorsFromDir(tsaAnchorsDir)
                        : List.of();

        // Build BiometricMatchStatistics + OperatorActivityStatistics (only populated when
        // chain contained those events ; default-zero otherwise).
        com.carvetrace.protocol.annex_iv.proto.BiometricMatchStatistics.Builder biometricStatsB =
                com.carvetrace.protocol.annex_iv.proto.BiometricMatchStatistics.newBuilder()
                        .setTotalMatches(biometricTotal)
                        .setMatchesWithOversight(biometricWithOversight)
                        .setRealTimeInPublicCount(biometricRealTimePublic);
        biometricByOutcome.forEach(biometricStatsB::putMatchesByOutcome);
        biometricByModality.forEach(biometricStatsB::putMatchesByModality);
        biometricByRefDb.forEach(biometricStatsB::putMatchesByReferenceDatabase);
        distinctMatcherHashes.forEach(biometricStatsB::addDistinctMatcherModelHashes);

        double identCov = sessionTotal == 0 ? 0.0 : 100.0 * sessionWithOperator / sessionTotal;
        com.carvetrace.protocol.annex_iv.proto.OperatorActivityStatistics.Builder operatorStatsB =
                com.carvetrace.protocol.annex_iv.proto.OperatorActivityStatistics.newBuilder()
                        .setTotalSessions(sessionTotal)
                        .setSessionsWithIdentifiedOperator(sessionWithOperator)
                        .setSessionsWithoutIdentifiedOperator(sessionWithoutOperator)
                        .setIdentificationCoveragePercent(identCov);
        sessionsByOperatorType.forEach(operatorStatsB::putSessionsByOperatorType);
        sessionsByOperatorPseudonym.forEach(operatorStatsB::putSessionsByOperatorPseudonym);

        long now = System.currentTimeMillis();
        AiDecisionAuditBuilder ab =
                new AiDecisionAuditBuilder()
                        .supplementId(
                                supplementId.isEmpty()
                                        ? UUID.randomUUID().toString()
                                        : supplementId)
                        .generatedAt(now, toUtc(now))
                        .period(minHlc, maxHlc, toUtc(minHlc), toUtc(maxHlc))
                        .producerContext(
                                producerId,
                                producerDisplayName,
                                operatorOrgId,
                                shardId,
                                fingerprint,
                                sourceName.isEmpty()
                                        ? carveData.getFileName().toString()
                                        : sourceName)
                        .modelsInPeriod(models)
                        .datasetsInPeriod(datasets)
                        .biasObservations(biases)
                        .tamperingObservations(tamperings)
                        .oversightStats(hosb.build())
                        .auditTrail(audit)
                        .inferenceStats(isb.build())
                        .biometricStats(biometricStatsB.build())
                        .operatorStats(operatorStatsB.build())
                        .tsaAnchors(tsaAnchors);
        byte[] parentHash = hexToBytes(parentCanonicalHashHex);
        if (parentHash.length == 32) ab.parentCanonicalHash(parentHash);
        else if (parentHash.length > 0) {
            err.println(
                    "--parent-canonical-hash must decode to 32 bytes (got "
                            + parentHash.length
                            + ")");
            return 3;
        }

        AnnexIvAuditTrailSupplement unsigned = ab.build();
        Attestation att = AiDecisionAuditSigner.sign(unsigned, priv, fingerprint);
        AnnexIvAuditTrailSupplement signed = unsigned.toBuilder().setAttestation(att).build();

        byte[] rendered = render(fmt, signed);
        Files.write(output, rendered);
        out.println(
                "AnnexIvAuditTrailSupplement written : models="
                        + models.size()
                        + " datasets="
                        + datasets.size()
                        + " bias="
                        + biases.size()
                        + " inferences="
                        + inferenceCount
                        + " verdict="
                        + audit.getIntegrityVerdict()
                        + " → "
                        + output);

        if (trackEmission) {
            try {
                com.carvetrace.protocol.event.EventHash trackingHash =
                        com.carvetrace.cli.aiact.ReportEmissionTracker.emit(
                                carveData,
                                signingKey,
                                producerId,
                                shardId,
                                "annex-iv-supplement",
                                att.getCanonicalHash().toByteArray(),
                                output,
                                fmt,
                                signed.getPeriodFromHlc(),
                                signed.getPeriodToHlc(),
                                "",
                                false,
                                rendered.length);
                out.println("ReportEmittedEvent tracked : " + trackingHash.toHex());
            } catch (Exception e) {
                err.println("warning : --track-emission failed (continuing) : " + e.getMessage());
            }
        }
        return 0;
    }

    private static byte[] render(String fmt, AnnexIvAuditTrailSupplement s) {
        // Default proto-binary output ; the 4 rendered formats live in carvetrace-verify
        // (annex_iv/render) and are wired here via reflection so this module avoids a
        // compile-time dep when those renderers aren't yet on the classpath.
        if ("proto".equals(fmt)) return s.toByteArray();
        return tryRender(fmt, s).orElseGet(s::toByteArray);
    }

    private static Optional<byte[]> tryRender(String fmt, AnnexIvAuditTrailSupplement s) {
        String cls =
                switch (fmt) {
                    case "html" ->
                            "com.carvetrace.verify.annex_iv.render.AiDecisionAuditHtmlRenderer";
                    case "pdf" ->
                            "com.carvetrace.verify.annex_iv.render.AiDecisionAuditPdfRenderer";
                    case "markdown" ->
                            "com.carvetrace.verify.annex_iv.render.AiDecisionAuditMarkdownRenderer";
                    case "json" ->
                            "com.carvetrace.verify.annex_iv.render.AiDecisionAuditJsonRenderer";
                    default -> null;
                };
        if (cls == null) return Optional.empty();
        try {
            Class<?> c = Class.forName(cls);
            var m = c.getMethod("render", AnnexIvAuditTrailSupplement.class);
            return Optional.of((byte[]) m.invoke(null, s));
        } catch (ClassNotFoundException nf) {
            return Optional.empty();
        } catch (Exception e) {
            throw new IllegalStateException("renderer " + cls + " failed: " + e.getMessage(), e);
        }
    }

    static String toUtc(long hlc) {
        return DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(hlc));
    }

    private static byte[] hexToBytes(String hex) {
        if (hex == null || hex.isBlank()) return new byte[0];
        String clean = hex.trim().toLowerCase(Locale.ROOT);
        if (clean.startsWith("0x")) clean = clean.substring(2);
        if (clean.length() % 2 != 0) return new byte[0];
        byte[] out = new byte[clean.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static String bytesToHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }
}
