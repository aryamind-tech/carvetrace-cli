/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.AiEvidenceAuditRequestDto;
import com.carvetrace.cli.server.dto.AiEvidenceAuditResultDto;
import com.carvetrace.cli.server.persistence.EnvelopeLogReader;
import com.carvetrace.protocol.ai.proto.AiInferenceEvent;
import com.carvetrace.protocol.ai.proto.AiSessionStarted;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.verify.article12.AiEvidenceCoverageBuilder;
import com.carvetrace.verify.article12.AiEvidenceCoverageReportSigner;
import com.google.protobuf.ByteString;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Service;

/**
 * CARVETRACE.UI.PROD_GRADE_ESSENTIAL F3 + CARVETRACE.V04.REBRAND — on-demand AI evidence coverage
 * audit (formerly framed as "Article 12 coverage audit" pre-v0.4 rebrand ; the Article 12 / Annex
 * IV mapping is now secondary metadata inside the report, surfaced via {@code
 * FrameworkMapping.Article12Mapping}). Walks the chain over a requested period, counts/samples
 * events for each article subsection, builds + signs a {@link AiEvidenceCoverageReport} (the v0.3
 * proto type alias retained for wire-format compatibility per Phase 1), persists the proto-binary
 * in-memory keyed by canonical hash, and returns the verdict structure for the UI.
 */
@Service
public class AiEvidenceAuditService {

    private static final HexFormat HEX = HexFormat.of();

    private final CarveTraceProperties props;
    private final ProducerSigningKeyService signing;
    private final Map<String, byte[]> reportStore = new ConcurrentHashMap<>();

    public AiEvidenceAuditService(CarveTraceProperties props, ProducerSigningKeyService signing) {
        this.props = props;
        this.signing = signing;
    }

    public AiEvidenceAuditResultDto run(AiEvidenceAuditRequestDto req) throws Exception {
        long fromHlc = req.fromHlc();
        long toHlc = req.toHlc() == 0 ? Long.MAX_VALUE : req.toHlc();
        List<String> articles =
                req.articles() == null || req.articles().isEmpty()
                        ? AiEvidenceCoverageBuilder.ALL_ARTICLES
                        : req.articles().contains("all")
                                ? AiEvidenceCoverageBuilder.ALL_ARTICLES
                                : req.articles();

        // Chain walk : count + sample evidence event hashes for each article-relevant schema.
        Map<String, List<String>> evidence = new LinkedHashMap<>();
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (String a : articles) {
            evidence.put(a, new ArrayList<>());
            counts.put(a, 0);
        }
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                CarveEvent ev = it.next();
                if (ev.hlc() < fromHlc || ev.hlc() > toHlc) continue;
                String hashHex = HEX.formatHex(ev.hash().toByteArray());
                attributeToArticle(ev, hashHex, counts, evidence);
            }
        }

        // Build verdicts.
        List<ArticleVerdict> verdicts = new ArrayList<>();
        for (String a : articles) {
            int n = counts.get(a);
            List<String> sample = evidence.get(a).stream().limit(3).toList();
            String verdict = n > 0 ? "COVERED" : "GAP";
            String mechanism = mechanismFor(a);
            String reco = n > 0 ? "" : recommendationFor(a);
            ArticleVerdict.Builder vb =
                    ArticleVerdict.newBuilder()
                            .setArticleReference(a)
                            .setVerdict(verdict)
                            .setMechanism(mechanism)
                            .setEventsCount(n)
                            .setRecommendation(reco);
            for (String h : sample) vb.addEvidenceEventHashes(ByteString.copyFrom(HEX.parseHex(h)));
            verdicts.add(vb.build());
        }

        // Build report envelope.
        byte[] fingerprint = signing.fingerprint();
        AiEvidenceCoverageBuilder builder =
                new AiEvidenceCoverageBuilder()
                        .producerId(props.getProducerId())
                        .producerKeyFingerprint(fingerprint)
                        .period(req.fromHlc(), req.toHlc())
                        .generatedAtHlc(System.currentTimeMillis());
        verdicts.forEach(builder::verdict);
        AiEvidenceCoverageReport unsigned = builder.build();

        // Sign.
        Attestation att =
                AiEvidenceCoverageReportSigner.sign(unsigned, signing.privateKey(), fingerprint);
        AiEvidenceCoverageReport signed = unsigned.toBuilder().setAttestation(att).build();

        // Persist proto-binary.
        String canonicalHex = HEX.formatHex(att.getCanonicalHash().toByteArray());
        byte[] protoBytes = signed.toByteArray();
        reportStore.put(canonicalHex, protoBytes);

        // Optionally write to disk if reports dir configured.
        Path persistedAt = null;
        try {
            String dir = props.getReportsDir();
            if (dir != null && !dir.isEmpty()) {
                Path p =
                        Path.of(
                                dir,
                                "article-12-coverage-" + canonicalHex.substring(0, 16) + ".pb");
                Files.createDirectories(p.getParent());
                Files.write(p, protoBytes);
                persistedAt = p;
            }
        } catch (Exception ignored) {
            // best-effort persistence ; in-memory store is authoritative
        }

        // Emit ReportEmittedEvent (best-effort). Skipped when signing key not loaded or
        // when chain-write fails (live writer holding the RocksDB lock). The audit result
        // itself is unaffected.
        if (signing.isLoaded() && req.tsaAnchorNow()) {
            try {
                com.carvetrace.cli.aiact.ReportEmissionTracker.emit(
                        Path.of(props.getDataPath()),
                        Path.of(props.getSigningKeyPath()),
                        props.getProducerId(),
                        props.getShardId(),
                        "article-12-coverage",
                        att.getCanonicalHash().toByteArray(),
                        persistedAt == null ? Path.of("/dev/null") : persistedAt,
                        "proto",
                        req.fromHlc(),
                        req.toHlc(),
                        "",
                        false,
                        protoBytes.length);
            } catch (Exception ignored) {
                // best-effort ; the audit result is independent of chain-trace success
            }
        }

        // Convert to DTO.
        List<AiEvidenceAuditResultDto.ArticleVerdictDto> dtoVerdicts = new ArrayList<>();
        for (ArticleVerdict v : signed.getArticleVerdictsList()) {
            List<String> ev =
                    v.getEvidenceEventHashesList().stream()
                            .map(b -> HEX.formatHex(b.toByteArray()))
                            .toList();
            dtoVerdicts.add(
                    new AiEvidenceAuditResultDto.ArticleVerdictDto(
                            v.getArticleReference(),
                            v.getVerdict(),
                            v.getMechanism(),
                            v.getEventsCount(),
                            v.getRecommendation(),
                            ev));
        }
        return new AiEvidenceAuditResultDto(
                canonicalHex,
                "article-12-coverage",
                signed.getOverallStatus(),
                signed.getArticlesCoveredCount(),
                signed.getArticlesTotalCount(),
                dtoVerdicts,
                "/api/v1/audits/article-12/" + canonicalHex + "/download");
    }

    public byte[] download(String canonicalHex) {
        byte[] bytes = reportStore.get(canonicalHex);
        if (bytes == null) {
            throw new com.carvetrace.cli.server.error.NotFoundException(
                    "article-12-coverage report not found: " + canonicalHex);
        }
        return bytes;
    }

    private static void attributeToArticle(
            CarveEvent ev,
            String hashHex,
            Map<String, Integer> counts,
            Map<String, List<String>> evidence) {
        byte[] sh = ev.schemaHash();
        // 12.1 — any successful chain emission proves recording capability ; count every event.
        bumpIf("12.1", counts, evidence, hashHex);
        // 12.2(a) — operator identification via AiSession (operator field requires shape
        // inspection)
        if (matchesAny(sh, hashIs("AiSessionStarted"))) {
            bumpIf("12.2a", counts, evidence, hashHex);
        }
        // 12.2(b) — dataset reference
        if (Arrays.equals(sh, LifecycleSchemaHashes.DATASET_REFERENCE)) {
            bumpIf("12.2b", counts, evidence, hashHex);
        }
        // 12.2(c) — input data traceability via AiInference / BiometricMatch
        if (Arrays.equals(sh, LifecycleSchemaHashes.BIOMETRIC_MATCH)
                || matchesAny(sh, hashIs("AiInferenceEvent"))) {
            bumpIf("12.2c", counts, evidence, hashHex);
        }
        // 12.2(d) — human oversight
        if (matchesAny(sh, hashIs("HumanOversightEvent"))) {
            bumpIf("12.2d", counts, evidence, hashHex);
        }
        // 12.3 — retention policy declaration / enforcement / proof
        if (Arrays.equals(sh, LifecycleSchemaHashes.RETENTION_POLICY_DECLARATION)
                || Arrays.equals(sh, LifecycleSchemaHashes.RETENTION_ENFORCEMENT)
                || Arrays.equals(sh, LifecycleSchemaHashes.RETENTION_PROOF)) {
            bumpIf("12.3", counts, evidence, hashHex);
        }
        // 12.4 — biometric match specifically (subset of 12.2(c))
        if (Arrays.equals(sh, LifecycleSchemaHashes.BIOMETRIC_MATCH)) {
            bumpIf("12.4", counts, evidence, hashHex);
        }
    }

    private static byte[] hashIs(String messageName) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return switch (messageName) {
                case "AiSessionStarted" ->
                        md.digest(AiSessionStarted.getDescriptor().toProto().toByteArray());
                case "AiInferenceEvent" ->
                        md.digest(AiInferenceEvent.getDescriptor().toProto().toByteArray());
                case "HumanOversightEvent" ->
                        md.digest(HumanOversightEvent.getDescriptor().toProto().toByteArray());
                default -> new byte[0];
            };
        } catch (Exception e) {
            return new byte[0];
        }
    }

    private static boolean matchesAny(byte[] a, byte[]... candidates) {
        for (byte[] c : candidates) {
            if (Arrays.equals(a, c)) return true;
        }
        return false;
    }

    private static void bumpIf(
            String article,
            Map<String, Integer> counts,
            Map<String, List<String>> evidence,
            String hashHex) {
        if (!counts.containsKey(article)) return;
        counts.merge(article, 1, Integer::sum);
        List<String> ev = evidence.get(article);
        if (ev.size() < 10) ev.add(hashHex);
    }

    private static String mechanismFor(String article) {
        return switch (article) {
            case "12.1" -> "Chain emission (any event ; recording capability)";
            case "12.2a" -> "AiSessionStarted.operator (OperatorIdentity)";
            case "12.2b" -> "DatasetReferenceEvent on chain";
            case "12.2c" -> "AiInferenceEvent.input_data_reference or BiometricMatchEvent";
            case "12.2d" -> "HumanOversightEvent on chain";
            case "12.3" -> "RetentionPolicyDeclaration / Enforcement / Proof on chain";
            case "12.4" -> "BiometricMatchEvent + BiometricMatchAudit (per-event)";
            default -> "unknown article";
        };
    }

    private static String recommendationFor(String article) {
        return switch (article) {
            case "12.1" ->
                    "Producer chain is empty over the requested period — emit at least one event";
            case "12.2a" ->
                    "No AiSessionStarted events found ; configure operator-resolver and emit a session";
            case "12.2b" ->
                    "No DatasetReferenceEvent ; emit one via `carvetrace dataset-reference` for each training dataset";
            case "12.2c" -> "No inference / biometric events ; emit via SDK on every AI decision";
            case "12.2d" ->
                    "No HumanOversightEvent ; instrument oversight workflow via OversightEmitter";
            case "12.3" ->
                    "No retention events ; declare via `carvetrace retention declare` (180-day minimum)";
            case "12.4" ->
                    "No BiometricMatchEvent ; if biometric is in use, emit via the SDK helper";
            default -> "";
        };
    }
}
