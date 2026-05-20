/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.article12.Article12VerdictComputer;
import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.AiEvidenceAuditRequestDto;
import com.carvetrace.cli.server.dto.AiEvidenceAuditResultDto;
import com.carvetrace.cli.server.persistence.EnvelopeLogReader;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.verify.article12.AiEvidenceCoverageBuilder;
import com.carvetrace.verify.article12.AiEvidenceCoverageReportSigner;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Iterator;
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

        // Chain walk + per-article verdict computation — delegated to the shared helper so the
        // CLI command (AiEvidenceCoverageReportCommand) and this HTTP service share ONE source of
        // truth for the article-walk attribution rules (operator concern Q7, Phase 5).
        List<ArticleVerdict> verdicts;
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            final long fromFinal = fromHlc;
            final long toFinal = toHlc;
            Iterator<CarveEvent> base = reader.iterator();
            Iterator<CarveEvent> filtered =
                    new Iterator<>() {
                        CarveEvent next = advance();

                        private CarveEvent advance() {
                            while (base.hasNext()) {
                                CarveEvent c = base.next();
                                if (c.hlc() >= fromFinal && c.hlc() <= toFinal) return c;
                            }
                            return null;
                        }

                        @Override
                        public boolean hasNext() {
                            return next != null;
                        }

                        @Override
                        public CarveEvent next() {
                            CarveEvent r = next;
                            next = advance();
                            return r;
                        }
                    };
            verdicts = Article12VerdictComputer.compute(filtered, articles, 10);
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
}
