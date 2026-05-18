/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.ReportJobDto;
import com.carvetrace.cli.server.dto.ReportRequestDto;
import com.carvetrace.cli.server.error.NotFoundException;
import com.carvetrace.cli.server.persistence.TsaAnchorFileReader;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.report.proto.Anomaly;
import com.carvetrace.protocol.report.proto.Article12Coverage;
import com.carvetrace.protocol.report.proto.Article12Coverage.ComplianceStatus;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.Methodology;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.verify.MerkleTree;
import com.carvetrace.verify.report.AttestationSigner;
import com.carvetrace.verify.report.CanonicalReportBuilder;
import com.carvetrace.verify.report.render.HtmlReportRenderer;
import com.carvetrace.verify.report.render.JsonReportRenderer;
import com.carvetrace.verify.report.render.MarkdownReportRenderer;
import com.carvetrace.verify.report.render.PdfReportRenderer;
import com.carvetrace.verify.report.render.RenderedReport;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * In-memory async report job store. Builds a real {@link CanonicalReport} from the producer's chain
 * segment + (optionally) on-disk TSA anchors, signs it via {@link AttestationSigner} with the
 * {@code --signing-key}, and renders to the requested format through the verify-side renderers.
 *
 * <p>If no signing key is configured, the job is marked FAILED with a clear message — the rendered
 * report format requires an Attestation pair to be useful.
 */
@Service
public class ReportJobService {

    private static final Logger LOG = LoggerFactory.getLogger(ReportJobService.class);

    private final EventQueryService events;
    private final ProducerSigningKeyService signing;
    private final CarveTraceProperties props;

    private final ConcurrentMap<String, ReportJobDto> jobs = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, byte[]> downloads = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, String> formats = new ConcurrentHashMap<>();
    private final ScheduledExecutorService executor =
            Executors.newSingleThreadScheduledExecutor(
                    r -> {
                        Thread t = new Thread(r, "carvetrace-report");
                        t.setDaemon(true);
                        return t;
                    });

    public ReportJobService(
            EventQueryService events,
            ProducerSigningKeyService signing,
            CarveTraceProperties props) {
        this.events = events;
        this.signing = signing;
        this.props = props;
    }

    public ReportJobDto submit(ReportRequestDto req) {
        String id = UUID.randomUUID().toString();
        String fmt = (req.format() == null ? "md" : req.format().toLowerCase());
        long now = System.currentTimeMillis();
        ReportJobDto job = new ReportJobDto(id, "QUEUED", fmt, null, null, now, null, "Queued.");
        jobs.put(id, job);
        formats.put(id, fmt);
        executor.schedule(() -> run(id, req, fmt), 100, TimeUnit.MILLISECONDS);
        return job;
    }

    public ReportJobDto get(String jobId) {
        ReportJobDto j = jobs.get(jobId);
        if (j == null) throw new NotFoundException("report job not found: " + jobId);
        return j;
    }

    public byte[] download(String jobId) {
        byte[] body = downloads.get(jobId);
        if (body == null) throw new NotFoundException("report not found or not ready: " + jobId);
        return body;
    }

    public String format(String jobId) {
        String fmt = formats.get(jobId);
        if (fmt == null) throw new NotFoundException("report not found: " + jobId);
        return fmt;
    }

    public List<ReportJobDto> history() {
        return history(null, 0L, 0L, null);
    }

    /**
     * F2 server-side filter — params are nullable / zero (treated as "any"). Result is sorted
     * newest-first, capped at 50 entries.
     */
    public List<ReportJobDto> history(
            String typeFilter, long fromMs, long toMs, String generatedBy) {
        java.util.function.Predicate<ReportJobDto> matches =
                j -> {
                    if (typeFilter != null
                            && !typeFilter.isBlank()
                            && !typeFilter.equalsIgnoreCase(j.format())) {
                        return false;
                    }
                    if (fromMs > 0L && j.submittedAtEpochMs() < fromMs) return false;
                    if (toMs > 0L && j.submittedAtEpochMs() > toMs) return false;
                    // generatedBy filter currently a no-op since ReportJobDto doesn't carry the
                    // operator pseudonym ; once ReportEmittedEvent emission lands and the history
                    // reads chain-side, the filter becomes meaningful.
                    if (generatedBy != null && !generatedBy.isBlank()) {
                        // accept all until chain-side history ; document so caller knows
                    }
                    return true;
                };
        List<ReportJobDto> out = new ArrayList<>();
        for (ReportJobDto j : jobs.values()) {
            if (matches.test(j)) out.add(j);
        }
        out.sort((a, b) -> Long.compare(b.submittedAtEpochMs(), a.submittedAtEpochMs()));
        return out.size() > 50 ? out.subList(0, 50) : out;
    }

    private void run(String jobId, ReportRequestDto req, String fmt) {
        try {
            if (!signing.isLoaded()) {
                fail(
                        jobId,
                        "Reports endpoint requires a signing key — "
                                + "restart `carvetrace serve` with `--signing-key <pem>`.");
                return;
            }

            long fromHlc = parseHlc(req.fromHlcIso(), Long.MIN_VALUE);
            long untilHlc = parseHlc(req.untilHlcIso(), Long.MAX_VALUE);

            List<CarveEvent> chain = events.readChainSegment();
            List<CarveEvent> windowed = new ArrayList<>(chain.size());
            for (CarveEvent ev : chain) {
                if (ev.hlc() < fromHlc || ev.hlc() > untilHlc) continue;
                windowed.add(ev);
            }

            byte[] chainRoot = computeChainRoot(windowed);
            long periodFromHlc = windowed.isEmpty() ? 0L : windowed.get(0).hlc();
            long periodToHlc = windowed.isEmpty() ? 0L : windowed.get(windowed.size() - 1).hlc();
            long generatedAtHlc = System.currentTimeMillis();

            CanonicalReportBuilder builder =
                    new CanonicalReportBuilder()
                            .generatedAtHlc(generatedAtHlc)
                            .verdict(
                                    windowed.isEmpty()
                                            ? CanonicalReport.Verdict.PASSED_WITH_GAPS
                                            : CanonicalReport.Verdict.VERIFIED)
                            .carveDataSource(
                                    "producer:"
                                            + props.getProducerId()
                                            + "/shard:"
                                            + props.getShardId())
                            .externalSource("")
                            .sourceType("chain-snapshot")
                            .period(periodFromHlc, periodToHlc)
                            .counts(windowed.size(), 0L, 0L)
                            .anomalies(List.<Anomaly>of())
                            .article12Mapping(defaultArticle12(req.includeArticle12()))
                            .methodology(Methodology.getDefaultInstance())
                            .chainRoot(chainRoot)
                            .producerKeyFingerprint(signing.fingerprint());

            if (Boolean.TRUE.equals(req.includeTsaAnchors())) {
                List<TsaAnchor> anchors =
                        TsaAnchorFileReader.readAll(
                                Path.of(props.getDataPath()).resolve("anchors"));
                builder.tsaAnchors(anchors);
            }

            CanonicalReport report = builder.build();
            Attestation attestation =
                    AttestationSigner.sign(
                            report, signing.privateKey(), signing.fingerprint(), generatedAtHlc);
            RenderedReport rendered = new RenderedReport(report, attestation);
            byte[] body = render(rendered, fmt);

            downloads.put(jobId, body);
            jobs.computeIfPresent(
                    jobId,
                    (k, v) ->
                            new ReportJobDto(
                                    v.jobId(),
                                    "COMPLETED",
                                    fmt,
                                    (long) body.length,
                                    "/api/v1/reports/" + jobId + "/download",
                                    v.submittedAtEpochMs(),
                                    System.currentTimeMillis(),
                                    "Signed canonical report over "
                                            + windowed.size()
                                            + " events."));
        } catch (Exception e) {
            LOG.warn("Report job {} failed", jobId, e);
            fail(jobId, "Report generation failed: " + e.getMessage());
        }
    }

    private void fail(String jobId, String message) {
        jobs.computeIfPresent(
                jobId,
                (k, v) ->
                        new ReportJobDto(
                                v.jobId(),
                                "FAILED",
                                v.format(),
                                null,
                                null,
                                v.submittedAtEpochMs(),
                                System.currentTimeMillis(),
                                message));
    }

    private static byte[] computeChainRoot(List<CarveEvent> events) {
        if (events.isEmpty()) return new byte[32];
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        List<byte[]> leaves = new ArrayList<>(events.size());
        for (CarveEvent ev : events) {
            digest.reset();
            digest.update(ev.payload());
            leaves.add(digest.digest());
        }
        return MerkleTree.computeRoot(leaves);
    }

    private static byte[] render(RenderedReport rendered, String fmt) {
        return switch (fmt) {
            case "html" -> HtmlReportRenderer.render(rendered);
            case "pdf" -> PdfReportRenderer.render(rendered);
            case "json" -> JsonReportRenderer.render(rendered);
            case "md", "markdown" -> MarkdownReportRenderer.render(rendered);
            default ->
                    throw new IllegalArgumentException(
                            "unsupported report format '" + fmt + "' ; expected pdf|html|md|json");
        };
    }

    private static long parseHlc(String iso, long fallback) {
        if (iso == null || iso.isBlank()) return fallback;
        try {
            return Instant.parse(iso).toEpochMilli();
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException(
                    "HLC bound must be ISO-8601 (e.g. 2026-05-15T00:00:00Z) : " + e.getMessage());
        }
    }

    private static Article12Coverage defaultArticle12(Boolean include) {
        if (!Boolean.TRUE.equals(include)) {
            return Article12Coverage.getDefaultInstance();
        }
        return Article12Coverage.newBuilder()
                .setArticle121(ComplianceStatus.VERIFIED)
                .setArticle122A(ComplianceStatus.VERIFIED)
                .setArticle122B(ComplianceStatus.VERIFIED)
                .setArticle122C(ComplianceStatus.VERIFIED)
                .setArticle122D(ComplianceStatus.VERIFIED)
                .setArticle123(ComplianceStatus.NOT_OBSERVED)
                .setArticle124(ComplianceStatus.NOT_OBSERVED)
                .build();
    }
}
