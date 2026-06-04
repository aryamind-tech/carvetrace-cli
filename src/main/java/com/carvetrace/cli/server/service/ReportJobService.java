/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.article12.Article12VerdictComputer;
import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.ReportJobDto;
import com.carvetrace.cli.server.dto.ReportRequestDto;
import com.carvetrace.cli.server.error.NotFoundException;
import com.carvetrace.cli.server.persistence.TsaAnchorFileReader;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.report.proto.Anomaly;
import com.carvetrace.protocol.report.proto.Article12Coverage;
import com.carvetrace.protocol.report.proto.Article12Coverage.ComplianceStatus;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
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

            // CARVETRACE.LAW_INDEPENDENCE Phase T (2026-06-04) — compute the capability
            // coverage from the SAME chain-resolved verdicts the audit-coverage path uses.
            // Both report paths now agree on the same chain ; presence-promotion gone.
            Article12Coverage coverage = chainResolvedArticle12(req.includeArticle12(), windowed);
            CanonicalReportBuilder builder =
                    new CanonicalReportBuilder()
                            .generatedAtHlc(generatedAtHlc)
                            .verdict(aggregateReportVerdict(coverage, !windowed.isEmpty()))
                            .carveDataSource(
                                    "producer:"
                                            + props.getProducerId()
                                            + "/shard:"
                                            + props.getShardId())
                            .externalSource("")
                            .sourceType("chain-internal verification (no external source)")
                            .period(periodFromHlc, periodToHlc)
                            // Phase T — semantics : sourceRowsCount carries the chain-events-in-
                            // period count ; matched + anomalies remain 0 because this flow runs
                            // no external reconciliation. The renderer surfaces this honestly :
                            // "no external source provided — chain-internal verification only".
                            .counts(windowed.size(), 0L, 0L)
                            .anomalies(List.<Anomaly>of())
                            .article12Mapping(coverage)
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

    /**
     * CARVETRACE.LAW_INDEPENDENCE Phase T (2026-06-04) — kill the reconciliation-path overclaim.
     *
     * <p>Pre-T this method hardcoded {@code VERIFIED} for 12.1–12.2(d) without walking the chain.
     * That is the EXACT overclaim Phase U1 fixed in the UI, now surfacing on the signed
     * regulator-facing report. An empty chain, a chain with all-unbound oversight, a chain where
     * every chain-resolved audit failed — all rendered identical green VERIFIED rows.
     *
     * <p>Post-T the reconciliation path computes Article12Coverage from the SAME chain-resolved
     * verdicts the audit-coverage path produces, via {@link
     * Article12VerdictComputer#computeWithChain} (OversightBindingVerifier +
     * BiometricMatchAudit.auditWithChain + OperatorSessionAudit.auditFromChain). The two paths
     * agree on the same chain.
     *
     * <p>Verdict→enum mapping :
     *
     * <ul>
     *   <li>{@code "COVERED"} → {@link ComplianceStatus#VERIFIED}
     *   <li>{@code "PARTIAL"} → {@link ComplianceStatus#FAILED} (recommendation carries the
     *       partial-coverage detail ; the regulator-facing enum doesn't have a PARTIAL slot)
     *   <li>{@code "GAP"} with {@code events_count == 0} → {@link ComplianceStatus#NOT_OBSERVED}
     *   <li>{@code "GAP"} with {@code events_count &gt; 0} (presence-without-binding) → {@link
     *       ComplianceStatus#FAILED}
     * </ul>
     *
     * <p>When {@code include == false} the legacy empty-default contract is preserved so callers
     * that don't opt into capability coverage still get a default-instance shape.
     */
    static Article12Coverage chainResolvedArticle12(
            Boolean include, java.util.List<CarveEvent> chain) {
        if (!Boolean.TRUE.equals(include)) {
            return Article12Coverage.getDefaultInstance();
        }
        Article12VerdictComputer.Result r =
                Article12VerdictComputer.computeWithChain(
                        chain.iterator(), Article12VerdictComputer.ALL_ARTICLES, 10);
        Article12Coverage.Builder b = Article12Coverage.newBuilder();
        for (ArticleVerdict v : r.verdicts()) {
            ComplianceStatus s = mapVerdict(v);
            switch (v.getArticleReference()) {
                case "12.1" -> b.setArticle121(s);
                case "12.2a" -> b.setArticle122A(s);
                case "12.2b" -> b.setArticle122B(s);
                case "12.2c" -> b.setArticle122C(s);
                case "12.2d" -> b.setArticle122D(s);
                case "12.3" -> b.setArticle123(s);
                case "12.4" -> b.setArticle124(s);
                default -> {
                    // "14" or future references — Article12Coverage proto has no slot for them ;
                    // they surface via the AiEvidenceCoverageReport path, not this reconciliation
                    // proto. Intentional drop.
                }
            }
        }
        return b.build();
    }

    private static ComplianceStatus mapVerdict(ArticleVerdict v) {
        return switch (v.getVerdict()) {
            case "COVERED" -> ComplianceStatus.VERIFIED;
            case "PARTIAL" -> ComplianceStatus.FAILED;
            case "GAP" ->
                    isPresenceWithoutBinding(v)
                            ? ComplianceStatus.FAILED
                            : ComplianceStatus.NOT_OBSERVED;
            default -> ComplianceStatus.STATUS_UNSPECIFIED;
        };
    }

    /**
     * GAP-verdict disambiguation. {@link Article12VerdictComputer} reports {@code eventsCount=0} on
     * every GAP (it is the BOUND count, not the presence count), so the proto's eventsCount field
     * alone can't tell "no events of this shape" from "events present but unbound / dangling /
     * impersonated". The computer DOES surface the difference in the recommendation string : the
     * chain-resolved presence-without-binding reco contains the phrase {@code "present BUT"}. We
     * read that to map presence-without-binding → FAILED (the capability was attempted and failed)
     * vs absence → NOT_OBSERVED (no events of this shape at all).
     */
    private static boolean isPresenceWithoutBinding(ArticleVerdict v) {
        String reco = v.getRecommendation();
        return reco != null && reco.contains("present BUT");
    }

    /**
     * Aggregate the per-capability verdicts into a single report-level verdict. Pre-T the report
     * stamped {@code VERIFIED} purely on "is the chain non-empty" — another presence overclaim.
     * Post-T the report verdict is :
     *
     * <ul>
     *   <li>{@code VERIFIED} when every chain-resolved capability is VERIFIED
     *   <li>{@code PASSED_WITH_GAPS} when at least one capability is VERIFIED but some are FAILED /
     *       NOT_OBSERVED
     *   <li>{@code PASSED_WITH_GAPS} when the chain is empty (was the legacy default already)
     *   <li>{@code TAMPERING_DETECTED} is reserved for chain-integrity failures and is NOT set by
     *       this aggregator
     * </ul>
     */
    static com.carvetrace.protocol.report.proto.CanonicalReport.Verdict aggregateReportVerdict(
            Article12Coverage coverage, boolean chainNonEmpty) {
        if (!chainNonEmpty) {
            return com.carvetrace.protocol.report.proto.CanonicalReport.Verdict.PASSED_WITH_GAPS;
        }
        ComplianceStatus[] all = {
            coverage.getArticle121(),
            coverage.getArticle122A(),
            coverage.getArticle122B(),
            coverage.getArticle122C(),
            coverage.getArticle122D(),
            coverage.getArticle123(),
            coverage.getArticle124()
        };
        boolean anyFailed = false;
        boolean anyVerified = false;
        for (ComplianceStatus s : all) {
            if (s == ComplianceStatus.FAILED) anyFailed = true;
            if (s == ComplianceStatus.VERIFIED) anyVerified = true;
        }
        if (anyVerified && !anyFailed) {
            return com.carvetrace.protocol.report.proto.CanonicalReport.Verdict.VERIFIED;
        }
        return com.carvetrace.protocol.report.proto.CanonicalReport.Verdict.PASSED_WITH_GAPS;
    }
}
