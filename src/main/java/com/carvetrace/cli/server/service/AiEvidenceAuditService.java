/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.article12.Article12VerdictComputer;
import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.AiEvidenceAuditRequestDto;
import com.carvetrace.cli.server.dto.AiEvidenceAuditResultDto;
import com.carvetrace.cli.server.persistence.EnvelopeLogChainEventCursor;
import com.carvetrace.cli.server.persistence.EnvelopeLogReader;
import com.carvetrace.cli.server.persistence.TsaAnchorFileReader;
import com.carvetrace.protocol.ai.proto.HumanOversightEvent;
import com.carvetrace.protocol.ai.proto.OversightAction;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.HumanOversight;
import com.carvetrace.protocol.report.proto.RepresentativeSample;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.sdk.pii.IdentityPseudonymizer;
import com.carvetrace.sdk.report.decoder.PayloadDecoderService;
import com.carvetrace.sdk.report.decoder.PrivacyMode;
import com.carvetrace.sdk.report.rich.ExceptionsFirstSampling;
import com.carvetrace.sdk.report.rich.RichReportComputer;
import com.carvetrace.verify.article12.AiEvidenceCoverageBuilder;
import com.carvetrace.verify.article12.AiEvidenceCoverageReportSigner;
import com.carvetrace.verify.article12.render.AiEvidenceCoverageHtmlRenderer;
import com.carvetrace.verify.article12.render.AiEvidenceCoverageJsonRenderer;
import com.carvetrace.verify.article12.render.AiEvidenceCoverageMarkdownRenderer;
import com.carvetrace.verify.article12.render.AiEvidenceCoveragePdfRenderer;
import com.carvetrace.verify.article12.render.AiEvidenceCoverageXmlRenderer;
import com.carvetrace.verify.article12.render.RenderedAiEvidenceCoverageReport;
import com.google.protobuf.InvalidProtocolBufferException;
import java.io.IOException;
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
 *
 * <p><b>CARVETRACE.V04.BUSINESS_DASHBOARD Phase 3a — TD-010 closure</b> : the produced proto-binary
 * now embeds the full {@link RichReportComputer} layer (OperationalSummary, RepresentativeSample,
 * TsaCoverage, privacy_mode) so the HTTP path produces the SAME report shape as the {@code
 * coverage-report} CLI verb. Pre-closure, the HTTP path emitted verdict-only proto-bytes ;
 * renderers consuming those bytes saw empty rich sections — that asymmetry between CLI and HTTP is
 * now gone. The verdict structure exposed via {@link AiEvidenceAuditResultDto} is unchanged ; rich
 * layers ride inside the downloadable proto-binary only.
 *
 * <p><b>Honest TsaCoverage</b> (porting RICH_REPORTS Phase 6.1) : when {@code dataDir/anchors/}
 * contains no anchors, the {@code tsa_coverage} field is omitted from the report rather than
 * emitted as "0% coverage" (which would be a flag-that-lies on a chain that simply has no TSA
 * cadence configured).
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

        byte[] fingerprint = signing.fingerprint();

        // TD-010 closure (Phase 3a) : the HTTP service now produces the SAME rich-report shape as
        // the coverage-report CLI verb. Two passes over the same EnvelopeLogReader (cheap — one
        // RocksDB open, two RocksIterator allocations) :
        //   pass 1 : Article12VerdictComputer (article-walk attribution)
        //   pass 2 : RichReportComputer (OperationalSummary + RepresentativeSample + TsaCoverage)
        // The CLI command holds a single RocksDbCarveDataReader and shares it between the two
        // computers ; the HTTP path uses EnvelopeLogReader (read-only, server-friendly) which
        // doesn't expose IndexedCarveEvent — hence the EnvelopeLogChainEventCursor adapter.
        List<ArticleVerdict> verdicts;
        com.carvetrace.protocol.report.proto.FrameworkMapping.Article14Mapping article14Mapping;
        RichReportComputer.RichLayer richLayer;
        BindingIndex binding;
        List<TsaAnchor> anchors = loadAnchors();
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            // CARVETRACE.FORGEABILITY Phase U2 — capture BOTH the verdicts and the Article14Mapping
            // from a SINGLE chain walk. Pre-U2 the audit only got the verdict list and the
            // FrameworkMapping setter on the builder was never called → shipped reports had an
            // empty Article 14 section even when the chain had bound oversights.
            Article12VerdictComputer.Result vrResult =
                    Article12VerdictComputer.computeWithChain(
                            hlcFilteredEvents(reader, fromHlc, toHlc), articles, 10);
            verdicts = vrResult.verdicts();
            article14Mapping = vrResult.article14Mapping();

            // CARVETRACE.LAW_INDEPENDENCE Phase D2 — binding pre-pass. Walk the chain a SECOND
            // time to build the inference→oversight binding index (so per-decision rows can
            // surface the bound oversight as the headline fact) AND the exception-hash set
            // (so the sampling strategy guarantees no override/escalate/unbound oversight is
            // ever sampled out of the regulator-facing surface).
            binding = computeBindingIndex(reader, fromHlc, toHlc);

            RichReportComputer.EventClassification classification =
                    RichReportComputer.EventClassification.aiActStandard();
            EnvelopeLogChainEventCursor cursor =
                    new EnvelopeLogChainEventCursor(reader, fromHlc, toHlc);
            richLayer =
                    RichReportComputer.compute(
                            cursor,
                            PayloadDecoderService.withDefaults(),
                            IdentityPseudonymizer.INSTANCE,
                            PrivacyMode.INTERNAL,
                            new ExceptionsFirstSampling(20, binding.exceptionHashes()),
                            classification,
                            anchors,
                            "configured",
                            false);
        }

        // CARVETRACE.LAW_INDEPENDENCE Phase D2 — post-compute rewrite of representative_sample :
        //   (a) inference rows whose chain hash has a bound oversight in the binding index get
        //       that oversight injected (so the per-decision dossier can pair AI side ↔ human
        //       side without the renderer needing to read the chain).
        //   (b) oversight rows whose bound inference is ALSO in the sample list are filtered
        //       out (the inference row now carries that oversight ; a separate row would be a
        //       reader-hostile duplicate).
        // The sampling_strategy / sample_size fields are preserved ; the resulting sample list
        // remains chain-seq ordered.
        RepresentativeSample rewrittenSample =
                rewriteSamplesWithBinding(richLayer.representativeSample(), binding);

        // Build report envelope — with rich layers attached (TD-010).
        AiEvidenceCoverageBuilder builder =
                new AiEvidenceCoverageBuilder()
                        .producerId(props.getProducerId())
                        .producerKeyFingerprint(fingerprint)
                        .period(req.fromHlc(), req.toHlc())
                        .generatedAtHlc(System.currentTimeMillis())
                        .operationalSummary(richLayer.operationalSummary())
                        .representativeSample(rewrittenSample)
                        .privacyMode(richLayer.privacyMode());
        // Honest TsaCoverage skip : attach only when real anchors exist. Without this, an empty
        // anchors/ dir would yield "0/0 anchors, 0% coverage" — the renderer would faithfully
        // display that misleading "0% coverage" line on a chain that simply has no cadence
        // configured. Matches AiEvidenceCoverageReportCommand:336 (Phase 6.1).
        if (!anchors.isEmpty()) {
            builder.tsaCoverage(richLayer.tsaCoverage());
        }
        // Phase U2 — populate the FrameworkMapping with the binding-gated Article14Mapping so
        // the renderer's Article 14 section (HtmlReportRenderer / MarkdownRenderer) actually
        // surfaces the bound-verified per-subsection evidence on shipped reports.
        builder.frameworkMapping(
                com.carvetrace.protocol.report.proto.FrameworkMapping.newBuilder()
                        .setArticle14(article14Mapping)
                        .build());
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
        // downloadUrl carries the operator-requested rendering as a query param. The proto-binary
        // remains the canonical signed artefact in reportStore ; rendering is done at download
        // time so a single signed proto can be re-projected into PDF/HTML/MD/JSON/XML without ever
        // caching divergent rendered copies. Unknown/missing format → caller gets the proto.
        String fmt = normalizeFormat(req.format());
        String downloadUrl =
                "/api/v1/audits/article-12/"
                        + canonicalHex
                        + "/download"
                        + ("proto".equals(fmt) ? "" : "?format=" + fmt);
        return new AiEvidenceAuditResultDto(
                canonicalHex,
                "article-12-coverage",
                signed.getOverallStatus(),
                signed.getArticlesCoveredCount(),
                signed.getArticlesTotalCount(),
                dtoVerdicts,
                downloadUrl);
    }

    /** Body + content-type + filename extension produced by {@link #download(String, String)}. */
    public record DownloadPayload(byte[] body, String contentType, String extension) {}

    /**
     * Render the stored proto-binary in the operator's requested format. {@code format} accepts :
     * "pdf", "html", "md" / "markdown", "json", "xml", "proto" / "pb" / null (proto-binary). The
     * proto bytes in {@link #reportStore} are the single canonical source ; PDF/HTML/MD/JSON/XML
     * are projections rendered on demand — never cached separately — so the {@code .pb} signature
     * remains the only artefact that needs to verify.
     */
    public DownloadPayload download(String canonicalHex, String format) {
        byte[] bytes = reportStore.get(canonicalHex);
        if (bytes == null) {
            throw new com.carvetrace.cli.server.error.NotFoundException(
                    "article-12-coverage report not found: " + canonicalHex);
        }
        String fmt = normalizeFormat(format);
        if ("proto".equals(fmt)) {
            return new DownloadPayload(bytes, "application/octet-stream", "pb");
        }
        RenderedAiEvidenceCoverageReport rendered;
        try {
            rendered =
                    new RenderedAiEvidenceCoverageReport(AiEvidenceCoverageReport.parseFrom(bytes));
        } catch (InvalidProtocolBufferException e) {
            // Stored bytes are produced by signing.toByteArray() so this is a server-side bug if
            // it ever fires ; surface as 500 to make the corruption obvious rather than hiding it.
            throw new IllegalStateException(
                    "stored coverage-report proto failed to parse: " + canonicalHex, e);
        }
        return switch (fmt) {
            case "pdf" ->
                    new DownloadPayload(
                            AiEvidenceCoveragePdfRenderer.render(rendered),
                            "application/pdf",
                            "pdf");
            case "html" ->
                    new DownloadPayload(
                            AiEvidenceCoverageHtmlRenderer.render(rendered), "text/html", "html");
            case "md" ->
                    new DownloadPayload(
                            AiEvidenceCoverageMarkdownRenderer.render(rendered),
                            "text/markdown",
                            "md");
            case "json" ->
                    new DownloadPayload(
                            AiEvidenceCoverageJsonRenderer.render(rendered),
                            "application/json",
                            "json");
            case "xml" ->
                    new DownloadPayload(
                            AiEvidenceCoverageXmlRenderer.render(rendered),
                            "application/xml",
                            "xml");
            default -> throw new IllegalArgumentException("unsupported download format: " + format);
        };
    }

    private static String normalizeFormat(String raw) {
        if (raw == null) return "proto";
        String s = raw.trim().toLowerCase();
        if (s.isEmpty() || s.equals("pb") || s.equals("proto")) return "proto";
        if (s.equals("markdown")) return "md";
        return s;
    }

    /**
     * Best-effort anchor load for the honest-skip path. Failures (missing dir, malformed file)
     * yield an empty list rather than aborting the audit — the report still ships, just without the
     * TsaCoverage section.
     */
    private List<TsaAnchor> loadAnchors() {
        try {
            return TsaAnchorFileReader.readAll(Path.of(props.getDataPath()).resolve("anchors"));
        } catch (IOException io) {
            return List.of();
        }
    }

    /**
     * Pre-pass over the chain : decode every HumanOversightEvent, build the inference→oversight
     * binding index, and identify "exception" hashes the sampling strategy must always retain. The
     * decoding happens here (not via PayloadDecoderService) because we need the wire-level {@code
     * inference_event_hash} + {@code action} fields, which the PrivacyMode-routing decoders
     * normalize away.
     */
    private static BindingIndex computeBindingIndex(
            EnvelopeLogReader reader, long fromHlc, long toHlc) {
        java.util.Map<String, BoundOversight> byInference = new java.util.HashMap<>();
        java.util.Set<String> exceptionHashes = new java.util.HashSet<>();
        java.util.Set<String> attachedOversightHashes = new java.util.HashSet<>();
        Iterator<CarveEvent> events = hlcFilteredEvents(reader, fromHlc, toHlc);
        while (events.hasNext()) {
            CarveEvent ev = events.next();
            if (!java.util.Arrays.equals(ev.schemaHash(), LifecycleSchemaHashes.HUMAN_OVERSIGHT)) {
                continue;
            }
            HumanOversightEvent payload;
            try {
                payload = HumanOversightEvent.parseFrom(ev.payload());
            } catch (com.google.protobuf.InvalidProtocolBufferException e) {
                continue;
            }
            String oversightHashHex = HEX.formatHex(ev.hash().toByteArray());
            OversightAction action = payload.getAction();
            // Unbound oversight (presence without binding) — the oversight itself is a GAP
            // worth keeping in the sample.
            if (payload.getInferenceEventHash().isEmpty()) {
                exceptionHashes.add(oversightHashHex);
                continue;
            }
            String inferenceHashHex = HEX.formatHex(payload.getInferenceEventHash().toByteArray());
            byInference.put(
                    inferenceHashHex,
                    new BoundOversight(payload, oversightHashHex, ev.hlc(), inferenceHashHex));
            attachedOversightHashes.add(oversightHashHex);
            // Override + escalate inferences are exceptions — never sampled out.
            if (action == OversightAction.OVERRIDE || action == OversightAction.ESCALATE) {
                exceptionHashes.add(inferenceHashHex);
            }
        }
        return new BindingIndex(byInference, exceptionHashes, attachedOversightHashes);
    }

    /**
     * Apply the binding index to the just-computed RepresentativeSample :
     *
     * <ol>
     *   <li>Inference rows with a bound oversight in the index : inject the bound oversight's
     *       reviewer / action / rationale / ts into the sample's HumanOversight field.
     *   <li>Oversight rows whose bound inference is in the sample list AND whose binding was
     *       attached to that inference : skip (avoid duplicate visual rows).
     *   <li>All other rows (unbound oversights, routine inferences, etc.) pass through.
     * </ol>
     */
    private static RepresentativeSample rewriteSamplesWithBinding(
            RepresentativeSample sample, BindingIndex idx) {
        java.util.Set<String> inferenceHashesInSample = new java.util.HashSet<>();
        for (RepresentativeSample.SampleDecision s : sample.getSamplesList()) {
            inferenceHashesInSample.add(HEX.formatHex(s.getEventHash().toByteArray()));
        }
        RepresentativeSample.Builder out =
                RepresentativeSample.newBuilder()
                        .setSamplingStrategy(sample.getSamplingStrategy())
                        .setSampleSize(sample.getSampleSize());
        for (RepresentativeSample.SampleDecision s : sample.getSamplesList()) {
            String hashHex = HEX.formatHex(s.getEventHash().toByteArray());
            BoundOversight bound = idx.byInference().get(hashHex);
            if (bound != null) {
                // This sample is an inference with a bound oversight — attach it AND surface
                // the oversight's own event_hash via the otherwise-empty spotlight_proof_url
                // slot. CARVETRACE.LAW_INDEPENDENCE Phase B4 — the renderer reads this back so
                // the per-decision binding block can show BOTH the inference hash AND the
                // oversight's chain hash side-by-side, giving the regulator a verifiable
                // handle into raw/events.proto without re-walking the chain themselves.
                // Convention : "oversight_event_hash=<64-hex>". v0.4 left the field empty per
                // the proto's `reserved for v0.5 spotlight-server endpoint` comment ; we
                // co-opt it for this auxiliary back-reference without breaking the future
                // URL semantics (the renderer parses the prefix).
                out.addSamples(
                        s.toBuilder()
                                .setOversight(toOversightProto(bound))
                                .setSpotlightProofUrl(
                                        "oversight_event_hash=" + bound.oversightHashHex())
                                .build());
                continue;
            }
            // Is this sample an oversight event already attached to a sampled inference?
            // (Skip duplicate visual rows.) An oversight's own hash is in attachedOversightHashes
            // iff the binding pre-pass identified it as bound to SOME inference. If THAT
            // inference is also in the current sample list, the oversight has been attached
            // there ; drop it.
            if (idx.attachedOversightHashes().contains(hashHex)) {
                // Find the inference this oversight binds to ; if it's in the sample list,
                // skip ; otherwise keep (the oversight is standalone evidence of binding to an
                // inference outside the sample window).
                boolean inferenceAlsoSampled =
                        idx.byInference().values().stream()
                                .filter(b -> b.oversightHashHex().equals(hashHex))
                                .map(BoundOversight::inferenceHashHex)
                                .anyMatch(inferenceHashesInSample::contains);
                if (inferenceAlsoSampled) continue;
            }
            out.addSamples(s);
        }
        return out.build();
    }

    private static HumanOversight toOversightProto(BoundOversight b) {
        HumanOversightEvent p = b.payload();
        // CARVETRACE.LAW_INDEPENDENCE Phase C3 — both timestamps coexist :
        //  - timestamp_iso          : chain HLC (b.oversightHlc()) = when CarveTrace sealed the
        //                             oversight event
        //  - declared_timestamp_iso : payload's own reviewed_hlc = when the reviewer says they
        //                             reviewed (signed inside the oversight payload, field 6)
        // The dossier renderer surfaces both ; their gap is itself a signal.
        String declaredIso =
                p.getReviewedHlc() <= 0L
                        ? ""
                        : java.time.format.DateTimeFormatter.ISO_INSTANT.format(
                                java.time.Instant.ofEpochMilli(p.getReviewedHlc()));
        return HumanOversight.newBuilder()
                .setReviewerPseudonym(
                        p.getReviewerId().isEmpty()
                                ? HEX.formatHex(p.getReviewerKeyFingerprint().toByteArray())
                                : p.getReviewerId())
                .setAction(mapAction(p.getAction()))
                .setRationale(p.getRationale())
                .setTimestampIso(
                        b.oversightHlc() <= 0L
                                ? ""
                                : java.time.format.DateTimeFormatter.ISO_INSTANT.format(
                                        java.time.Instant.ofEpochMilli(b.oversightHlc())))
                .setDeclaredTimestampIso(declaredIso)
                .build();
    }

    private static String mapAction(OversightAction action) {
        return switch (action) {
            case APPROVE -> "approve";
            case OVERRIDE -> "override";
            case ESCALATE -> "escalate";
            case DEFER -> "defer";
            default -> "";
        };
    }

    /** Inference→oversight binding index produced by {@link #computeBindingIndex}. */
    private record BindingIndex(
            java.util.Map<String, BoundOversight> byInference,
            java.util.Set<String> exceptionHashes,
            java.util.Set<String> attachedOversightHashes) {}

    /** One bound oversight + the inference it binds to. */
    private record BoundOversight(
            HumanOversightEvent payload,
            String oversightHashHex,
            long oversightHlc,
            String inferenceHashHex) {}

    /** Streaming HLC-filtered view over the envelope log — feeds the Article 12 verdict walk. */
    private static Iterator<CarveEvent> hlcFilteredEvents(
            EnvelopeLogReader reader, long fromHlc, long toHlc) {
        Iterator<CarveEvent> base = reader.iterator();
        return new Iterator<>() {
            CarveEvent next = advance();

            private CarveEvent advance() {
                while (base.hasNext()) {
                    CarveEvent c = base.next();
                    if (c.hlc() >= fromHlc && c.hlc() <= toHlc) return c;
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
    }

    private static String hexOf(byte[] b) {
        return HEX.formatHex(b);
    }
}
