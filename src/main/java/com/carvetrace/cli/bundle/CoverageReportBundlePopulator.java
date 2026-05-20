/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.bundle;

import com.carvetrace.cli.article12.Article12VerdictComputer;
import com.carvetrace.cli.bundle.BundleSpec.BundleFormat;
import com.carvetrace.cli.reconcile.carve.RocksDbCarveDataReader;
import com.carvetrace.cli.reconcile.carve.RocksDbChainEventCursor;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.sdk.pii.IdentityPseudonymizer;
import com.carvetrace.sdk.report.decoder.PayloadDecoderService;
import com.carvetrace.sdk.report.rich.MostRecentSampling;
import com.carvetrace.sdk.report.rich.RichReportComputer;
import com.carvetrace.sdk.report.rich.SamplingStrategy;
import com.carvetrace.sdk.report.rich.SeededRandomSampling;
import com.carvetrace.sdk.report.rich.StratifiedSampling;
import com.carvetrace.verify.article12.AiEvidenceCoverageBuilder;
import com.carvetrace.verify.article12.AiEvidenceCoverageReportSigner;
import com.carvetrace.verify.article12.render.AiEvidenceCoverageHtmlRenderer;
import com.carvetrace.verify.article12.render.AiEvidenceCoverageJsonRenderer;
import com.carvetrace.verify.article12.render.AiEvidenceCoverageMarkdownRenderer;
import com.carvetrace.verify.article12.render.AiEvidenceCoveragePdfRenderer;
import com.carvetrace.verify.article12.render.AiEvidenceCoverageXmlRenderer;
import com.carvetrace.verify.article12.render.RenderedAiEvidenceCoverageReport;
import java.security.PrivateKey;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.EnumMap;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — coverage-report flavour of {@link ReportBundlePopulator}.
 *
 * <p>Mirrors {@link com.carvetrace.cli.article12.AiEvidenceCoverageReportCommand} but produces a
 * map of format → bytes instead of writing a single output file. One chain walk (two passes :
 * Article 12 verdicts + rich layer) produces a single signed {@link AiEvidenceCoverageReport} ;
 * each requested format is rendered from that same signed proto so every format inside the bundle
 * is cryptographically consistent.
 */
public final class CoverageReportBundlePopulator implements ReportBundlePopulator {

    private static final HexFormat HEX = HexFormat.of();
    private static final DateTimeFormatter ISO = DateTimeFormatter.ISO_INSTANT;

    @Override
    public PopulatedReport populate(BundleSpec spec, PrivateKey privateKey, byte[] fingerprint)
            throws Exception {
        long fromHlc = spec.fromHlc();
        long toHlc = spec.toHlc() == 0 ? Long.MAX_VALUE : spec.toHlc();
        Optional<Instant> sinceOpt =
                fromHlc > 0 ? Optional.of(Instant.ofEpochMilli(fromHlc)) : Optional.empty();
        Optional<Instant> untilOpt =
                spec.toHlc() != 0
                        ? Optional.of(Instant.ofEpochMilli(spec.toHlc()))
                        : Optional.empty();

        try (RocksDbCarveDataReader reader =
                new RocksDbCarveDataReader(
                        spec.carveDataDir(), "id", RocksDbCarveDataReader.OpenMode.READ_ONLY)) {
            List<ArticleVerdict> verdicts =
                    Article12VerdictComputer.compute(
                            filteredEvents(reader, fromHlc, toHlc),
                            Article12VerdictComputer.ALL_ARTICLES,
                            10);

            SamplingStrategy strategy =
                    buildStrategy(spec.samplingStrategy(), spec.sampleSize(), fingerprint);
            RichReportComputer.EventClassification classification =
                    new RichReportComputer.EventClassification(
                            Set.of(HEX.formatHex(LifecycleSchemaHashes.HUMAN_OVERSIGHT)),
                            Set.of(HEX.formatHex(LifecycleSchemaHashes.BIOMETRIC_MATCH)));
            RichReportComputer.RichLayer richLayer =
                    RichReportComputer.compute(
                            new RocksDbChainEventCursor(reader, sinceOpt, untilOpt),
                            PayloadDecoderService.withDefaults(),
                            IdentityPseudonymizer.INSTANCE,
                            spec.privacyMode(),
                            strategy,
                            classification,
                            List.of(),
                            "configured",
                            false);

            long generatedAtHlc = System.currentTimeMillis();
            AiEvidenceCoverageBuilder rb =
                    new AiEvidenceCoverageBuilder()
                            .producerId(spec.producerId())
                            .producerKeyFingerprint(fingerprint)
                            .period(fromHlc, spec.toHlc())
                            .generatedAtHlc(generatedAtHlc)
                            .operationalSummary(richLayer.operationalSummary())
                            .representativeSample(richLayer.representativeSample())
                            .privacyMode(richLayer.privacyMode());
            for (ArticleVerdict v : verdicts) rb.verdict(v);
            AiEvidenceCoverageReport unsigned = rb.build();
            Attestation att =
                    AiEvidenceCoverageReportSigner.sign(unsigned, privateKey, fingerprint);
            AiEvidenceCoverageReport signed = unsigned.toBuilder().setAttestation(att).build();

            RenderedAiEvidenceCoverageReport rendered =
                    new RenderedAiEvidenceCoverageReport(signed);
            Map<BundleFormat, byte[]> formats = new EnumMap<>(BundleFormat.class);
            for (BundleFormat fmt : spec.formats()) {
                byte[] body =
                        switch (fmt) {
                            case PDF -> AiEvidenceCoveragePdfRenderer.render(rendered);
                            case JSON -> AiEvidenceCoverageJsonRenderer.render(rendered);
                            case XML -> AiEvidenceCoverageXmlRenderer.render(rendered);
                            case HTML -> AiEvidenceCoverageHtmlRenderer.render(rendered);
                            case MARKDOWN -> AiEvidenceCoverageMarkdownRenderer.render(rendered);
                            case PROTO -> signed.toByteArray();
                        };
                formats.put(fmt, body);
            }
            // Proto-binary always included regardless of operator selection — it's the canonical
            // machine-readable record the verifier reads first.
            formats.putIfAbsent(BundleFormat.PROTO, signed.toByteArray());

            String fromUtc =
                    ISO.format(Instant.ofEpochMilli(fromHlc == 0 ? generatedAtHlc : fromHlc));
            String toUtc =
                    ISO.format(
                            Instant.ofEpochMilli(
                                    spec.toHlc() == 0 ? generatedAtHlc : spec.toHlc()));

            return new PopulatedReport(
                    formats,
                    ISO.format(Instant.ofEpochMilli(generatedAtHlc)),
                    generatedAtHlc,
                    fromUtc,
                    toUtc,
                    List.of("eu_ai_act_article_12"));
        }
    }

    private static Iterator<CarveEvent> filteredEvents(
            RocksDbCarveDataReader reader, long fromHlc, long toHlc) {
        Iterator<RocksDbCarveDataReader.IndexedCarveEvent> base =
                reader.events(Optional.empty(), Optional.empty());
        return new Iterator<>() {
            CarveEvent next = advance();

            private CarveEvent advance() {
                while (base.hasNext()) {
                    CarveEvent c = base.next().event();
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

    private static SamplingStrategy buildStrategy(String name, int size, byte[] chainRoot) {
        long rangeFirst = 0L;
        long rangeLast = Long.MAX_VALUE / 2;
        return switch (name) {
            case "most_recent" -> new MostRecentSampling(size);
            case "stratified" -> new StratifiedSampling(size, chainRoot, rangeFirst, rangeLast);
            case "seeded_random" ->
                    new SeededRandomSampling(size, chainRoot, rangeFirst, rangeLast);
            default ->
                    throw new IllegalArgumentException(
                            "unknown sampling strategy : "
                                    + name
                                    + " (expected most_recent | stratified | seeded_random)");
        };
    }
}
