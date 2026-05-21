/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.article12;

import com.carvetrace.cli.reconcile.carve.RocksDbCarveDataReader;
import com.carvetrace.cli.reconcile.carve.RocksDbChainEventCursor;
import com.carvetrace.cli.reconcile.report.PemKeyLoader;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.protocol.report.proto.ArticleVerdict;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.sdk.pii.IdentityPseudonymizer;
import com.carvetrace.sdk.pii.Pseudonymizer;
import com.carvetrace.sdk.report.decoder.PayloadDecoderService;
import com.carvetrace.sdk.report.decoder.PrivacyMode;
import com.carvetrace.sdk.report.rich.ChainEventCursor;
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
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Iterator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * CARVETRACE.V04.RICH_REPORTS Phase 5 — {@code coverage-report} CLI verb. Produces a signed {@link
 * AiEvidenceCoverageReport} (v0.4 generic-naming proto) carrying Article 12 subsection verdicts +
 * the Phase 2/3 rich layers (OperationalSummary, RepresentativeSample, TsaCoverage,
 * FrameworkMapping, privacy_mode).
 *
 * <p><b>Phase 5 Q1 — verb rename</b> : the {@code coverage-report} verb previously aliased to
 * {@code ReportCommand} (which produced a v0.3 reconcile {@code CanonicalReport}). The verb is now
 * rebound to THIS command (which produces the v0.4 AI Act coverage report). The reconcile command
 * moved to {@code reconcile-report}. The {@link #SMART_ERROR_RECONCILE_FLAGS} detection surfaces a
 * helpful error pointing at {@code reconcile-report} when a customer passes a flag that's
 * reconcile-specific (e.g. {@code --source-name}).
 *
 * <p><b>Phase 5 Q2 — privacy mode default</b> : default is {@link PrivacyMode#INTERNAL}
 * (pass-through pseudonymization). Rationale : the most common use is an operator generating a
 * report for self-review, where {@code internal} matches expectations (operator sees their own
 * data). Sharing modes ({@code auditor}/{@code regulator}/{@code public}) are explicit opt-in — the
 * operator types {@code --privacy-mode auditor} when they know they're sharing.
 *
 * <p><b>Phase 5 Q4 — RocksDB connection sharing</b> : the chain walk opens a SINGLE {@link
 * RocksDbCarveDataReader} and shares it between the {@link Article12VerdictComputer} (which uses
 * {@code reader.iterator()} for envelope decoding) and the {@link RichReportComputer} (which uses
 * {@link RocksDbChainEventCursor} wrapping the same reader). No second RocksDB connection — avoids
 * the lock-contention failure mode flagged on LEAPILOT.
 */
@Command(
        name = "coverage-report",
        aliases = {"article-12-coverage"},
        description =
                "Generate a signed AI Act Article 12 evidence coverage report (v0.4)."
                        + " Output is a proto-binary file by default ; html / pdf / markdown / json"
                        + " / xml formats embed the signed proto bytes for offline verification.",
        mixinStandardHelpOptions = true)
public class AiEvidenceCoverageReportCommand implements Callable<Integer> {

    /**
     * Flags that signal "user wants the v0.3 reconcile report, not the v0.4 AI Act coverage". If
     * any is set on the new {@code coverage-report} command, the smart-error fires and redirects
     * the user to {@code reconcile-report}.
     */
    // Phase 6.1 NOTE — --tsa-anchor-store-dir is NO LONGER in this set because it's now a
    // legit shared flag on coverage-report too (anchors are needed for TsaCoverage compute).
    // The remaining 7 flags are still reconcile-only signals.
    static final Set<String> SMART_ERROR_RECONCILE_FLAGS =
            Set.of(
                    "--source-name",
                    "--tsa-anchors-dir",
                    "--tsa-provider-url",
                    "--opentimestamps",
                    "--opentimestamps-calendar",
                    "--allow-no-tsa",
                    "--event-type-registry");

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(names = "--carve-data", required = true, description = "RocksDB data dir.")
    Path carveData;

    @Option(names = "--producer-id", defaultValue = "default")
    String producerId;

    @Option(names = "--signing-key", required = true, description = "PKCS#8 PEM EC private key.")
    Path signingKey;

    @Option(names = "--output", required = true, description = "Output path.")
    Path output;

    @Option(names = "--from", description = "ISO-8601 instant — start of the report period.")
    String fromStr;

    @Option(names = "--to", description = "ISO-8601 instant — end of the report period.")
    String toStr;

    @Option(
            names = "--privacy-mode",
            defaultValue = "internal",
            description = "internal | auditor | regulator | public (default: internal)")
    String privacyModeStr;

    @Option(
            names = "--sample-size",
            defaultValue = "20",
            description = "Representative-sample size (default: 20)")
    int sampleSize;

    @Option(
            names = "--sampling-strategy",
            defaultValue = "most_recent",
            description = "most_recent | stratified | seeded_random (default: most_recent)")
    String samplingStrategyStr;

    @Option(
            names = "--format",
            defaultValue = "pdf",
            description = "html | pdf | markdown | json | xml | proto | bundle (default: pdf)")
    String format;

    @Option(
            names = "--bundle-formats",
            description =
                    "Comma-separated list of formats to include INSIDE the bundle (only when"
                            + " --format=bundle). Choices : pdf, json, xml, html, markdown. Proto"
                            + " is always included as the canonical machine-readable record signed"
                            + " by the producer. Default : pdf (the human-readable presentation"
                            + " of the canonical proto). Pass `pdf,json,xml` to include alternate"
                            + " parser surfaces.")
    String bundleFormats;

    @Option(names = "--read-only", description = "Open RocksDB read-only (default: secondary).")
    boolean readOnly;

    @Option(
            names = "--tsa-anchor-store-dir",
            description =
                    "Optional — path to the RocksDB-backed TSA anchor store maintained by the"
                            + " v0.4 TSA cadence scheduler. When set, anchors covering the"
                            + " report's chain_seq range are loaded and the TsaCoverage section"
                            + " is computed honestly. When unset, the TsaCoverage section is"
                            + " omitted from the rendered report (NOT rendered as 0% coverage,"
                            + " which would be misleading on a chain that actually has"
                            + " scheduled anchors).")
    Path tsaAnchorStoreDir;

    // Hidden reconcile-only flags — declared so picocli accepts them on the command line, then
    // detected at call() entry to fire the smart-error pointing at reconcile-report (Q1).
    // Without these declarations picocli would throw "Unknown option" before we can render the
    // helpful redirect.
    @Option(names = "--source-name", hidden = true)
    String hiddenSourceName;

    @Option(names = "--tsa-anchors-dir", hidden = true)
    String hiddenTsaAnchorsDir;

    @Option(names = "--tsa-provider-url", hidden = true)
    String hiddenTsaProviderUrl;

    @Option(names = "--opentimestamps", hidden = true)
    boolean hiddenOpentimestamps;

    @Option(names = "--opentimestamps-calendar", hidden = true)
    String hiddenOpentimestampsCalendar;

    @Option(names = "--allow-no-tsa", hidden = true)
    boolean hiddenAllowNoTsa;

    @Option(names = "--event-type-registry", hidden = true)
    String hiddenEventTypeRegistry;

    @Override
    public Integer call() {
        PrintWriter err = spec.commandLine().getErr();
        PrintWriter out = spec.commandLine().getOut();

        // Q1 smart-error : detect the user mistakenly invoking us for a reconcile audit.
        String hit = detectReconcileFlag();
        if (hit != null) {
            err.println(
                    "ERROR: 'coverage-report' now generates AI Act Article 12 evidence coverage"
                            + " reports (v0.4). You passed "
                            + hit
                            + ", which is a reconcile-specific flag.");
            err.println();
            err.println(
                    "The reconcile audit moved to: carvetrace reconcile-report " + hit + " ...");
            err.println();
            err.println(
                    "If you meant the AI Act coverage report, omit "
                            + hit
                            + " and any other reconcile flags.");
            return 2;
        }

        // Parse period bounds. Defaults : 0 / Long.MAX_VALUE (no filtering).
        long fromHlc;
        long toHlc;
        try {
            fromHlc =
                    fromStr == null || fromStr.isBlank()
                            ? 0L
                            : Instant.parse(fromStr).toEpochMilli();
            toHlc =
                    toStr == null || toStr.isBlank()
                            ? Long.MAX_VALUE
                            : Instant.parse(toStr).toEpochMilli();
        } catch (DateTimeParseException e) {
            err.println("ERROR: --from / --to must be ISO-8601 (" + e.getMessage() + ")");
            return 2;
        }

        PrivacyMode privacyMode;
        try {
            privacyMode = PrivacyMode.valueOf(privacyModeStr.toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException e) {
            err.println(
                    "ERROR: --privacy-mode must be one of internal|auditor|regulator|public ;"
                            + " got '"
                            + privacyModeStr
                            + "'");
            return 2;
        }

        // CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — dispatch the bundle path early so the rest of
        // the command doesn't have to thread bundle-specific state through its rich-layer pipeline.
        // The BundleBuilder owns its own chain walk (via CoverageReportBundlePopulator) and its
        // own report signing — it just needs the spec.
        if ("bundle".equalsIgnoreCase(format)) {
            return runBundle(out, err, fromHlc, toHlc, privacyMode);
        }

        try {
            PrivateKey privateKey = PemKeyLoader.loadPrivate(signingKey);
            PublicKey publicKey = PemKeyLoader.publicFromPrivate(privateKey);
            byte[] fingerprint =
                    java.security.MessageDigest.getInstance("SHA-256")
                            .digest(publicKey.getEncoded());

            RocksDbCarveDataReader.OpenMode mode =
                    readOnly
                            ? RocksDbCarveDataReader.OpenMode.READ_ONLY
                            : RocksDbCarveDataReader.OpenMode.SECONDARY;
            try (RocksDbCarveDataReader reader =
                    new RocksDbCarveDataReader(carveData, "id", mode)) {

                // Pass 1 — Article 12 verdicts via the shared helper. Uses the reader's events()
                // iterator with HLC filter applied at the helper boundary.
                List<ArticleVerdict> verdicts =
                        Article12VerdictComputer.compute(
                                filteredEvents(reader, fromHlc, toHlc),
                                Article12VerdictComputer.ALL_ARTICLES,
                                10);

                // Pass 2 — rich layer via RichReportComputer using a ChainEventCursor over the
                // SAME reader (no second RocksDB connection per Q4). Sampling strategy is
                // selected per --sampling-strategy flag ; the seed for seeded_random /
                // stratified is content-derived (chain_root || range), reproducible across runs.
                Optional<java.time.Instant> sinceOpt =
                        fromStr == null || fromStr.isBlank()
                                ? Optional.empty()
                                : Optional.of(Instant.parse(fromStr));
                Optional<java.time.Instant> untilOpt =
                        toStr == null || toStr.isBlank()
                                ? Optional.empty()
                                : Optional.of(Instant.parse(toStr));
                ChainEventCursor cursor = new RocksDbChainEventCursor(reader, sinceOpt, untilOpt);
                SamplingStrategy strategy =
                        buildStrategy(samplingStrategyStr, sampleSize, fingerprint);
                Pseudonymizer pseudo = IdentityPseudonymizer.INSTANCE;
                // Q5 — hardcoded protocol-aware classification. CLI knows LifecycleSchemaHashes ;
                // verify stays agnostic per Phase 3. Without these sets RichReportComputer can't
                // compute oversight_coverage_rate or the decisions_without_oversight risk
                // indicator (both depend on knowing which schema_hashes mean "inference" vs
                // "oversight").
                RichReportComputer.EventClassification classification =
                        new RichReportComputer.EventClassification(
                                Set.of(hexOf(LifecycleSchemaHashes.HUMAN_OVERSIGHT)),
                                Set.of(hexOf(LifecycleSchemaHashes.BIOMETRIC_MATCH)));

                // Phase 6.1 — load real TSA anchors when the operator points at the cadence-
                // scheduler's RocksDB store. Without this, RichReportComputer used to receive
                // List.of() and produce a "0 anchors / 0% coverage" TsaCoverage that the
                // renderer faithfully displayed — a misleading flag-that-lies. Now : if the
                // flag is set, load anchors via TsaAnchorStoreReader.anchorsForRange. If unset,
                // we keep List.of() but ALSO refrain from setting tsa_coverage on the builder
                // (renderer skips the section — honest "not computed").
                List<com.carvetrace.protocol.report.proto.TsaAnchor> anchors = List.of();
                String cadence = "configured";
                if (tsaAnchorStoreDir != null) {
                    try (com.carvetrace.cli.report.TsaAnchorStoreReader ar =
                            com.carvetrace.cli.report.TsaAnchorStoreReader.openReadOnly(
                                    tsaAnchorStoreDir)) {
                        anchors = ar.anchorsForRange(0L, Long.MAX_VALUE / 2);
                    } catch (Exception e) {
                        err.println(
                                "⚠ --tsa-anchor-store-dir read failed (continuing without scheduled"
                                        + " anchors ; TsaCoverage section will be omitted) : "
                                        + e.getMessage());
                    }
                }
                RichReportComputer.RichLayer richLayer =
                        RichReportComputer.compute(
                                cursor,
                                PayloadDecoderService.withDefaults(),
                                pseudo,
                                privacyMode,
                                strategy,
                                classification,
                                anchors,
                                cadence,
                                false);

                // Build report.
                AiEvidenceCoverageBuilder builder =
                        new AiEvidenceCoverageBuilder()
                                .producerId(producerId)
                                .producerKeyFingerprint(fingerprint)
                                .period(fromHlc, toHlc == Long.MAX_VALUE ? 0L : toHlc)
                                .generatedAtHlc(System.currentTimeMillis())
                                .operationalSummary(richLayer.operationalSummary())
                                .representativeSample(richLayer.representativeSample())
                                .privacyMode(richLayer.privacyMode());
                // Phase 6.1 — honest TsaCoverage : only attach the section when we have real
                // anchor data. If --tsa-anchor-store-dir was not provided, skipping the
                // setter leaves tsa_coverage unset on the proto, which the renderer's
                // hasTsaCoverage() gate then correctly omits from the rendered output.
                if (!anchors.isEmpty()) {
                    builder.tsaCoverage(richLayer.tsaCoverage());
                }
                for (ArticleVerdict v : verdicts) builder.verdict(v);
                AiEvidenceCoverageReport unsigned = builder.build();

                Attestation att =
                        AiEvidenceCoverageReportSigner.sign(unsigned, privateKey, fingerprint);
                AiEvidenceCoverageReport signed = unsigned.toBuilder().setAttestation(att).build();

                byte[] rendered = render(format, signed);
                Files.write(output, rendered);
                out.println(
                        "Wrote "
                                + rendered.length
                                + " bytes to "
                                + output
                                + " (format="
                                + format
                                + ")");
                return 0;
            }
        } catch (IOException ioe) {
            err.println("I/O failure : " + ioe.getMessage());
            return 1;
        } catch (java.security.GeneralSecurityException gse) {
            err.println("crypto failure : " + gse.getMessage());
            return 1;
        } catch (Exception e) {
            err.println("unexpected failure : " + e.getMessage());
            return 1;
        }
    }

    /**
     * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — dispatch {@code --format bundle} to the {@link
     * com.carvetrace.cli.bundle.BundleBuilder}. Returns the CLI exit code.
     */
    private Integer runBundle(
            PrintWriter out, PrintWriter err, long fromHlc, long toHlc, PrivacyMode privacyMode) {
        try {
            java.util.Set<com.carvetrace.cli.bundle.BundleSpec.BundleFormat> requested =
                    parseBundleFormats(bundleFormats);
            com.carvetrace.cli.bundle.BundleSpec spec =
                    new com.carvetrace.cli.bundle.BundleSpec(
                            com.carvetrace.cli.bundle.BundleSpec.ReportType.COVERAGE,
                            fromHlc,
                            toHlc == Long.MAX_VALUE ? 0L : toHlc,
                            privacyMode,
                            sampleSize,
                            samplingStrategyStr,
                            requested,
                            output,
                            carveData,
                            signingKey,
                            producerId,
                            tsaAnchorStoreDir);
            Path written = com.carvetrace.cli.bundle.BundleBuilder.forSpec(spec).buildBundle(spec);
            out.println("Wrote bundle to " + written);
            return 0;
        } catch (IllegalStateException ise) {
            // Q3 — RawEventsExporter refuses non-internal privacy with this clear message.
            err.println(ise.getMessage());
            return 2;
        } catch (Exception e) {
            err.println("bundle build failed : " + e.getMessage());
            return 1;
        }
    }

    private static java.util.Set<com.carvetrace.cli.bundle.BundleSpec.BundleFormat>
            parseBundleFormats(String csv) {
        if (csv == null || csv.isBlank()) {
            return com.carvetrace.cli.bundle.BundleSpec.defaultFormats();
        }
        java.util.EnumSet<com.carvetrace.cli.bundle.BundleSpec.BundleFormat> out =
                java.util.EnumSet.noneOf(com.carvetrace.cli.bundle.BundleSpec.BundleFormat.class);
        for (String tok : csv.split(",")) {
            String t = tok.trim().toUpperCase(java.util.Locale.ROOT);
            if (t.isEmpty()) continue;
            try {
                out.add(com.carvetrace.cli.bundle.BundleSpec.BundleFormat.valueOf(t));
            } catch (IllegalArgumentException iae) {
                throw new IllegalArgumentException(
                        "unknown --bundle-formats entry : "
                                + tok
                                + " (expected pdf | json | xml | html | markdown | proto)");
            }
        }
        // Proto is always included regardless of operator selection.
        out.add(com.carvetrace.cli.bundle.BundleSpec.BundleFormat.PROTO);
        return out;
    }

    /** Returns the first reconcile flag detected on the command line, or null when none. */
    private String detectReconcileFlag() {
        if (spec == null || spec.commandLine() == null) return null;
        var pr = spec.commandLine().getParseResult();
        if (pr == null) return null;
        for (String name : SMART_ERROR_RECONCILE_FLAGS) {
            if (pr.hasMatchedOption(name)) return name;
        }
        return null;
    }

    /** Streaming HLC-filtered iterator (no pre-buffering). Mirrors the audit-side pattern. */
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

    private static String hexOf(byte[] b) {
        return java.util.HexFormat.of().formatHex(b);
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

    private static byte[] render(String fmt, AiEvidenceCoverageReport r) {
        if ("proto".equals(fmt)) return r.toByteArray();
        RenderedAiEvidenceCoverageReport rendered = new RenderedAiEvidenceCoverageReport(r);
        return switch (fmt) {
            case "html" -> AiEvidenceCoverageHtmlRenderer.render(rendered);
            case "pdf" -> AiEvidenceCoveragePdfRenderer.render(rendered);
            case "markdown" -> AiEvidenceCoverageMarkdownRenderer.render(rendered);
            case "json" -> AiEvidenceCoverageJsonRenderer.render(rendered);
            case "xml" -> AiEvidenceCoverageXmlRenderer.render(rendered);
            default -> r.toByteArray();
        };
    }
}
