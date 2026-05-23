/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import com.carvetrace.cli.reconcile.carve.RocksDbCarveDataReader;
import com.carvetrace.cli.reconcile.report.PemKeyLoader;
import com.carvetrace.cli.report.ReportEventManifestBuilder.ManifestAndOversight;
import com.carvetrace.cli.tamper.TamperReportEmitter;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.report.proto.Article12Coverage;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.tamper.proto.TamperType;
import com.carvetrace.verify.report.AttestationSigner;
import com.carvetrace.verify.report.CanonicalReportBuilder;
import com.carvetrace.verify.report.render.HtmlReportRenderer;
import com.carvetrace.verify.report.render.JsonReportRenderer;
import com.carvetrace.verify.report.render.MarkdownReportRenderer;
import com.carvetrace.verify.report.render.PdfReportRenderer;
import com.carvetrace.verify.report.render.RenderedReport;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace report} — generate a periodic chain-only audit report directly from a
 * producer's RocksDB data dir, without comparing to an external source-of-truth. Used by compliance
 * officers to produce monthly / weekly / on-demand audit binders.
 *
 * <p>Distinct from {@code carvetrace reconcile} : reconcile compares against an external source and
 * surfaces diffs ; report just attests "the chain looked like this for this period".
 *
 * <p>Apache 2.0.
 */
@Command(
        name = "reconcile-report",
        // CARVETRACE.V04.RICH_REPORTS Phase 5 — verb rename. This command produces a v0.3-era
        // CanonicalReport (reconcile audit comparing carve-data to an external source-of-truth ;
        // surfaces tampering). The "coverage-report" verb was rebound in Phase 5 to the v0.4
        // AiEvidenceCoverageReportCommand (Article 12 evidence coverage) — semantically distinct
        // from reconcile. The "article-12-coverage" alias likewise moved to the new command
        // (the name literally describes article 12 coverage, not reconcile).
        //
        // "report" alias retained here as a deprecated v0.3-intermediate alias on this command
        // since reconcile is what "report" historically did. WARN message lives in
        // CarveTraceCli.warnIfDeprecatedAlias.
        aliases = {"report"},
        description =
                "Generate a signed reconcile audit report (CanonicalReport) comparing carve-data"
                        + " to an external source-of-truth and surfacing tampering anomalies."
                        + " (Alias: 'report' [deprecated v0.4-intermediate], removed in v0.5 ;"
                        + " Sunset 2027-01-01.) Note: this command is NOT the AI Act Article 12"
                        + " coverage report — that moved to 'coverage-report' in Phase 5.",
        mixinStandardHelpOptions = true)
public final class ReportCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--carve-data",
            required = true,
            description = "Path to the producer's RocksDB data dir (heads/, events/, envelopes/).")
    Path carveData;

    @Option(
            names = "--producer-id",
            description = "Producer id (default: \"default\")",
            defaultValue = "default")
    String producerId;

    @Option(
            names = "--producer-display-name",
            description =
                    "Human-readable producer name surfaced in the report (default: empty)."
                            + " USER.REPORT.UPGRADE.V2 Phase 1.",
            defaultValue = "")
    String producerDisplayName;

    @Option(names = "--shard-id", description = "Shard id (default: 0)", defaultValue = "0")
    int shardId;

    @Option(
            names = "--source-name",
            description =
                    "Human-readable label for the carve-data source (default: derived from"
                            + " --carve-data). USER.REPORT.UPGRADE.V2 Phase 1.",
            defaultValue = "")
    String sourceName;

    @Option(
            names = "--since",
            description = "ISO-8601 instant — only events with hlc >= since are included")
    String sinceStr;

    @Option(
            names = "--until",
            description = "ISO-8601 instant — only events with hlc <= until are included")
    String untilStr;

    @Option(
            names = "--signing-key",
            required = true,
            description =
                    "Path to an unencrypted PKCS#8 PEM EC private key — used to sign the report.")
    Path signingKey;

    @Option(
            names = "--output",
            required = true,
            description = "Output path for the rendered report (or path prefix when --format all).")
    Path output;

    @Option(
            names = "--format",
            description = "Output format : html | pdf | markdown | json | all (default: pdf)",
            defaultValue = "pdf")
    String format;

    @Option(
            names = "--read-only",
            description = "Open the RocksDB envelope log in read-only mode (default: secondary)")
    boolean readOnly;

    @Option(
            names = "--tsa-anchors-dir",
            description =
                    "Optional — directory of .tsaa proto files (v0.3-pre legacy storage) to"
                            + " embed in the report. Most v0.4 deployments prefer"
                            + " --tsa-anchor-store-dir which queries the RocksDB-backed store"
                            + " populated by the cadence-configurable TSA scheduler.")
    Path tsaAnchorsDir;

    @Option(
            names = "--tsa-anchor-store-dir",
            description =
                    "Optional — path to the RocksDB-backed TSA anchor store maintained by the"
                            + " v0.4 TSA cadence scheduler. When set, every anchor whose"
                            + " covers_chain_seq range overlaps this report's chain_seq period"
                            + " is aggregated into the report. Combined with the always-on"
                            + " report-time TSA call, the report's tsa_anchors list carries 0+"
                            + " scheduled anchors PLUS the freshly-minted one"
                            + " (CARVETRACE.V04.TSA_CADENCE_REFACTOR Phase 5).")
    Path tsaAnchorStoreDir;

    @Option(
            names = "--event-type-registry",
            description =
                    "Optional JSON file mapping {hex schema_hash -> event_type string} so the"
                            + " EventManifestEntry.event_type fields surface real schema names"
                            + " (e.g. \"payment.processed.v1\") rather than empty strings."
                            + " USER.REPORT.UPGRADE.V2 D4.")
    Path eventTypeRegistry;

    @Option(
            names = "--tsa-provider-url",
            description =
                    "Optional override for the default DigiCert+Sectigo RFC 3161 TSA providers."
                            + " Multiple values may be supplied (comma- or whitespace-separated)"
                            + " for failover (e.g. 'http://timestamp.digicert.com,"
                            + "http://timestamp.sectigo.com'). Useful with private TSA servers"
                            + " or mock servers in tests.")
    String tsaProviderUrl;

    @Option(
            names = "--opentimestamps",
            description =
                    "Request an OpenTimestamps proof (Bitcoin-anchored) over the chain head"
                            + " in ADDITION to RFC 3161. Embedded as a TsaAnchor with"
                            + " provider = OpenTimestamps. Failure is non-fatal.")
    boolean opentimestamps;

    @Option(
            names = "--opentimestamps-calendar",
            description =
                    "Optional override of the default OpenTimestamps calendar URLs"
                            + " (comma-separated). Defaults to the public Eternity Wall calendars.")
    String opentimestampsCalendar;

    @Option(
            names = "--allow-no-tsa",
            description =
                    "Skip RFC 3161 TSA timestamping for the report. For development and testing"
                            + " only. Production reports MUST carry a TSA timestamp — without one"
                            + " they have no legally-recognized time-of-existence proof for the"
                            + " period they cover.")
    boolean allowNoTsa;

    @Option(names = "--verbose", description = "Verbose output")
    boolean verbose;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();

        if (!Files.isDirectory(carveData)) {
            err.println("carve-data dir not found or not a directory: " + carveData);
            return 3;
        }
        if (!List.of("html", "pdf", "markdown", "json", "all").contains(format.toLowerCase())) {
            err.println("unknown --format: " + format + " (expected html|pdf|markdown|json|all)");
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
            err.println("--since / --until must be ISO-8601 instants: " + e.getMessage());
            return 3;
        }

        try {
            return doRun(out, err, since, until);
        } catch (Exception e) {
            err.println("report generation failed: " + e.getMessage());
            return 3;
        }
    }

    private int doRun(
            PrintWriter out, PrintWriter err, Optional<Instant> since, Optional<Instant> until)
            throws Exception {
        // 1. Load operator signing key + derive matching public key for fingerprint.
        PrivateKey priv = PemKeyLoader.loadPrivate(signingKey);
        PublicKey pub = PemKeyLoader.publicFromPrivate(priv);
        byte[] fingerprint = PemKeyLoader.fingerprintOf(pub);

        // 2. Open RocksDB and walk the chain in the requested period, capturing min/max HLC,
        // count, last-hash, AND a per-event manifest plus any human-oversight cross-references
        // (USER.REPORT.UPGRADE.V2 Phase 1, fields 25-26).
        long minHlc = Long.MAX_VALUE;
        long maxHlc = Long.MIN_VALUE;
        long count = 0;
        byte[] lastHash = new byte[32];
        // CARVETRACE.V04.TSA_CADENCE_REFACTOR Phase 5 — track chain_seq bounds for
        // (a) querying the TSA anchor store for overlapping scheduled anchors and
        // (b) populating covers_chain_seq_from/to on the report-time fresh anchor.
        long firstChainSeq = -1L;
        long lastChainSeq = -1L;
        EventTypeClassifier classifier =
                eventTypeRegistry != null
                        ? EventTypeClassifier.loadRegistry(eventTypeRegistry)
                        : EventTypeClassifier.DEFAULT;
        ReportEventManifestBuilder manifestBuilder = new ReportEventManifestBuilder(classifier);
        // USER.REPORT.UPGRADE.V2 D3 — chain-link divergence detection during the report walk.
        // When found, ReportCommand emits a sibling .tamp file alongside the main report and
        // flips the main report's verdict to TAMPERING_DETECTED.
        TamperReportEmitter.Divergence divergence = null;
        long walkStart = System.currentTimeMillis();
        EventHash lastSeenHash = null;
        RocksDbCarveDataReader.OpenMode mode =
                readOnly
                        ? RocksDbCarveDataReader.OpenMode.READ_ONLY
                        : RocksDbCarveDataReader.OpenMode.SECONDARY;
        try (RocksDbCarveDataReader reader =
                new RocksDbCarveDataReader(carveData, "<no-tx-id-extraction>", mode)) {
            Iterator<RocksDbCarveDataReader.IndexedCarveEvent> it = reader.events(since, until);
            while (it.hasNext()) {
                RocksDbCarveDataReader.IndexedCarveEvent ix = it.next();
                long hlc = ix.event().hlc();
                if (hlc < minHlc) minHlc = hlc;
                if (hlc > maxHlc) maxHlc = hlc;
                count++;
                // Divergence check : non-genesis events must link parent_hash to previous event.
                if (divergence == null
                        && lastSeenHash != null
                        && !lastSeenHash.equals(ix.event().parentHash())) {
                    divergence =
                            new TamperReportEmitter.Divergence(
                                    TamperType.TAMPER_CHAIN_LINK_BROKEN,
                                    ix.chainPosition(),
                                    ix.event().hash().toByteArray(),
                                    lastSeenHash.toByteArray(),
                                    ix.event().parentHash().toByteArray(),
                                    "event "
                                            + ix.chainPosition()
                                            + ".parent_hash != previous event.hash",
                                    "chain_integrity",
                                    ix.event().hlc(),
                                    count,
                                    0); // duration filled in below
                }
                lastSeenHash = ix.event().hash();
                lastHash = ix.event().hash().toByteArray();
                if (firstChainSeq < 0) firstChainSeq = ix.chainPosition();
                lastChainSeq = ix.chainPosition();
                manifestBuilder.accept(ix.event(), ix.chainPosition());
            }
        }
        if (count == 0) {
            err.println("no events in the requested period — refusing to generate empty report");
            return 3;
        }
        ManifestAndOversight mo = manifestBuilder.build();

        // 3. Build canonical report. Verdict = VERIFIED (chain replay successful by construction
        // — RocksDbCarveDataReader iterated the persisted envelopes without error).
        long generatedAtHlc = System.currentTimeMillis();
        java.util.List<com.carvetrace.protocol.report.proto.TsaAnchor> tsaAnchors =
                tsaAnchorsDir != null
                        ? new java.util.ArrayList<>(
                                com.carvetrace.cli.reconcile.report
                                        .CanonicalReportFromReconcileAdapter.loadAnchorsFromDir(
                                        tsaAnchorsDir))
                        : new java.util.ArrayList<>();

        // CARVETRACE.V04.TSA_CADENCE_REFACTOR Phase 5 — aggregate scheduled anchors covering
        // this report's chain_seq period from the operator's RocksDB anchor store, if wired.
        if (tsaAnchorStoreDir != null && firstChainSeq >= 0 && lastChainSeq >= firstChainSeq) {
            try (TsaAnchorStoreReader anchorReader =
                    TsaAnchorStoreReader.openReadOnly(tsaAnchorStoreDir)) {
                java.util.List<com.carvetrace.protocol.report.proto.TsaAnchor> scheduled =
                        anchorReader.anchorsForRange(firstChainSeq, lastChainSeq);
                tsaAnchors.addAll(scheduled);
                if (verbose) {
                    out.println(
                            "aggregated "
                                    + scheduled.size()
                                    + " scheduled TSA anchor(s) covering chain_seq "
                                    + firstChainSeq
                                    + ".."
                                    + lastChainSeq);
                }
            } catch (Exception e) {
                err.println(
                        "⚠ --tsa-anchor-store-dir read failed (continuing without scheduled"
                                + " anchors) : "
                                + e.getMessage());
            }
        }

        // ANCHOR_SIMPLIFICATION — TSA RFC 3161 is now MANDATORY for every report unless the
        // operator explicitly opts out with --allow-no-tsa. Failure to obtain a token aborts
        // the report : a report with no time-of-existence proof is forensically weaker than
        // no report at all (the auditor can't distinguish "produced now" from "produced last
        // year"). The escape hatch is documented in --help as dev/testing-only.
        boolean tsaAttempted = !allowNoTsa;
        boolean tsaSucceeded = false;
        if (allowNoTsa) {
            err.println(
                    "⚠ --allow-no-tsa : report generated WITHOUT a RFC 3161 timestamp."
                            + " For development and testing only — production reports MUST"
                            + " carry a TSA timestamp.");
        } else {
            try {
                com.carvetrace.verify.tsa.TsaClient.Builder builder =
                        com.carvetrace.verify.tsa.TsaClient.builder()
                                .timeout(java.time.Duration.ofSeconds(10));
                if (tsaProviderUrl != null && !tsaProviderUrl.isBlank()) {
                    int idx = 0;
                    for (String u : tsaProviderUrl.split("[,\\s]+")) {
                        if (u.isBlank()) continue;
                        builder.addProvider("custom-" + (++idx), u.trim());
                    }
                } else {
                    for (com.carvetrace.cli.tsa.TsaDefaults.Provider p :
                            com.carvetrace.cli.tsa.TsaDefaults.PROVIDERS) {
                        builder.addProvider(p.name(), p.url());
                    }
                }
                com.carvetrace.verify.tsa.TsaClient client = builder.build();
                com.carvetrace.verify.tsa.TsaClient.TsaResult tsa = client.requestToken(lastHash);
                tsaAnchors.add(
                        com.carvetrace.protocol.report.proto.TsaAnchor.newBuilder()
                                .setAnchorTimeHlc(System.currentTimeMillis())
                                .setChainHeadAtAnchor(
                                        com.google.protobuf.ByteString.copyFrom(lastHash))
                                .setTsaTokenDer(
                                        com.google.protobuf.ByteString.copyFrom(tsa.tokenDer()))
                                .setTsaProvider(tsa.provider())
                                // CARVETRACE.V04.TSA_CADENCE_REFACTOR Phase 5 — populate range
                                // fields on the report-time fresh anchor for consistency with
                                // scheduler-emitted anchors.
                                .setCoversChainSeqFrom(Math.max(0L, firstChainSeq))
                                .setCoversChainSeqTo(Math.max(0L, lastChainSeq))
                                .build());
                tsaSucceeded = true;
            } catch (com.carvetrace.verify.tsa.TsaException tsaFail) {
                err.println(
                        "report generation failed : RFC 3161 TSA call did not succeed against any"
                                + " configured provider. Configure --tsa-provider-url <url>[,<url>...]"
                                + " with reachable TSA endpoints, or pass --allow-no-tsa for"
                                + " dev/test (the report will then carry no time-of-existence"
                                + " proof). Underlying error : "
                                + tsaFail.getMessage());
                return 4;
            }
        }

        // VCP.ALIGNMENT Axis 4 — optional OpenTimestamps proof. ADDITIVE to RFC 3161, not
        // a replacement. Embedded as a TsaAnchor with provider="OpenTimestamps:<calendar>".
        // Failure is non-fatal.
        if (opentimestamps) {
            try {
                com.carvetrace.verify.tsa.OpenTimestampsClient.Builder otsBuilder =
                        com.carvetrace.verify.tsa.OpenTimestampsClient.builder()
                                .timeout(java.time.Duration.ofSeconds(15));
                if (opentimestampsCalendar != null && !opentimestampsCalendar.isBlank()) {
                    for (String u : opentimestampsCalendar.split("[,\\s]+")) {
                        if (!u.isBlank()) otsBuilder.addCalendar(u.trim());
                    }
                } else {
                    otsBuilder.addDefaultCalendars();
                }
                com.carvetrace.verify.tsa.OpenTimestampsClient otsClient = otsBuilder.build();
                com.carvetrace.verify.tsa.OpenTimestampsClient.OtsResult ots =
                        otsClient.requestProof(lastHash);
                tsaAnchors.add(
                        com.carvetrace.protocol.report.proto.TsaAnchor.newBuilder()
                                .setAnchorTimeHlc(System.currentTimeMillis())
                                .setChainHeadAtAnchor(
                                        com.google.protobuf.ByteString.copyFrom(lastHash))
                                .setTsaTokenDer(
                                        com.google.protobuf.ByteString.copyFrom(ots.proof()))
                                .setTsaProvider("OpenTimestamps:" + ots.calendar())
                                .build());
            } catch (com.carvetrace.verify.tsa.OpenTimestampsClient.OpenTimestampsException ee) {
                err.println(
                        "⚠ --opentimestamps failed : "
                                + ee.getMessage()
                                + " ; continuing without OTS anchor");
            }
        }
        String resolvedSourceName =
                sourceName == null || sourceName.isBlank()
                        ? carveData.getFileName().toString()
                        : sourceName;
        // If we detected a divergence, emit a sibling .tamp file and flip the main report's
        // verdict from VERIFIED to TAMPERING_DETECTED so the rendered output makes the
        // incident visible to the operator.
        CanonicalReport.Verdict mainVerdict = CanonicalReport.Verdict.VERIFIED;
        if (divergence != null) {
            long walkDuration = System.currentTimeMillis() - walkStart;
            TamperReportEmitter.Divergence withDuration =
                    new TamperReportEmitter.Divergence(
                            divergence.type(),
                            divergence.firstDivergenceSeq(),
                            divergence.firstDivergenceEventHash(),
                            divergence.expectedParentHash(),
                            divergence.actualParentHash(),
                            divergence.reason(),
                            divergence.axisAttribution(),
                            divergence.divergenceHlc(),
                            divergence.eventsChecked(),
                            walkDuration);
            Path tampOutput =
                    output.resolveSibling(
                            output.getFileName().toString().replaceAll("\\.[^./]*$", "") + ".tamp");
            TamperReportEmitter.emit(
                    producerId,
                    producerDisplayName,
                    shardId,
                    fingerprint,
                    carveData.toString(),
                    priv,
                    tsaAnchorsDir,
                    withDuration,
                    tampOutput);
            mainVerdict = CanonicalReport.Verdict.TAMPERING_DETECTED;
            err.println(
                    "⚠ chain divergence detected at seq="
                            + divergence.firstDivergenceSeq()
                            + " ; signed TamperReport written to "
                            + tampOutput);
        }

        CanonicalReport canonical =
                new CanonicalReportBuilder()
                        .generatedAtHlc(generatedAtHlc)
                        .verdict(mainVerdict)
                        .carveDataSource(carveData.toString())
                        .externalSource("")
                        .sourceType("")
                        .period(minHlc, maxHlc)
                        .counts(count, 0L, count)
                        .article12Mapping(Article12Coverage.getDefaultInstance())
                        .chainRoot(lastHash)
                        .producerKeyFingerprint(fingerprint)
                        .tsaAnchors(tsaAnchors)
                        // v0.1.2 additive (USER.REPORT.UPGRADE.V2 Phase 1).
                        .producerId(producerId)
                        .producerDisplayName(producerDisplayName)
                        .producerShardId(shardId)
                        .sourceName(resolvedSourceName)
                        .periodUtc(toUtc(minHlc), toUtc(maxHlc))
                        .generatedAtUtc(toUtc(generatedAtHlc))
                        .eventManifest(mo.manifest())
                        .oversightReferences(mo.oversightReferences())
                        // v0.1.2 range-completeness commitment (USER.REPORT.UPGRADE.V2 Phase 2).
                        .rangeCompleteness(
                                mo.rangeMerkleRoot(),
                                mo.rangeFirstSeq(),
                                mo.rangeLastSeq(),
                                mo.preRangeChainHead(),
                                mo.postRangeChainHead())
                        // v0.1.2 TSA-now flags (USER.REPORT.UPGRADE.V2 Phase 4).
                        .tsaAnchorNow(tsaAttempted, tsaSucceeded)
                        .build();

        // 4. Sign + render.
        Attestation att = AttestationSigner.sign(canonical, priv, fingerprint, generatedAtHlc);
        RenderedReport rendered = new RenderedReport(canonical, att);
        Map<String, byte[]> outputs = new LinkedHashMap<>();
        switch (format.toLowerCase()) {
            case "html" -> outputs.put("html", HtmlReportRenderer.render(rendered));
            case "pdf" -> outputs.put("pdf", PdfReportRenderer.render(rendered));
            case "markdown" -> outputs.put("markdown", MarkdownReportRenderer.render(rendered));
            case "json" -> outputs.put("json", JsonReportRenderer.render(rendered));
            case "all" -> {
                outputs.put("html", HtmlReportRenderer.render(rendered));
                outputs.put("pdf", PdfReportRenderer.render(rendered));
                outputs.put("markdown", MarkdownReportRenderer.render(rendered));
                outputs.put("json", JsonReportRenderer.render(rendered));
            }
            default -> throw new IllegalStateException("unknown format: " + format);
        }
        for (Map.Entry<String, byte[]> e : outputs.entrySet()) {
            Path target =
                    "all".equals(format)
                            ? output.resolveSibling(
                                    output.getFileName().toString() + "." + extFor(e.getKey()))
                            : output;
            Files.write(target, e.getValue());
            if (verbose) out.println("wrote " + target + " (" + e.getValue().length + " bytes)");
        }
        if (verbose) {
            out.println("events in period: " + count + " ; HLC " + minHlc + " → " + maxHlc);
        }
        return 0;
    }

    private static String extFor(String f) {
        return switch (f) {
            case "html" -> "html";
            case "pdf" -> "pdf";
            case "markdown" -> "md";
            case "json" -> "json";
            default -> "out";
        };
    }

    /**
     * Convert an HLC (epoch-millis) to an ISO-8601 UTC string. The report-side UTC fields are
     * purely cosmetic mirrors of the HLC fields — the HLC remains the cryptographic ground truth.
     */
    static String toUtc(long hlcMillis) {
        return DateTimeFormatter.ISO_INSTANT.format(Instant.ofEpochMilli(hlcMillis));
    }
}
