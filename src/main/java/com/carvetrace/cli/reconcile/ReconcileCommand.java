/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Metrics;
import io.micrometer.core.instrument.Timer;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace reconcile} — compares a .ctp file against an external source-of-truth (JDBC,
 * CSV, JSON) and produces a detailed JSON or Markdown report identifying :
 *
 * <ul>
 *   <li>events present in .ctp but absent from the source (extra_in_ctp)
 *   <li>records present in the source but absent from the .ctp (missing_proof)
 *   <li>field-level discrepancies (tampering detection)
 *   <li>temporal anomalies (HLC vs source timestamp outside tolerance)
 * </ul>
 *
 * <p>Exit codes :
 *
 * <ul>
 *   <li>0 — reconciliation passed (no issues)
 *   <li>1 — passed with gaps (missing_proof or extra_in_ctp but no tampering)
 *   <li>2 — tampering detected (field-level discrepancies)
 *   <li>3 — technical error (file not found, JDBC connection failed, etc.)
 * </ul>
 *
 * <p>Apache 2.0 (operator CLI).
 */
@Command(
        name = "reconcile",
        description =
                "Compare a .ctp file with an external source-of-truth (JDBC/CSV/JSON) and produce"
                        + " a reconciliation report.",
        mixinStandardHelpOptions = true)
public final class ReconcileCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--ctp",
            description =
                    "v0.1 back-compat — path to a JSON-array .ctp file. Mutually exclusive with"
                            + " --carve-data. Exactly one of --ctp / --carve-data is required.")
    Path ctpFile;

    @Option(
            names = "--carve-data",
            description =
                    "v0.1.1 — path to the producer's RocksDB data dir (the dir containing"
                            + " heads/, events/, envelopes/). Reads real signed envelopes via"
                            + " openAsSecondary (or --read-only). Mutually exclusive with --ctp.")
    Path carveData;

    @Option(
            names = "--producer-id",
            description = "Producer id of the chain to read (default: \"default\")",
            defaultValue = "default")
    String producerId;

    @Option(
            names = "--producer-display-name",
            description =
                    "Human-readable producer name surfaced in v0.1.2 reconcile reports."
                            + " USER.REPORT.UPGRADE.V2 Phase 1.",
            defaultValue = "")
    String producerDisplayName;

    @Option(
            names = "--shard-id",
            description = "Shard id within the producer (default: 0)",
            defaultValue = "0")
    int shardId;

    @Option(
            names = "--source-name",
            description =
                    "Human-readable label for the carve-data source (default: empty)."
                            + " USER.REPORT.UPGRADE.V2 Phase 1.",
            defaultValue = "")
    String sourceName;

    @Option(
            names = "--public-key",
            description =
                    "Path to the producer's PEM public key — used by Phase 2.x signature"
                            + " verification when generating signed reports. Optional in v0.1.1 reconcile.")
    Path publicKey;

    @Option(
            names = "--since",
            description = "ISO-8601 instant — only events with hlc >= since are reconciled")
    String sinceStr;

    @Option(
            names = "--until",
            description = "ISO-8601 instant — only events with hlc <= until are reconciled")
    String untilStr;

    @Option(
            names = "--read-only",
            description =
                    "Open the RocksDB envelope log in read-only mode (default: secondary)."
                            + " READ_ONLY is faster but cannot tail a live primary writer.")
    boolean readOnly;

    @Option(
            names = "--source",
            required = true,
            description = "Source connection string (JDBC URL) or file path (CSV/JSON)")
    String source;

    @Option(
            names = "--source-type",
            required = true,
            description = "Source type: jdbc | csv | json")
    String sourceType;

    @Option(names = "--table", description = "Source table name (required when --source-type jdbc)")
    String table;

    @Option(names = "--source-user", description = "JDBC username (for --source-type jdbc)")
    String sourceUser;

    @Option(names = "--source-password", description = "JDBC password (for --source-type jdbc)")
    String sourcePassword;

    @Option(
            names = "--tx-id-column",
            required = true,
            description = "Column / field name carrying the transaction identifier")
    String txIdColumn;

    @Option(
            names = "--compare-columns",
            required = true,
            split = ",",
            description = "Comma-separated list of columns to compare field-by-field")
    List<String> compareColumns;

    @Option(
            names = "--pii-columns",
            split = ",",
            description =
                    "Comma-separated columns containing PII (will be re-pseudonymized for"
                            + " comparison)")
    List<String> piiColumns = List.of();

    @Option(
            names = "--pii-key-file",
            description = "Path to a PKCS12 keystore providing the pseudonymization key")
    Path piiKeyFile;

    @Option(
            names = "--pii-key-env",
            description =
                    "Active key ID for the EnvPseudonymKeyStore (env vars CARVETRACE_PII_KEY_*)")
    String piiKeyEnv;

    @Option(
            names = "--time-tolerance",
            description = "Acceptable delta between HLC and source timestamp (default: 5s)",
            defaultValue = "PT5S")
    Duration timeTolerance;

    @Option(
            names = "--time-column",
            description = "Source column carrying the row timestamp (default: created_at)",
            defaultValue = "created_at")
    String timeColumn;

    @Option(names = "--output", description = "Output file path (default: stdout)")
    Path output;

    @Option(
            names = "--format",
            description = "Output format: json | markdown (default: json)",
            defaultValue = "json")
    String format;

    @Option(names = "--verbose", description = "Detailed event-by-event log")
    boolean verbose;

    @Option(
            names = "--output-report",
            description =
                    "Optional — also emit a signed CarveTrace report to this path. Format"
                            + " is selected by --report-format. Requires --signing-key.")
    Path outputReport;

    @Option(
            names = "--report-format",
            description =
                    "Format for --output-report : html | pdf | markdown | json | all"
                            + " (default: pdf)",
            defaultValue = "pdf")
    String reportFormat;

    @Option(
            names = "--signing-key",
            description =
                    "Path to an unencrypted PKCS#8 PEM EC private key — used to sign the"
                            + " --output-report attestation. Only required when --output-report is set.")
    Path signingKey;

    @Option(
            names = "--tsa-anchors-dir",
            description =
                    "Optional — directory containing TSA anchors (.tsaa proto files,"
                            + " produced by the carvetrace-sdk-spring-boot-starter TSA scheduler) to embed"
                            + " in the signed report.")
    Path tsaAnchorsDir;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();

        // Mutual exclusion : exactly one of --ctp / --carve-data
        boolean hasCtp = ctpFile != null;
        boolean hasCarveData = carveData != null;
        if (hasCtp && hasCarveData) {
            err.println("--ctp and --carve-data are mutually exclusive — pick one read mode");
            return 3;
        }
        if (!hasCtp && !hasCarveData) {
            err.println("one of --ctp or --carve-data is required");
            return 3;
        }
        if (hasCtp && !Files.exists(ctpFile)) {
            err.println("ctp file not found: " + ctpFile);
            return 3;
        }
        if (hasCarveData && !Files.isDirectory(carveData)) {
            err.println("carve-data dir not found or not a directory: " + carveData);
            return 3;
        }

        if ("jdbc".equalsIgnoreCase(sourceType) && (table == null || table.isBlank())) {
            err.println("--table is required when --source-type jdbc");
            return 3;
        }
        if (!List.of("jdbc", "csv", "json").contains(sourceType.toLowerCase())) {
            err.println("unknown --source-type: " + sourceType + " (expected jdbc|csv|json)");
            return 3;
        }
        if (!List.of("json", "markdown").contains(format.toLowerCase())) {
            err.println("unknown --format: " + format + " (expected json|markdown)");
            return 3;
        }
        if (outputReport != null) {
            if (signingKey == null) {
                err.println("--output-report requires --signing-key");
                return 3;
            }
            if (!List.of("html", "pdf", "markdown", "json", "all")
                    .contains(reportFormat.toLowerCase())) {
                err.println(
                        "unknown --report-format: "
                                + reportFormat
                                + " (expected html|pdf|markdown|json|all)");
                return 3;
            }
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
            err.println(
                    "--since / --until must be ISO-8601 instants (e.g. 2026-05-15T00:00:00Z): "
                            + e.getMessage());
            return 3;
        }

        ReconcileOptions options =
                new ReconcileOptions(
                        Optional.ofNullable(ctpFile),
                        Optional.ofNullable(carveData),
                        Optional.ofNullable(producerId),
                        Optional.of(shardId),
                        Optional.ofNullable(publicKey),
                        since,
                        until,
                        readOnly,
                        source,
                        sourceType.toLowerCase(),
                        Optional.ofNullable(table),
                        Optional.ofNullable(sourceUser),
                        Optional.ofNullable(sourcePassword),
                        txIdColumn,
                        compareColumns,
                        piiColumns,
                        Optional.ofNullable(piiKeyFile),
                        Optional.ofNullable(piiKeyEnv),
                        timeTolerance,
                        timeColumn,
                        Optional.ofNullable(output),
                        format.toLowerCase(),
                        Optional.ofNullable(outputReport),
                        reportFormat.toLowerCase(),
                        Optional.ofNullable(signingKey),
                        Optional.ofNullable(tsaAnchorsDir),
                        verbose,
                        producerDisplayName,
                        sourceName);

        ReconcileRunner runner = new ReconcileRunner(options, out, err);

        // v0.2.1 — wrap with Micrometer timer; record verdict-tagged counter after.
        Timer.Sample sample = Timer.start();
        ReconcileResult result = runner.run();
        sample.stop(
                Timer.builder("carvetrace_reconcile_duration_seconds")
                        .description("Latency of a single reconcile invocation")
                        .publishPercentileHistogram()
                        .register(Metrics.globalRegistry));
        Counter.builder("carvetrace_reconcile_runs_total")
                .description("Reconcile runs by verdict")
                .tag("verdict", String.valueOf(result.verdict()))
                .register(Metrics.globalRegistry)
                .increment();

        if (verbose) {
            out.println();
            out.println("verdict: " + result.verdict());
            out.println("exit code: " + result.exitCode());
        }
        out.flush();
        return result.exitCode();
    }
}
