/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.reconcile;

import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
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
            required = true,
            description = "Path to the .ctp file produced by CarveTrace")
    Path ctpFile;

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

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();

        if (!Files.exists(ctpFile)) {
            err.println("ctp file not found: " + ctpFile);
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

        ReconcileOptions options = new ReconcileOptions(
                ctpFile,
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
                verbose);

        ReconcileRunner runner = new ReconcileRunner(options, out, err);
        ReconcileResult result = runner.run();

        if (verbose) {
            out.println();
            out.println("verdict: " + result.verdict());
            out.println("exit code: " + result.exitCode());
        }
        out.flush();
        return result.exitCode();
    }
}
