/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.reconcile;

import io.carvetrace.cli.reconcile.carve.RocksDbCarveDataReader;
import io.carvetrace.cli.reconcile.ctp.CtpReader;
import io.carvetrace.cli.reconcile.ctp.CtpRecord;
import io.carvetrace.cli.reconcile.render.JsonReportRenderer;
import io.carvetrace.cli.reconcile.render.MarkdownReportRenderer;
import io.carvetrace.cli.reconcile.render.ReportRenderer;
import io.carvetrace.cli.reconcile.source.CsvSourceAdapter;
import io.carvetrace.cli.reconcile.source.JdbcSourceAdapter;
import io.carvetrace.cli.reconcile.source.JsonSourceAdapter;
import io.carvetrace.cli.reconcile.source.SourceAdapter;
import io.carvetrace.sdk.pii.EnvPseudonymKeyStore;
import io.carvetrace.sdk.pii.HmacPseudonymizer;
import io.carvetrace.sdk.pii.JcaPseudonymKeyStore;
import io.carvetrace.sdk.pii.Pseudonymizer;
import io.carvetrace.sdk.pii.PseudonymKeyStore;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.Optional;
import javax.sql.DataSource;

/**
 * End-to-end runner: parses options, opens the .ctp + source, runs comparison, renders report,
 * returns the verdict.
 */
final class ReconcileRunner {

    private final ReconcileOptions options;
    private final PrintWriter out;
    private final PrintWriter err;

    ReconcileRunner(ReconcileOptions options, PrintWriter out, PrintWriter err) {
        this.options = options;
        this.out = out;
        this.err = err;
    }

    ReconcileResult run() {
        if (options.verbose()) {
            out.println("carvetrace reconcile");
            if (options.ctpFile().isPresent()) {
                out.println("  ctp:           " + options.ctpFile().get());
            } else if (options.carveData().isPresent()) {
                out.println("  carve-data:    " + options.carveData().get());
                out.println("  producer-id:   " + options.producerId().orElse("default"));
                out.println("  shard-id:      " + options.shardId().orElse(0));
                out.println("  open-mode:     " + (options.readOnly() ? "READ_ONLY" : "SECONDARY"));
            }
            out.println("  source:        " + options.source());
            out.println("  source-type:   " + options.sourceType());
            options.table().ifPresent(t -> out.println("  table:         " + t));
            out.println("  tx-id-column:  " + options.txIdColumn());
            out.println("  compare cols:  " + options.compareColumns());
            if (options.hasPiiColumns()) {
                out.println("  pii cols:      " + options.piiColumns());
            }
            out.println("  time-tol:      " + options.timeTolerance());
            out.println("  format:        " + options.format());
        }

        // Build pseudonymizer if configured
        Optional<Pseudonymizer> pseudonymizer;
        try {
            pseudonymizer = buildPseudonymizer();
        } catch (Exception e) {
            err.println("failed to load pseudonym keystore: " + e.getMessage());
            return new ReconcileResult.Error("keystore load failed: " + e.getMessage());
        }
        if (options.hasPiiColumns() && pseudonymizer.isEmpty()) {
            err.println("warning: --pii-columns specified but no keystore (--pii-key-file"
                    + " or --pii-key-env) — PII verification skipped");
        }

        // Open source
        SourceAdapter source;
        try {
            source = openSource();
        } catch (Exception e) {
            err.println("failed to open source: " + e.getMessage());
            return new ReconcileResult.Error("source open failed: " + e.getMessage());
        }

        ReconcileReport report;
        try {
            ComparisonEngine engine = new ComparisonEngine(options, pseudonymizer);
            if (options.usesRocksDbDirect()) {
                RocksDbCarveDataReader.OpenMode mode = options.readOnly()
                        ? RocksDbCarveDataReader.OpenMode.READ_ONLY
                        : RocksDbCarveDataReader.OpenMode.SECONDARY;
                try (RocksDbCarveDataReader reader = new RocksDbCarveDataReader(
                        options.carveData().orElseThrow(),
                        options.txIdColumn(),
                        mode)) {
                    java.util.Iterator<CtpRecord> records =
                            reader.records(options.since(), options.until());
                    report = engine.reconcile(records, source);
                }
            } else {
                try (CtpReader ctpReader = new CtpReader(
                        options.ctpFile().orElseThrow(), options.txIdColumn())) {
                    report = engine.reconcile(ctpReader, source);
                }
            }
        } catch (Exception e) {
            err.println("reconciliation failed: " + e.getMessage());
            return new ReconcileResult.Error("comparison failed: " + e.getMessage());
        } finally {
            source.close();
        }

        // Render
        ReportRenderer renderer = "markdown".equals(options.format())
                ? new MarkdownReportRenderer()
                : new JsonReportRenderer();
        try {
            if (options.output().isPresent()) {
                try (OutputStream os = Files.newOutputStream(options.output().get())) {
                    renderer.render(report, os);
                }
                if (options.verbose()) {
                    out.println("report written to: " + options.output().get());
                }
            } else {
                renderer.render(report, new ByteToWriterStream(out));
            }
        } catch (IOException e) {
            err.println("failed to render report: " + e.getMessage());
            return new ReconcileResult.Error("render failed: " + e.getMessage());
        }

        return mapResult(report);
    }

    private ReconcileResult mapResult(ReconcileReport report) {
        return switch (report.exitCode()) {
            case 0 -> new ReconcileResult.Passed();
            case 1 -> new ReconcileResult.PassedWithGaps(
                    report.summary().missingProofCount()
                            + report.summary().extraInCtpCount()
                            + report.summary().timeAnomaliesCount());
            case 2 -> new ReconcileResult.Tampered(report.summary().tamperingCount());
            default -> new ReconcileResult.Error(report.verdict());
        };
    }

    private SourceAdapter openSource() throws Exception {
        return switch (options.sourceType()) {
            case "jdbc" -> {
                DataSource ds = openDataSource(options.source());
                yield new JdbcSourceAdapter(
                        ds,
                        options.table().orElseThrow(),
                        options.txIdColumn(),
                        options.compareColumns(),
                        options.piiColumns(),
                        options.timeColumn());
            }
            case "csv" -> new CsvSourceAdapter(
                    Path.of(options.source()),
                    options.txIdColumn(),
                    options.timeColumn());
            case "json" -> new JsonSourceAdapter(
                    Path.of(options.source()),
                    options.txIdColumn(),
                    options.timeColumn());
            default -> throw new IllegalStateException("unsupported source-type: " + options.sourceType());
        };
    }

    /**
     * Open a DataSource from a JDBC URL via {@link java.sql.DriverManager}. Works uniformly with
     * H2 + PostgreSQL + MySQL — the underlying JDBC driver must already be on the classpath.
     */
    private DataSource openDataSource(String url) throws SQLException {
        return new io.carvetrace.cli.reconcile.source.DriverManagerDataSource(
                url,
                options.sourceUser().orElse(null),
                options.sourcePassword().orElse(null));
    }

    private Optional<Pseudonymizer> buildPseudonymizer() throws Exception {
        if (options.piiKeyFile().isPresent()) {
            // Caller must provide key/store passwords via env or interactive — for v0.1 use empty
            // passwords (compatible with the test fixture pattern). Production deployments override
            // via system properties.
            char[] storePw = System.getProperty("carvetrace.pii.store-password", "").toCharArray();
            char[] keyPw = System.getProperty("carvetrace.pii.key-password", "").toCharArray();
            String activeKeyId = System.getProperty("carvetrace.pii.active-key-id", "default");
            PseudonymKeyStore ks = new JcaPseudonymKeyStore(
                    options.piiKeyFile().get(), storePw, keyPw, activeKeyId);
            return Optional.of(new HmacPseudonymizer(ks));
        }
        if (options.piiKeyEnv().isPresent()) {
            PseudonymKeyStore ks = new EnvPseudonymKeyStore(options.piiKeyEnv().get());
            return Optional.of(new HmacPseudonymizer(ks));
        }
        return Optional.empty();
    }

    /** Tiny adapter so the renderer can write to a PrintWriter. */
    private static final class ByteToWriterStream extends OutputStream {
        private final PrintWriter w;
        ByteToWriterStream(PrintWriter w) { this.w = w; }
        @Override public void write(int b) { w.write((char) (b & 0xff)); }
        @Override public void write(byte[] b, int off, int len) {
            w.write(new String(b, off, len, java.nio.charset.StandardCharsets.UTF_8));
        }
        @Override public void flush() { w.flush(); }
    }
}
