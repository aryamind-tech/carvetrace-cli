/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile;

import com.carvetrace.cli.reconcile.carve.RocksDbCarveDataReader;
import com.carvetrace.cli.reconcile.ctp.CtpReader;
import com.carvetrace.cli.reconcile.ctp.CtpRecord;
import com.carvetrace.cli.reconcile.render.JsonReportRenderer;
import com.carvetrace.cli.reconcile.render.ReportRenderer;
import com.carvetrace.cli.reconcile.report.CanonicalReportFromReconcileAdapter;
import com.carvetrace.cli.reconcile.report.PemKeyLoader;
import com.carvetrace.cli.reconcile.source.CsvSourceAdapter;
import com.carvetrace.cli.reconcile.source.JdbcSourceAdapter;
import com.carvetrace.cli.reconcile.source.JsonSourceAdapter;
import com.carvetrace.cli.reconcile.source.SourceAdapter;
import com.carvetrace.protocol.report.proto.Attestation;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.sdk.pii.EnvPseudonymKeyStore;
import com.carvetrace.sdk.pii.HmacPseudonymizer;
import com.carvetrace.sdk.pii.JcaPseudonymKeyStore;
import com.carvetrace.sdk.pii.PseudonymKeyStore;
import com.carvetrace.sdk.pii.Pseudonymizer;
import com.carvetrace.verify.report.AttestationSigner;
import com.carvetrace.verify.report.render.HtmlReportRenderer;
import com.carvetrace.verify.report.render.PdfReportRenderer;
import com.carvetrace.verify.report.render.RenderedReport;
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
 *
 * <p>Two entry points :
 *
 * <ul>
 *   <li>{@link #run()} — CLI path : compare, render to {@code out} or to the configured output
 *       file, optionally emit a signed report, and return a verdict enum.
 *   <li>{@link #runReport()} — REST path : compare only, no rendering or signed-report emission,
 *       and return the raw {@link ReconcileReport} so callers can project it into their own DTO
 *       shape.
 * </ul>
 */
public final class ReconcileRunner {

    private final ReconcileOptions options;
    private final PrintWriter out;
    private final PrintWriter err;

    public ReconcileRunner(ReconcileOptions options, PrintWriter out, PrintWriter err) {
        this.options = options;
        this.out = out;
        this.err = err;
    }

    /**
     * REST-friendly variant of {@link #run()} : runs the comparison and returns the {@link
     * ReconcileReport}, with no rendering and no signed-report emission. Throws on any failure so
     * the caller can map to its own error shape.
     */
    public ReconcileReport runReport() throws ReconcileException {
        Optional<Pseudonymizer> pseudonymizer;
        try {
            pseudonymizer = buildPseudonymizer();
        } catch (Exception e) {
            throw new ReconcileException("keystore load failed: " + e.getMessage(), e);
        }

        SourceAdapter source;
        try {
            source = openSource();
        } catch (Exception e) {
            throw new ReconcileException("source open failed: " + e.getMessage(), e);
        }

        try {
            ComparisonEngine engine = new ComparisonEngine(options, pseudonymizer);
            if (options.usesRocksDbDirect()) {
                RocksDbCarveDataReader.OpenMode mode =
                        options.readOnly()
                                ? RocksDbCarveDataReader.OpenMode.READ_ONLY
                                : RocksDbCarveDataReader.OpenMode.SECONDARY;
                try (RocksDbCarveDataReader reader =
                        new RocksDbCarveDataReader(
                                options.carveData().orElseThrow(), options.txIdColumn(), mode)) {
                    java.util.Iterator<CtpRecord> records =
                            reader.records(options.since(), options.until());
                    return engine.reconcile(records, source);
                }
            }
            try (CtpReader ctpReader =
                    new CtpReader(options.ctpFile().orElseThrow(), options.txIdColumn())) {
                return engine.reconcile(ctpReader, source);
            }
        } catch (Exception e) {
            throw new ReconcileException("comparison failed: " + e.getMessage(), e);
        } finally {
            source.close();
        }
    }

    /** Checked exception bubbled out of {@link #runReport()}. */
    public static final class ReconcileException extends Exception {
        public ReconcileException(String message, Throwable cause) {
            super(message, cause);
        }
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
            err.println(
                    "warning: --pii-columns specified but no keystore (--pii-key-file"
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
                RocksDbCarveDataReader.OpenMode mode =
                        options.readOnly()
                                ? RocksDbCarveDataReader.OpenMode.READ_ONLY
                                : RocksDbCarveDataReader.OpenMode.SECONDARY;
                try (RocksDbCarveDataReader reader =
                        new RocksDbCarveDataReader(
                                options.carveData().orElseThrow(), options.txIdColumn(), mode)) {
                    java.util.Iterator<CtpRecord> records =
                            reader.records(options.since(), options.until());
                    report = engine.reconcile(records, source);
                }
            } else {
                try (CtpReader ctpReader =
                        new CtpReader(options.ctpFile().orElseThrow(), options.txIdColumn())) {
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
        ReportRenderer renderer =
                "markdown".equals(options.format())
                        ? new com.carvetrace.cli.reconcile.render.MarkdownReportRenderer()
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

        // v0.1.1 — emit a signed CarveTrace report alongside the JSON/Markdown if requested.
        if (options.outputReport().isPresent() && options.signingKey().isPresent()) {
            try {
                emitSignedReport(
                        report,
                        options.outputReport().get(),
                        options.reportFormat(),
                        options.signingKey().get());
                if (options.verbose()) {
                    out.println("signed report written : " + options.outputReport().get());
                }
            } catch (Exception e) {
                err.println("failed to emit signed report: " + e.getMessage());
                return new ReconcileResult.Error("signed-report emit failed: " + e.getMessage());
            }
        }

        return mapResult(report);
    }

    private void emitSignedReport(
            ReconcileReport reconcileReport,
            java.nio.file.Path outputPath,
            String format,
            java.nio.file.Path signingKeyPem)
            throws Exception {
        java.security.PrivateKey privKey = PemKeyLoader.loadPrivate(signingKeyPem);
        // Derive the matching public key (Q = d × G) and use ITS encoded SPKI for the
        // fingerprint — that's what AttestationVerifier checks against. The fingerprint of the
        // PRIVATE key would never match anything the verifier can recompute from the public key.
        java.security.PublicKey pubKey = PemKeyLoader.publicFromPrivate(privKey);
        byte[] producerKeyFingerprint = PemKeyLoader.fingerprintOf(pubKey);

        long generatedAtHlc = System.currentTimeMillis();
        // v0.1.1 — chain root is empty for the cli reconcile path (the operator does not yet
        // load the producer's chain head store). Phase 4.3 wires the real chain root.
        byte[] chainRoot = new byte[32];

        CanonicalReport canonical =
                CanonicalReportFromReconcileAdapter.adapt(
                        reconcileReport,
                        options,
                        chainRoot,
                        producerKeyFingerprint,
                        generatedAtHlc);
        Attestation attestation =
                AttestationSigner.sign(canonical, privKey, producerKeyFingerprint, generatedAtHlc);
        RenderedReport rendered = new RenderedReport(canonical, attestation);

        java.util.Map<String, byte[]> outputs = new java.util.LinkedHashMap<>();
        switch (format) {
            case "html" -> outputs.put("html", HtmlReportRenderer.render(rendered));
            case "pdf" -> outputs.put("pdf", PdfReportRenderer.render(rendered));
            case "markdown" ->
                    outputs.put(
                            "markdown",
                            com.carvetrace.verify.report.render.MarkdownReportRenderer.render(
                                    rendered));
            case "json" ->
                    outputs.put(
                            "json",
                            com.carvetrace.verify.report.render.JsonReportRenderer.render(
                                    rendered));
            case "all" -> {
                outputs.put("html", HtmlReportRenderer.render(rendered));
                outputs.put("pdf", PdfReportRenderer.render(rendered));
                outputs.put(
                        "markdown",
                        com.carvetrace.verify.report.render.MarkdownReportRenderer.render(
                                rendered));
                outputs.put(
                        "json",
                        com.carvetrace.verify.report.render.JsonReportRenderer.render(rendered));
            }
            default -> throw new IllegalStateException("unknown report format: " + format);
        }

        for (java.util.Map.Entry<String, byte[]> e : outputs.entrySet()) {
            java.nio.file.Path target;
            if ("all".equals(format)) {
                target =
                        outputPath.resolveSibling(
                                outputPath.getFileName().toString()
                                        + "."
                                        + extensionFor(e.getKey()));
            } else {
                target = outputPath;
            }
            java.nio.file.Files.write(target, e.getValue());
        }
    }

    private static String extensionFor(String format) {
        return switch (format) {
            case "html" -> "html";
            case "pdf" -> "pdf";
            case "markdown" -> "md";
            case "json" -> "json";
            default -> "out";
        };
    }

    private ReconcileResult mapResult(ReconcileReport report) {
        return switch (report.exitCode()) {
            case 0 -> new ReconcileResult.Passed();
            case 1 ->
                    new ReconcileResult.PassedWithGaps(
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
            case "csv" ->
                    new CsvSourceAdapter(
                            Path.of(options.source()), options.txIdColumn(), options.timeColumn());
            case "json" ->
                    new JsonSourceAdapter(
                            Path.of(options.source()), options.txIdColumn(), options.timeColumn());
            default ->
                    throw new IllegalStateException(
                            "unsupported source-type: " + options.sourceType());
        };
    }

    /**
     * Open a DataSource from a JDBC URL via {@link java.sql.DriverManager}. Works uniformly with H2
     * + PostgreSQL + MySQL — the underlying JDBC driver must already be on the classpath.
     */
    private DataSource openDataSource(String url) throws SQLException {
        return new com.carvetrace.cli.reconcile.source.DriverManagerDataSource(
                url, options.sourceUser().orElse(null), options.sourcePassword().orElse(null));
    }

    private Optional<Pseudonymizer> buildPseudonymizer() throws Exception {
        if (options.piiKeyFile().isPresent()) {
            // Caller must provide key/store passwords via env or interactive — for v0.1 use empty
            // passwords (compatible with the test fixture pattern). Production deployments override
            // via system properties.
            char[] storePw = System.getProperty("carvetrace.pii.store-password", "").toCharArray();
            char[] keyPw = System.getProperty("carvetrace.pii.key-password", "").toCharArray();
            String activeKeyId = System.getProperty("carvetrace.pii.active-key-id", "default");
            PseudonymKeyStore ks =
                    new JcaPseudonymKeyStore(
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

        ByteToWriterStream(PrintWriter w) {
            this.w = w;
        }

        @Override
        public void write(int b) {
            w.write((char) (b & 0xff));
        }

        @Override
        public void write(byte[] b, int off, int len) {
            w.write(new String(b, off, len, java.nio.charset.StandardCharsets.UTF_8));
        }

        @Override
        public void flush() {
            w.flush();
        }
    }
}
