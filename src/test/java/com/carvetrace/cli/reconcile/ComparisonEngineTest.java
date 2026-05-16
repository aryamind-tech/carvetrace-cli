/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.reconcile.ctp.CtpReader;
import com.carvetrace.cli.reconcile.source.SourceAdapter;
import com.carvetrace.cli.reconcile.source.SourceRecord;
import com.carvetrace.sdk.pii.EnvPseudonymKeyStore;
import com.carvetrace.sdk.pii.HmacPseudonymizer;
import com.carvetrace.sdk.pii.Pseudonymizer;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ComparisonEngineTest {

    /** In-memory SourceAdapter that returns a fixed list of SourceRecords. */
    static final class FixedSource implements SourceAdapter {
        private final List<SourceRecord> records;

        FixedSource(List<SourceRecord> records) {
            this.records = records;
        }

        @Override
        public Iterator<SourceRecord> records() {
            return records.iterator();
        }

        @Override
        public Set<String> availableColumns() {
            return Set.of();
        }

        @Override
        public void close() {}
    }

    private ReconcileOptions opts(
            Path ctp, List<String> compareCols, List<String> piiCols, Duration tol) {
        return new ReconcileOptions(
                Optional.of(ctp),
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                false,
                "in-memory",
                "json",
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                "tx_id",
                compareCols,
                piiCols,
                Optional.empty(),
                Optional.empty(),
                tol,
                "created_at",
                Optional.empty(),
                "json",
                Optional.empty(),
                "pdf",
                Optional.empty(),
                Optional.empty(),
                false);
    }

    private Pseudonymizer p() {
        byte[] key = "0123456789abcdef0123456789abcdef".getBytes();
        return new HmacPseudonymizer(
                new EnvPseudonymKeyStore(
                        "k",
                        Map.of("CARVETRACE_PII_KEY_K", Base64.getEncoder().encodeToString(key))));
    }

    private Map<String, Object> kv(Object... kvs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kvs.length; i += 2) m.put((String) kvs[i], kvs[i + 1]);
        return m;
    }

    private Path writeCtp(Path tmp, String json) throws IOException {
        Path ctp = tmp.resolve("test.ctp");
        Files.writeString(ctp, json);
        return ctp;
    }

    @Test
    void perfect_match_returns_passed_exit_zero(@TempDir Path tmp) throws IOException {
        Path ctp =
                writeCtp(
                        tmp,
                        "[{\"tx_id\":\"tx-1\",\"amount\":100,\"hlc\":1715600000000},"
                                + "{\"tx_id\":\"tx-2\",\"amount\":200,\"hlc\":1715600001000}]");
        FixedSource src =
                new FixedSource(
                        List.of(
                                new SourceRecord("tx-1", kv("amount", 100), Optional.empty()),
                                new SourceRecord("tx-2", kv("amount", 200), Optional.empty())));
        ComparisonEngine eng =
                new ComparisonEngine(
                        opts(ctp, List.of("amount"), List.of(), Duration.ofSeconds(5)),
                        Optional.empty());
        ReconcileReport report = eng.reconcile(new CtpReader(ctp, "tx_id"), src);
        assertEquals(0, report.exitCode());
        assertTrue(report.verdict().startsWith("RECONCILIATION_PASSED"));
        assertEquals(2, report.summary().matched());
        assertEquals(0, report.summary().tamperingCount());
    }

    @Test
    void missing_proof_returns_passed_with_gaps(@TempDir Path tmp) throws IOException {
        Path ctp = writeCtp(tmp, "[{\"tx_id\":\"tx-1\",\"amount\":100,\"hlc\":1715600000000}]");
        FixedSource src =
                new FixedSource(
                        List.of(
                                new SourceRecord("tx-1", kv("amount", 100), Optional.empty()),
                                new SourceRecord("tx-99", kv("amount", 999), Optional.empty())));
        ComparisonEngine eng =
                new ComparisonEngine(
                        opts(ctp, List.of("amount"), List.of(), Duration.ofSeconds(5)),
                        Optional.empty());
        ReconcileReport report = eng.reconcile(new CtpReader(ctp, "tx_id"), src);
        assertEquals(1, report.exitCode());
        assertEquals(1, report.missingProof().size());
        assertEquals("tx-99", report.missingProof().get(0).txId());
    }

    @Test
    void extra_in_ctp_returns_passed_with_gaps(@TempDir Path tmp) throws IOException {
        Path ctp =
                writeCtp(
                        tmp,
                        "[{\"tx_id\":\"tx-1\",\"amount\":100,\"hlc\":1715600000000},"
                                + "{\"tx_id\":\"tx-extra\",\"amount\":50,\"hlc\":1715600002000}]");
        FixedSource src =
                new FixedSource(
                        List.of(new SourceRecord("tx-1", kv("amount", 100), Optional.empty())));
        ComparisonEngine eng =
                new ComparisonEngine(
                        opts(ctp, List.of("amount"), List.of(), Duration.ofSeconds(5)),
                        Optional.empty());
        ReconcileReport report = eng.reconcile(new CtpReader(ctp, "tx_id"), src);
        assertEquals(1, report.exitCode());
        assertEquals(1, report.extraInCtp().size());
        assertEquals("tx-extra", report.extraInCtp().get(0).txId());
    }

    @Test
    void amount_discrepancy_returns_tampered_exit_two(@TempDir Path tmp) throws IOException {
        Path ctp = writeCtp(tmp, "[{\"tx_id\":\"tx-1\",\"amount\":100,\"hlc\":1715600000000}]");
        FixedSource src =
                new FixedSource(
                        List.of(new SourceRecord("tx-1", kv("amount", 999), Optional.empty())));
        ComparisonEngine eng =
                new ComparisonEngine(
                        opts(ctp, List.of("amount"), List.of(), Duration.ofSeconds(5)),
                        Optional.empty());
        ReconcileReport report = eng.reconcile(new CtpReader(ctp, "tx_id"), src);
        assertEquals(2, report.exitCode());
        assertEquals(1, report.tamperingDetected().size());
        assertEquals("amount", report.tamperingDetected().get(0).column());
        assertFalse(report.tamperingDetected().get(0).piiField());
    }

    @Test
    void pii_discrepancy_reports_pseudonyms_not_raw(@TempDir Path tmp) throws IOException {
        Pseudonymizer pseudo = p();
        // ctp payload has pseudonym for cust-A, source has cust-B (different) → tampering
        String custAPseudonym = pseudo.pseudonymize("customer_id", "cust-A");
        Path ctp =
                writeCtp(
                        tmp,
                        "[{\"tx_id\":\"tx-1\",\"customer_id\":\""
                                + custAPseudonym
                                + "\",\"hlc\":1}]");
        FixedSource src =
                new FixedSource(
                        List.of(
                                new SourceRecord(
                                        "tx-1", kv("customer_id", "cust-B"), Optional.empty())));
        ComparisonEngine eng =
                new ComparisonEngine(
                        opts(ctp, List.of(), List.of("customer_id"), Duration.ofSeconds(5)),
                        Optional.of(pseudo));
        ReconcileReport report = eng.reconcile(new CtpReader(ctp, "tx_id"), src);
        assertEquals(2, report.exitCode());
        assertEquals(1, report.tamperingDetected().size());
        var entry = report.tamperingDetected().get(0);
        assertTrue(entry.piiField());
        // Reported values are PSEUDONYMS, not raw "cust-A" / "cust-B"
        assertFalse(entry.ctpValue().contains("cust-A"), "raw PII must not appear");
        assertFalse(entry.sourceValue().contains("cust-B"), "raw PII must not appear");
        assertTrue(entry.ctpValue().startsWith("customer_id:"));
        assertTrue(entry.sourceValue().startsWith("customer_id:"));
    }

    @Test
    void time_anomaly_reported_outside_tolerance(@TempDir Path tmp) throws IOException {
        // ctp HLC at t=1000ms, source at t=10000ms, tolerance=1s → anomaly (delta=9s)
        Path ctp = writeCtp(tmp, "[{\"tx_id\":\"tx-1\",\"amount\":100,\"hlc\":1000}]");
        FixedSource src =
                new FixedSource(
                        List.of(
                                new SourceRecord(
                                        "tx-1",
                                        kv("amount", 100),
                                        Optional.of(Instant.ofEpochMilli(10000)))));
        ComparisonEngine eng =
                new ComparisonEngine(
                        opts(ctp, List.of("amount"), List.of(), Duration.ofSeconds(1)),
                        Optional.empty());
        ReconcileReport report = eng.reconcile(new CtpReader(ctp, "tx_id"), src);
        assertEquals(1, report.exitCode(), "time anomaly is gap, not tampering");
        assertEquals(1, report.timeAnomalies().size());
        assertEquals(9000L, report.timeAnomalies().get(0).deltaMillis());
    }

    @Test
    void keystore_missing_with_pii_columns_skips_pii(@TempDir Path tmp) throws IOException {
        Path ctp =
                writeCtp(
                        tmp,
                        "[{\"tx_id\":\"tx-1\",\"customer_id\":\"cust-A\",\"amount\":100,\"hlc\":1}]");
        FixedSource src =
                new FixedSource(
                        List.of(
                                new SourceRecord(
                                        "tx-1",
                                        kv("customer_id", "cust-A", "amount", 100),
                                        Optional.empty())));
        ComparisonEngine eng =
                new ComparisonEngine(
                        opts(ctp, List.of("amount"), List.of("customer_id"), Duration.ofSeconds(5)),
                        Optional.empty()); // no keystore
        ReconcileReport report = eng.reconcile(new CtpReader(ctp, "tx_id"), src);
        // PII verification skipped → still passed, but summary notes skipped
        assertEquals("skipped_no_keystore", report.summary().piiVerification());
    }

    @Test
    void numeric_equivalence_handles_string_vs_bigdecimal(@TempDir Path tmp) throws IOException {
        // ctp has amount as JSON number 100 ; source has VARCHAR "100" → equivalent
        Path ctp = writeCtp(tmp, "[{\"tx_id\":\"tx-1\",\"amount\":100,\"hlc\":1}]");
        FixedSource src =
                new FixedSource(
                        List.of(new SourceRecord("tx-1", kv("amount", "100"), Optional.empty())));
        ComparisonEngine eng =
                new ComparisonEngine(
                        opts(ctp, List.of("amount"), List.of(), Duration.ofSeconds(5)),
                        Optional.empty());
        ReconcileReport report = eng.reconcile(new CtpReader(ctp, "tx_id"), src);
        assertEquals(0, report.exitCode(), "100 == \"100\" via numeric equivalence");
    }
}
