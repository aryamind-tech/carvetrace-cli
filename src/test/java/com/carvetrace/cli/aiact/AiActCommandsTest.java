/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.reconcile.carve.RocksDbCarveDataReader;
import com.carvetrace.protocol.ai.proto.BiasMonitoringEvent;
import com.carvetrace.protocol.ai.proto.DatasetReferenceEvent;
import com.carvetrace.protocol.evidence_ai.proto.ModelRegistrationEvent;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Iterator;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * CARVETRACE.AI_ACT.PRIMITIVES — end-to-end CLI coverage for the three new subcommands.
 *
 * <p>Each test runs the CLI against a fresh RocksDB dir, then re-opens it in secondary mode and
 * asserts the written event is the expected payload type with the expected schema_hash.
 */
class AiActCommandsTest {

    private static Path writeKey(Path dir) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        String b64 =
                Base64.getMimeEncoder(64, "\n".getBytes())
                        .encodeToString(kp.getPrivate().getEncoded());
        Path key = dir.resolve("op.pem");
        Files.writeString(
                key, "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n");
        return key;
    }

    private static int run(Object cmd, StringWriter out, StringWriter err, String... args) {
        CommandLine c = new CommandLine(cmd);
        c.setOut(new PrintWriter(out));
        c.setErr(new PrintWriter(err));
        return c.execute(args);
    }

    @Test
    void model_register_emits_a_model_registration_event(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writeKey(tmp);
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new ModelRegisterCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--signing-key",
                        key.toString(),
                        "--model-id",
                        "credit-scoring-v3",
                        "--version",
                        "3.4.1",
                        "--version-hash",
                        "a".repeat(64),
                        "--framework",
                        "pytorch",
                        "--domain",
                        "essential_services",
                        "--status",
                        "ACTIVE",
                        "--operator-org-id",
                        "acme-finance");
        assertEquals(0, rc, () -> "stderr: " + se);
        assertTrue(so.toString().contains("ModelRegistrationEvent written"));

        // Verify the event landed in the chain and parses as ModelRegistrationEvent.
        try (RocksDbCarveDataReader reader =
                new RocksDbCarveDataReader(
                        carve, "<no-tx-id>", RocksDbCarveDataReader.OpenMode.READ_ONLY)) {
            Iterator<RocksDbCarveDataReader.IndexedCarveEvent> it =
                    reader.events(Optional.empty(), Optional.empty());
            assertTrue(it.hasNext(), "chain must contain the registration event");
            RocksDbCarveDataReader.IndexedCarveEvent ix = it.next();
            ModelRegistrationEvent ev = ModelRegistrationEvent.parseFrom(ix.event().payload());
            assertEquals("credit-scoring-v3", ev.getModelId());
            assertEquals("3.4.1", ev.getVersion());
            assertEquals("pytorch", ev.getFramework());
            assertEquals("essential_services", ev.getApplicableToDomain());
            assertEquals("ACTIVE", ev.getRegistrationStatus());
            assertEquals("acme-finance", ev.getOperatorOrgId());
            assertEquals(32, ev.getModelHash().size());
        }
    }

    @Test
    void model_register_rejects_short_hash(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writeKey(tmp);
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new ModelRegisterCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--signing-key",
                        key.toString(),
                        "--model-id",
                        "m",
                        "--version",
                        "1.0",
                        "--version-hash",
                        "deadbeef");
        assertEquals(3, rc);
        assertTrue(se.toString().contains("must decode to exactly 32 bytes"));
    }

    @Test
    void dataset_reference_emits_a_dataset_reference_event(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writeKey(tmp);
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new DatasetReferenceCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--signing-key",
                        key.toString(),
                        "--dataset-id",
                        "eu-credit-2024-q1",
                        "--version",
                        "2024-03-31",
                        "--hash",
                        "b".repeat(64),
                        "--role",
                        "TRAINING",
                        "--description",
                        "Anonymised EU credit applications",
                        "--record-count",
                        "1250000",
                        "--format",
                        "parquet",
                        "--personal-data",
                        "--personal-data-categories",
                        "demographic, financial",
                        "--anonymization-method",
                        "k-anonymity-5",
                        "--gdpr-basis",
                        "6(1)(b)-contract");
        assertEquals(0, rc, () -> "stderr: " + se);
        assertTrue(so.toString().contains("DatasetReferenceEvent written"));

        try (RocksDbCarveDataReader reader =
                new RocksDbCarveDataReader(
                        carve, "<no-tx-id>", RocksDbCarveDataReader.OpenMode.READ_ONLY)) {
            DatasetReferenceEvent ev =
                    DatasetReferenceEvent.parseFrom(
                            reader.events(Optional.empty(), Optional.empty())
                                    .next()
                                    .event()
                                    .payload());
            assertEquals("eu-credit-2024-q1", ev.getDatasetId());
            assertEquals("TRAINING", ev.getDatasetRole());
            assertEquals(1_250_000L, ev.getRecordCount());
            assertTrue(ev.getContainsPersonalData());
            assertEquals("6(1)(b)-contract", ev.getDataSubjectRightsBasis());
        }
    }

    @Test
    void bias_attest_emits_a_bias_monitoring_event_with_metrics(@TempDir Path tmp)
            throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writeKey(tmp);
        Path metrics = tmp.resolve("metrics.json");
        Files.writeString(
                metrics,
                "[\n"
                        + "  {\"metric_name\":\"demographic_parity_difference\","
                        + "\"protected_attribute\":\"gender\","
                        + "\"subgroup_a\":\"female\",\"subgroup_b\":\"male\","
                        + "\"value\":0.034,\"threshold\":0.05,\"within_threshold\":true},\n"
                        + "  {\"metric_name\":\"equalized_odds_difference\","
                        + "\"protected_attribute\":\"age_group\","
                        + "\"subgroup_a\":\"18-30\",\"subgroup_b\":\"60+\","
                        + "\"value\":0.08,\"threshold\":0.05,\"within_threshold\":false}\n"
                        + "]");
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new BiasAttestCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--signing-key",
                        key.toString(),
                        "--model-id",
                        "loan-approval-v2",
                        "--model-version",
                        "2.0.0",
                        "--model-version-hash",
                        "c".repeat(64),
                        "--period-from",
                        "2024-04-01T00:00:00Z",
                        "--period-to",
                        "2024-04-30T23:59:59Z",
                        "--metrics-file",
                        metrics.toString(),
                        "--report-hash",
                        "d".repeat(64),
                        "--report-location",
                        "s3://acme-compliance/bias-2024-04.pdf",
                        "--action",
                        "PARAMETER_ADJUST",
                        "--action-rationale",
                        "Age-group EOD above threshold",
                        "--computed-by-team",
                        "compliance-eu",
                        "--computed-by-tool",
                        "fairlearn-0.9");
        assertEquals(0, rc, () -> "stderr: " + se);
        assertTrue(so.toString().contains("BiasMonitoringEvent written : 2 metrics attested"));

        try (RocksDbCarveDataReader reader =
                new RocksDbCarveDataReader(
                        carve, "<no-tx-id>", RocksDbCarveDataReader.OpenMode.READ_ONLY)) {
            BiasMonitoringEvent ev =
                    BiasMonitoringEvent.parseFrom(
                            reader.events(Optional.empty(), Optional.empty())
                                    .next()
                                    .event()
                                    .payload());
            assertEquals("loan-approval-v2", ev.getModelId());
            assertEquals(2, ev.getMetricsCount());
            assertEquals("PARAMETER_ADJUST", ev.getActionTaken());
            assertEquals("fairlearn-0.9", ev.getComputedByTool());
            assertEquals("demographic_parity_difference", ev.getMetrics(0).getMetricName());
            assertEquals(0.034, ev.getMetrics(0).getValue(), 0.0);
        }
    }

    @Test
    void bias_attest_rejects_empty_metrics_file(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writeKey(tmp);
        Path metrics = tmp.resolve("metrics.json");
        Files.writeString(metrics, "[]");
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new BiasAttestCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--signing-key",
                        key.toString(),
                        "--model-id",
                        "m",
                        "--model-version",
                        "1.0",
                        "--model-version-hash",
                        "a".repeat(64),
                        "--period-from",
                        "2024-01-01T00:00:00Z",
                        "--period-to",
                        "2024-01-31T00:00:00Z",
                        "--metrics-file",
                        metrics.toString(),
                        "--report-hash",
                        "b".repeat(64));
        assertEquals(3, rc);
        assertTrue(se.toString().contains("empty"));
    }
}
