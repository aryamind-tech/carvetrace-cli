/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.annexiv;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.aiact.BiasAttestCommand;
import com.carvetrace.cli.aiact.DatasetReferenceCommand;
import com.carvetrace.cli.aiact.ModelRegisterCommand;
import com.carvetrace.cli.reconcile.report.PemKeyLoader;
import com.carvetrace.cli.verify.VerifyCommand;
import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
import com.carvetrace.verify.annex_iv.AiDecisionAuditVerifier;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class AiDecisionAuditReportCommandTest {

    private static Path writePem(Path dir) throws Exception {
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

    private static Path writePubPem(Path opPem, Path dir) throws Exception {
        java.security.PrivateKey priv = PemKeyLoader.loadPrivate(opPem);
        PublicKey pub = PemKeyLoader.publicFromPrivate(priv);
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(pub.getEncoded());
        Path p = dir.resolve("op-pub.pem");
        Files.writeString(p, "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n");
        return p;
    }

    private static int run(Object cmd, StringWriter out, StringWriter err, String... args) {
        CommandLine c = new CommandLine(cmd);
        c.setOut(new PrintWriter(out));
        c.setErr(new PrintWriter(err));
        return c.execute(args);
    }

    /**
     * E2E : write a model + dataset + bias-attest event via the AI Act CLI subcommands, then
     * generate an Annex IV supplement, then run `carvetrace verify` on the proto output.
     */
    @Test
    void e2e_ai_act_event_lifecycle_to_signed_supplement(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);

        // 1. Write a ModelRegistrationEvent.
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
        assertEquals(0, rc, () -> "model-register stderr: " + se);

        // 2. Write a DatasetReferenceEvent.
        StringWriter so2 = new StringWriter();
        StringWriter se2 = new StringWriter();
        rc =
                run(
                        new DatasetReferenceCommand(),
                        so2,
                        se2,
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
                        "--personal-data");
        assertEquals(0, rc, () -> "dataset-reference stderr: " + se2);

        // 3. Write a BiasMonitoringEvent.
        Path metrics = tmp.resolve("metrics.json");
        Files.writeString(
                metrics,
                "[{\"metric_name\":\"demographic_parity_difference\","
                        + "\"protected_attribute\":\"gender\","
                        + "\"subgroup_a\":\"female\",\"subgroup_b\":\"male\","
                        + "\"value\":0.03,\"threshold\":0.05,\"within_threshold\":true}]");
        StringWriter so3 = new StringWriter();
        StringWriter se3 = new StringWriter();
        rc =
                run(
                        new BiasAttestCommand(),
                        so3,
                        se3,
                        "--carve-data",
                        carve.toString(),
                        "--signing-key",
                        key.toString(),
                        "--model-id",
                        "credit-scoring-v3",
                        "--model-version",
                        "3.4.1",
                        "--model-version-hash",
                        "a".repeat(64),
                        "--period-from",
                        "2024-04-01T00:00:00Z",
                        "--period-to",
                        "2024-04-30T23:59:59Z",
                        "--metrics-file",
                        metrics.toString(),
                        "--report-hash",
                        "c".repeat(64),
                        "--action",
                        "NONE");
        assertEquals(0, rc, () -> "bias-attest stderr: " + se3);

        // 4. Generate the Annex IV supplement (proto format for direct verifier feed).
        Path supp = tmp.resolve("annex-iv-supp.proto");
        StringWriter so4 = new StringWriter();
        StringWriter se4 = new StringWriter();
        rc =
                run(
                        new AiDecisionAuditReportCommand(),
                        so4,
                        se4,
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--signing-key",
                        key.toString(),
                        "--output",
                        supp.toString(),
                        "--format",
                        "proto",
                        "--producer-id",
                        "acme-payments",
                        "--producer-display-name",
                        "Acme Payments",
                        "--operator-org-id",
                        "acme-finance-eu",
                        "--shard-id",
                        "0",
                        "--source-name",
                        "postgres-prod",
                        "--supplement-id",
                        "supp-2024-04");
        assertEquals(0, rc, () -> "ai-act-report stderr: " + se4);
        assertTrue(Files.exists(supp));

        // 5. Parse the produced supplement and verify cryptographically.
        AnnexIvAuditTrailSupplement parsed =
                AnnexIvAuditTrailSupplement.parseFrom(Files.readAllBytes(supp));
        assertEquals("supp-2024-04", parsed.getSupplementId());
        assertEquals(1, parsed.getModelsInPeriodCount());
        assertEquals("credit-scoring-v3", parsed.getModelsInPeriod(0).getModelId());
        assertEquals(1, parsed.getDatasetsInPeriodCount());
        assertEquals("TRAINING", parsed.getDatasetsInPeriod(0).getDatasetRole());
        assertEquals(1, parsed.getBiasObservationsCount());
        assertEquals("NONE", parsed.getBiasObservations(0).getActionTaken());
        assertEquals("VERIFIED", parsed.getAuditTrail().getIntegrityVerdict());
        assertEquals(32, parsed.getAuditTrail().getRangeMerkleRoot().size());

        PublicKey pub = PemKeyLoader.publicFromPrivate(PemKeyLoader.loadPrivate(key));
        AiDecisionAuditVerifier.Result vRes = AiDecisionAuditVerifier.verify(parsed, pub);
        assertTrue(vRes.ok(), () -> "supplement MUST verify: " + vRes);

        // 6. `carvetrace verify` accepts the proto file.
        Path pubPem = writePubPem(key, tmp);
        StringWriter so5 = new StringWriter();
        StringWriter se5 = new StringWriter();
        int verifyRc =
                run(
                        new VerifyCommand(),
                        so5,
                        se5,
                        supp.toString(),
                        "--public-key",
                        pubPem.toString());
        assertEquals(
                0,
                verifyRc,
                () ->
                        "carvetrace verify rc="
                                + verifyRc
                                + "\nstdout:\n"
                                + so5
                                + "\nstderr:\n"
                                + se5);
        assertTrue(so5.toString().contains("File type           : ANNEX-IV SUPPLEMENT"));
    }

    @Test
    void empty_period_exits_3(@TempDir Path tmp) throws Exception {
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        Path key = writePem(tmp);
        StringWriter so = new StringWriter();
        StringWriter se = new StringWriter();
        int rc =
                run(
                        new AiDecisionAuditReportCommand(),
                        so,
                        se,
                        "--carve-data",
                        carve.toString(),
                        "--signing-key",
                        key.toString(),
                        "--output",
                        tmp.resolve("empty.proto").toString(),
                        "--format",
                        "proto");
        assertNotEquals(0, rc, "empty carve-data dir must NOT exit 0");
    }
}
