/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.e2e;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.crypto.PemKeyLoader;
import com.carvetrace.cli.report.MockTsaHttpServer;
import com.carvetrace.cli.report.ReportCommand;
import com.carvetrace.cli.verify.VerifyCommand;
import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.carvetrace.verify.report.AttestationVerifier;
import com.carvetrace.verify.report.RangeCompletenessVerifier;
import com.carvetrace.verify.report.render.RenderedReport;
import com.carvetrace.verify.report.render.RenderedReportParser;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * USER.REPORT.UPGRADE.V2 E2E.1 — happy-path compliance officer flow.
 *
 * <p>Producer writes a mix of AI inference + human oversight + normal events. Operator runs {@code
 * carvetrace report --format pdf --tsa-anchor-now} pointing at a mock TSA. Verifier confirms :
 * v0.1.2 fields populated, attestation signed, range completeness valid, fresh TSA anchor embedded.
 * End-to-end through every Phase 1-5 path.
 */
class UserReportE2EHappyPathTest {

    private static Path writePem(Path dir) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = g.generateKeyPair();
        byte[] pkcs8 = kp.getPrivate().getEncoded();
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(pkcs8);
        Path key = dir.resolve("op.pem");
        Files.writeString(
                key, "-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n");
        return key;
    }

    private static Path writePubPem(Path opPem, Path dir) throws Exception {
        java.security.PrivateKey priv = PemKeyLoader.loadPrivate(opPem);
        PublicKey pub = PemKeyLoader.publicFromPrivate(priv);
        byte[] x509 = pub.getEncoded();
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(x509);
        Path p = dir.resolve("op-pub.pem");
        Files.writeString(p, "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n");
        return p;
    }

    @Test
    void compliance_officer_happy_path(@TempDir Path tmp) throws Exception {
        // 1. Producer writes a chain : 5 inference-shaped + 3 oversight-shaped events.
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            for (int i = 0; i < 5; i++) {
                ctx.writeEvent(("inference-" + i).getBytes(), new byte[32], List.of());
            }
            // CARVETRACE.SCHEMA_INTEGRITY Piece 0 follow-up (2026-06-03) — emit typed
            // HumanOversightEvent proto stamped with the real HUMAN_OVERSIGHT schema_hash,
            // not the historical text-blob with zero hash (that path was removed alongside
            // the forgeable text-prefix heuristic).
            byte[] fp = new byte[32];
            java.util.Arrays.fill(fp, (byte) 0xaa);
            byte[] sig = new byte[32];
            java.util.Arrays.fill(sig, (byte) 0xbb);
            for (int i = 0; i < 3; i++) {
                byte[] oversight =
                        com.carvetrace.protocol.ai.proto.HumanOversightEvent.newBuilder()
                                .setInferenceEventHash(
                                        com.google.protobuf.ByteString.copyFrom(new byte[32]))
                                .setReviewerId("reviewer-" + i)
                                .setAction(com.carvetrace.protocol.ai.proto.OversightAction.APPROVE)
                                .setRationale("ok-" + i)
                                .setReviewedHlc(i)
                                .setReviewerKeyFingerprint(
                                        com.google.protobuf.ByteString.copyFrom(fp))
                                .setReviewerSignature(com.google.protobuf.ByteString.copyFrom(sig))
                                .build()
                                .toByteArray();
                ctx.writeEvent(
                        oversight,
                        com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes.HUMAN_OVERSIGHT,
                        List.of());
            }
        }
        Path opPem = writePem(tmp);
        Path output = tmp.resolve("monthly.pdf");

        // 2. Operator runs `carvetrace report` pointing at a mock TSA. ANCHOR_SIMPLIFICATION :
        // TSA is now mandatory ; --tsa-anchor-now removed. The mock provider URL exercises the
        // TSA-success path without external network.
        try (MockTsaHttpServer mock = MockTsaHttpServer.start()) {
            CommandLine cmd = new CommandLine(new ReportCommand());
            cmd.setOut(new PrintWriter(new StringWriter()));
            cmd.setErr(new PrintWriter(new StringWriter()));
            int rc =
                    cmd.execute(
                            "--carve-data",
                            carve.toString(),
                            "--read-only",
                            "--signing-key",
                            opPem.toString(),
                            "--output",
                            output.toString(),
                            "--format",
                            "pdf",
                            "--producer-id",
                            "acme-payments",
                            "--producer-display-name",
                            "Acme Payments — EU Shard",
                            "--shard-id",
                            "7",
                            "--source-name",
                            "postgres-payments-prod",
                            "--tsa-provider-url",
                            mock.url());
            assertEquals(0, rc);
        }

        // 3. Verify embedded attestation parses + matches.
        RenderedReport rendered = RenderedReportParser.parse(Files.readAllBytes(output));
        CanonicalReport r = rendered.report();
        assertEquals("acme-payments", r.getProducerId());
        assertEquals("Acme Payments — EU Shard", r.getProducerDisplayName());
        assertEquals(7, r.getProducerShardId());
        assertEquals("postgres-payments-prod", r.getSourceName());
        assertEquals(8, r.getEventManifestCount());
        assertEquals(3, r.getOversightReferencesCount());
        assertTrue(r.getTsaAnchorNowAttempted());
        assertTrue(r.getTsaAnchorNowSucceeded());
        assertTrue(r.getTsaAnchorsCount() >= 1);
        assertEquals(32, r.getRangeMerkleRoot().size());

        PublicKey pub = PemKeyLoader.publicFromPrivate(PemKeyLoader.loadPrivate(opPem));
        AttestationVerifier.Result attRes =
                AttestationVerifier.verify(r, rendered.attestation(), pub);
        assertTrue(attRes.ok(), () -> "signed report MUST verify: " + attRes);

        // 4. Range completeness check
        RangeCompletenessVerifier.Result rcRes = RangeCompletenessVerifier.verify(r);
        assertTrue(rcRes.ok(), () -> "range completeness MUST verify: " + rcRes);

        // 5. carvetrace verify CLI returns 0 (or 1 for warnings).
        //
        // SERVICE_MODE TSA-hardening B2 — the new fail-closed default rejects TSA anchors
        // whose signing cert does not chain to a root in the bundled / configured trust
        // store. The TestTsa fixture this test uses produces a SYNTHETIC RSA cert that
        // chains to no real CA — under the new audit-grade default, that's a correct
        // rejection (exit 2). This test exercises the report-generation + verify wiring,
        // NOT the production-grade TSA trust posture, so we mark it dev/test explicitly :
        Path pubPem = writePubPem(opPem, tmp);
        CommandLine verify = new CommandLine(new VerifyCommand());
        verify.setOut(new PrintWriter(new StringWriter()));
        verify.setErr(new PrintWriter(new StringWriter()));
        int verifyRc =
                verify.execute(
                        output.toString(),
                        "--public-key",
                        pubPem.toString(),
                        "--allow-unverified-anchors");
        assertTrue(
                verifyRc == 0 || verifyRc == 1,
                "carvetrace verify on a healthy v0.1.2 report MUST exit 0 or 1 (got "
                        + verifyRc
                        + ")");
    }
}
