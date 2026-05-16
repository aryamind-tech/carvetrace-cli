/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of Carvetrace commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file). Commercial license terms apply.
 *
 * Unauthorized copying, distribution, modification, or use of this
 * file, via any medium, is strictly prohibited.
 */
package com.carvetrace.cli.compare;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.verify.comparison.ComparisonReport;
import com.carvetrace.verify.comparison.ComparisonReport.PartitionStats;
import com.carvetrace.verify.comparison.ComparisonResult;
import com.carvetrace.verify.gen.CtpFileWriter;
import com.carvetrace.verify.spec.ChainProof;
import com.carvetrace.verify.spec.CtpWitnessProof;
import com.carvetrace.verify.spec.ProducerIdentity;
import com.carvetrace.verify.spec.ProofSubject;
import com.carvetrace.verify.spec.SchemaRegistry;
import com.carvetrace.verify.spec.VerificationResult;
import com.carvetrace.verify.spec.VerificationStatus;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.protobuf.ByteString;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * CLI-level tests for {@code carvetrace compare}. Exercises picocli wiring, exit codes, JSON report
 * shape, and the SPI registration. The fixture builds inline (no test-jar dependency on
 * carvetrace-verify) so the cli test stays self-contained.
 */
class CompareCommandTest {

    @TempDir Path tempDir;

    @Test
    void exitsZeroWhenStreamsAreEquivalent() throws Exception {
        Path[] paths = writePair(/* divergent= */ false);
        CommandLine cmd = new CommandLine(new CompareCommand());
        StringWriter out = new StringWriter();
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit =
                cmd.execute(
                        "--source", paths[0].toString(),
                        "--target", paths[1].toString());
        assertEquals(CompareCommand.EXIT_EQUIVALENT, exit);
        assertTrue(out.toString().contains("Equivalent"));
    }

    @Test
    void exitsOneWhenStreamsDiffer() throws Exception {
        Path[] paths = writePair(/* divergent= */ true);
        CommandLine cmd = new CommandLine(new CompareCommand());
        StringWriter out = new StringWriter();
        cmd.setOut(new PrintWriter(out));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit =
                cmd.execute(
                        "--source", paths[0].toString(),
                        "--target", paths[1].toString());
        assertEquals(CompareCommand.EXIT_DIFFERS, exit);
    }

    @Test
    void writesJsonReportWhenReportPathSupplied() throws Exception {
        Path[] paths = writePair(/* divergent= */ false);
        Path reportFile = tempDir.resolve("report.json");
        CommandLine cmd = new CommandLine(new CompareCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit =
                cmd.execute(
                        "--source", paths[0].toString(),
                        "--target", paths[1].toString(),
                        "--report", reportFile.toString());
        assertEquals(CompareCommand.EXIT_EQUIVALENT, exit);
        assertTrue(Files.exists(reportFile));
        ObjectMapper mapper = new ObjectMapper();
        JsonNode parsed = mapper.readTree(Files.readString(reportFile));
        assertEquals("EQUIVALENT", parsed.get("result").asText());
        assertEquals(1L, parsed.get("source_event_count").asLong());
        assertEquals(1L, parsed.get("target_event_count").asLong());
        assertNotNull(parsed.get("per_partition_stats"));
    }

    @Test
    void exitsThreeWhenSourceFileMissing() {
        CommandLine cmd = new CommandLine(new CompareCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        int exit =
                cmd.execute(
                        "--source", tempDir.resolve("nope.ctp").toString(),
                        "--target", tempDir.resolve("nope2.ctp").toString());
        assertEquals(CompareCommand.EXIT_FILE, exit);
    }

    @Test
    void compareSubcommandIsRegisteredViaSpi() {
        CompareSubcommand spi = new CompareSubcommand();
        Object cmd = spi.command();
        assertNotNull(cmd);
        assertEquals(CompareCommand.class, cmd.getClass());
    }

    @Test
    void toJsonIsValidJson() throws Exception {
        ComparisonReport report =
                new ComparisonReport(
                        ComparisonResult.EVENTS_DIFFER,
                        5,
                        5,
                        List.of(),
                        List.of(),
                        List.of(),
                        List.of(),
                        Map.of("default", new PartitionStats(5, 5, 0, 0, 5)),
                        true,
                        true,
                        "2026-05-03T00:00:00Z",
                        ComparisonReport.ALGORITHM_VERSION);
        String json = CompareCommand.toJson(report);
        JsonNode parsed = new ObjectMapper().readTree(json);
        assertEquals("EVENTS_DIFFER", parsed.get("result").asText());
        assertEquals(5L, parsed.get("source_event_count").asLong());
        assertEquals(true, parsed.get("source_integrity_verified").asBoolean());
        assertEquals(
                ComparisonReport.ALGORITHM_VERSION,
                parsed.get("comparison_algorithm_version").asText());
    }

    // ----- inline fixture (avoids test-jar dependency on carvetrace-verify) -----

    private Path[] writePair(boolean divergent) throws Exception {
        KeyPair kp = newKeyPair();
        CtpWitnessProof source = buildSignedProof(kp, repeated((byte) 0xAA));
        CtpWitnessProof target = divergent ? buildSignedProof(kp, repeated((byte) 0xBB)) : source;
        Path s = tempDir.resolve("source.ctp");
        Path t = tempDir.resolve("target.ctp");
        Files.write(s, CtpFileWriter.encode(source));
        Files.write(t, CtpFileWriter.encode(target));
        return new Path[] {s, t};
    }

    private static KeyPair newKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        return kpg.generateKeyPair();
    }

    private static CtpWitnessProof buildSignedProof(KeyPair kp, byte[] leaf) throws Exception {
        byte[] genesis = new byte[32];
        byte[] spki = kp.getPublic().getEncoded();
        byte[] fingerprint = MessageDigest.getInstance("SHA-256").digest(spki);
        ProducerIdentity producer =
                ProducerIdentity.newBuilder()
                        .setPublicKeyPem(ByteString.copyFrom(pem(spki)))
                        .setKeyFingerprint(HexFormat.of().formatHex(fingerprint))
                        .setValidFromHlc(0L)
                        .build();
        ProofSubject subject =
                ProofSubject.newBuilder()
                        .setLog("payments")
                        .setProducerId("acme/payments")
                        .setEventCount(1)
                        .setFromHash(ByteString.copyFrom(genesis))
                        .setToHash(ByteString.copyFrom(leaf))
                        .setFromHlc(99L)
                        .setToHlc(100L)
                        .build();
        ChainProof chain =
                ChainProof.newBuilder()
                        .addAnchors(ByteString.copyFrom(genesis))
                        .addAnchors(ByteString.copyFrom(leaf))
                        .addMerklePaths(ByteString.EMPTY)
                        .setAlgorithm("SHA256")
                        .setFullAudit(true)
                        .build();
        VerificationResult verification =
                VerificationResult.newBuilder()
                        .setIntegrity(VerificationStatus.VERIFIED)
                        .setOrdering(VerificationStatus.VERIFIED)
                        .setAuthenticity(VerificationStatus.VERIFIED)
                        .setCompleteness(VerificationStatus.VERIFIED)
                        .build();
        CtpWitnessProof unsigned =
                CtpWitnessProof.newBuilder()
                        .setVersion(1 << 16)
                        .setGeneratedAtHlc(100L)
                        .setSubject(subject)
                        .setChainProof(chain)
                        .setProducer(producer)
                        .setVerification(verification)
                        .setSchemas(SchemaRegistry.getDefaultInstance())
                        .build();
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(kp.getPrivate());
        s.update(unsigned.toByteArray());
        byte[] sig = s.sign();
        return unsigned.toBuilder().setProofSignature(ByteString.copyFrom(sig)).build();
    }

    private static byte[] pem(byte[] spkiDer) {
        StringBuilder sb = new StringBuilder();
        sb.append("-----BEGIN PUBLIC KEY-----\n");
        String b64 = Base64.getEncoder().encodeToString(spkiDer);
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END PUBLIC KEY-----\n");
        return sb.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }
}
