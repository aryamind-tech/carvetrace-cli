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
package com.carvetrace.cli.nonexistence;

import static org.assertj.core.api.Assertions.assertThat;

import com.google.protobuf.ByteString;
import com.carvetrace.cli.CarvetraceCli;
import com.carvetrace.protocol.chain.HashComputer;
import com.carvetrace.protocol.codec.CarveEventCodec;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.verify.gen.CtpFileWriter;
import com.carvetrace.verify.spec.ChainProof;
import com.carvetrace.verify.spec.CtpWitnessProof;
import com.carvetrace.verify.spec.ProducerIdentity;
import com.carvetrace.verify.spec.ProofSubject;
import com.carvetrace.verify.spec.SchemaRegistry;
import com.carvetrace.verify.spec.VerificationResult;
import com.carvetrace.verify.spec.VerificationStatus;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * Integration tests for {@code carvetrace non-existence verify}. The command runs end-to-end through
 * picocli with a fabricated .ctp file (using {@link CtpFileWriter}) plus a directory of {@link
 * CarveEvent} records encoded by {@link CarveEventCodec}, exercising the predicate parser, the
 * prover, and the PASS / FAIL output paths.
 */
class NonExistenceCommandTest {

    @TempDir Path tmp;

    private static final byte[] SCHEMA_A = repeated((byte) 0xA1);
    private static final byte[] SCHEMA_B = repeated((byte) 0xB2);
    private static final byte[] PRODUCER_FP = repeated((byte) 0x11);

    private Path proofFile;
    private Path eventsDir;

    @BeforeEach
    void setUp() throws Exception {
        // Build an .ctp file whose subject covers HLC [0, 100].
        proofFile = tmp.resolve("proof.ctp");
        Files.write(proofFile, buildOwp(0L, 100L));

        // Write 10 event files, one per chain event at HLC 0..9, all using SCHEMA_A. Files are
        // named with zero-padded indices so the CLI's filename-sorted load order matches the
        // chain order.
        eventsDir = tmp.resolve("events");
        Files.createDirectories(eventsDir);
        EventHash parent = EventHash.GENESIS;
        for (int i = 0; i < 10; i++) {
            byte[] payload = ("event-" + i).getBytes();
            EventHash hash =
                    HashComputer.computeHash(parent, i, SCHEMA_A, PRODUCER_FP, payload, List.of());
            CarveEvent ev =
                    new CarveEvent(
                            hash,
                            parent,
                            i,
                            SCHEMA_A,
                            PRODUCER_FP,
                            payload,
                            new byte[0],
                            List.of());
            Files.write(
                    eventsDir.resolve(String.format("evt-%04d.bin", i)), CarveEventCodec.encode(ev));
            parent = hash;
        }
    }

    @Test
    @DisplayName("non-existence verify on a predicate with no match returns 0 and prints PASS")
    void passNoMatch() {
        ExecResult r =
                runCli(
                        "non-existence",
                        "verify",
                        "--proof",
                        proofFile.toString(),
                        "--events",
                        eventsDir.toString(),
                        "--range",
                        "0..100",
                        "--predicate",
                        "schemaHash=" + HexFormat.of().formatHex(SCHEMA_B));
        assertThat(r.exitCode).isZero();
        assertThat(r.out).contains("PASS", "10 examined");
    }

    @Test
    @DisplayName("non-existence verify with a matching predicate returns 1 and prints FAIL + hash")
    void failMatch() {
        ExecResult r =
                runCli(
                        "non-existence",
                        "verify",
                        "--proof",
                        proofFile.toString(),
                        "--events",
                        eventsDir.toString(),
                        "--range",
                        "0..100",
                        "--predicate",
                        "schemaHash=" + HexFormat.of().formatHex(SCHEMA_A));
        assertThat(r.exitCode).isEqualTo(1);
        assertThat(r.out).contains("FAIL matching event 0x");
    }

    @Test
    @DisplayName("AND composition narrows the match — predicate matches only one event")
    void andComposition() {
        // schemaHash matches all 10 events; payload contains 'event-3' matches exactly one →
        // composite matches one event.
        String pattern = HexFormat.of().formatHex("event-3".getBytes());
        ExecResult r =
                runCli(
                        "non-existence",
                        "verify",
                        "--proof",
                        proofFile.toString(),
                        "--events",
                        eventsDir.toString(),
                        "--range",
                        "0..100",
                        "--predicate",
                        "schemaHash="
                                + HexFormat.of().formatHex(SCHEMA_A)
                                + " AND payload="
                                + pattern);
        assertThat(r.exitCode).isEqualTo(1);
        assertThat(r.out).contains("FAIL matching event 0x");
    }

    @Test
    @DisplayName("range below subject window returns exit code 2 (input error)")
    void rangeOutsideSubject() {
        ExecResult r =
                runCli(
                        "non-existence",
                        "verify",
                        "--proof",
                        proofFile.toString(),
                        "--events",
                        eventsDir.toString(),
                        "--range",
                        "-10..5",
                        "--predicate",
                        "schemaHash=" + HexFormat.of().formatHex(SCHEMA_A));
        assertThat(r.exitCode).isEqualTo(2);
        assertThat(r.err).contains("not fully covered");
    }

    @Test
    @DisplayName("malformed predicate exits with code 2 and a useful error")
    void malformedPredicate() {
        ExecResult r =
                runCli(
                        "non-existence",
                        "verify",
                        "--proof",
                        proofFile.toString(),
                        "--events",
                        eventsDir.toString(),
                        "--range",
                        "0..100",
                        "--predicate",
                        "garbageNoEquals");
        assertThat(r.exitCode).isEqualTo(2);
        assertThat(r.err).contains("predicate");
    }

    @Test
    @DisplayName("missing events directory exits with code 2")
    void missingEventsDir() {
        ExecResult r =
                runCli(
                        "non-existence",
                        "verify",
                        "--proof",
                        proofFile.toString(),
                        "--events",
                        tmp.resolve("does-not-exist").toString(),
                        "--range",
                        "0..100",
                        "--predicate",
                        "schemaHash=" + HexFormat.of().formatHex(SCHEMA_A));
        assertThat(r.exitCode).isEqualTo(2);
        assertThat(r.err).contains("not found");
    }

    @Test
    @DisplayName("--verbose echoes the predicate and range")
    void verboseEcho() {
        ExecResult r =
                runCli(
                        "non-existence",
                        "verify",
                        "--verbose",
                        "--proof",
                        proofFile.toString(),
                        "--events",
                        eventsDir.toString(),
                        "--range",
                        "0..100",
                        "--predicate",
                        "schemaHash=" + HexFormat.of().formatHex(SCHEMA_B));
        assertThat(r.exitCode).isZero();
        assertThat(r.out).contains("range:", "predicate:", "PASS");
    }

    @Test
    @DisplayName("non-existence (no subcommand) prints help and exits 0")
    void noArgsPrintsUsage() {
        ExecResult r = runCli("non-existence");
        assertThat(r.exitCode).isZero();
        assertThat(r.out).containsAnyOf("Usage", "verify");
    }

    @Test
    @DisplayName("non-existence verify --help lists the predicate DSL grammar")
    void helpListsDsl() {
        ExecResult r = runCli("non-existence", "verify", "--help");
        assertThat(r.exitCode).isZero();
        assertThat(r.out).contains("eventType", "schemaHash", "AND", "OR");
    }

    /**
     * Smoke-test against a real .ctp fixture from the cross-impl corpus. The fixture covers HLC [1,
     * 25]; we pass an empty events directory (zero examined → trivial PASS) and assert that the
     * range-coverage check accepts the matching range. Demonstrates the command works on existing
     * fixtures without requiring a synthetic .ctp.
     */
    @Test
    @DisplayName("real .ctp fixture (V03) — empty events dir + in-window range yields PASS")
    void realFixtureSmoke() throws Exception {
        Path fixture =
                Path.of(
                        "/home/othman/projects/carvetrace-verify-python/tests/corpus/valid/"
                                + "V03-witness-demo-events-1-to-25.ctp");
        if (!Files.isRegularFile(fixture)) {
            // Fixture not available in this environment — skip without failing the suite.
            return;
        }
        Path emptyEvents = tmp.resolve("empty-events");
        Files.createDirectories(emptyEvents);
        ExecResult r =
                runCli(
                        "non-existence",
                        "verify",
                        "--proof",
                        fixture.toString(),
                        "--events",
                        emptyEvents.toString(),
                        "--range",
                        "1..25",
                        "--predicate",
                        "schemaHash=" + HexFormat.of().formatHex(SCHEMA_A));
        assertThat(r.exitCode).isZero();
        assertThat(r.out).contains("PASS", "0 examined");
    }

    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------

    /**
     * Frame an .ctp covering the requested HLC window. The proof envelope is unsigned (the prover
     * does NOT re-run cryptographic verification on the .ctp; it only reads the subject window for
     * range coverage — D51.4).
     */
    private static byte[] buildOwp(long fromHlc, long toHlc) throws Exception {
        byte[] genesis = new byte[32];
        ProofSubject subject =
                ProofSubject.newBuilder()
                        .setLog("test")
                        .setProducerId("test-producer")
                        .setEventCount(10)
                        .setFromHash(ByteString.copyFrom(genesis))
                        .setToHash(ByteString.copyFrom(genesis))
                        .setFromHlc(fromHlc)
                        .setToHlc(toHlc)
                        .build();
        ChainProof chain =
                ChainProof.newBuilder()
                        .addAnchors(ByteString.copyFrom(genesis))
                        .addAnchors(ByteString.copyFrom(genesis))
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
        ProducerIdentity producer =
                ProducerIdentity.newBuilder()
                        .setKeyFingerprint(HexFormat.of().formatHex(genesis))
                        .build();
        CtpWitnessProof proof =
                CtpWitnessProof.newBuilder()
                        .setVersion(1 << 16)
                        .setGeneratedAtHlc(toHlc + 1)
                        .setSubject(subject)
                        .setChainProof(chain)
                        .setProducer(producer)
                        .setVerification(verification)
                        .setSchemas(SchemaRegistry.getDefaultInstance())
                        .setProofSignature(ByteString.copyFrom(new byte[64]))
                        .build();
        return CtpFileWriter.encode(proof);
    }

    private static byte[] repeated(byte b) {
        byte[] out = new byte[32];
        Arrays.fill(out, b);
        return out;
    }

    private record ExecResult(int exitCode, String out, String err) {}

    private static ExecResult runCli(String... args) {
        StringWriter outBuf = new StringWriter();
        StringWriter errBuf = new StringWriter();
        CommandLine cmd = CarvetraceCli.buildCommandLine();
        cmd.setOut(new PrintWriter(outBuf));
        cmd.setErr(new PrintWriter(errBuf));
        int code = cmd.execute(args);
        return new ExecResult(code, outBuf.toString(), errBuf.toString());
    }
}
