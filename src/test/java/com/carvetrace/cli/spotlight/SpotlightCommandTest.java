/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.spotlight;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.SpotlightProof;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.carvetrace.verify.spotlight.SpotlightProofVerifier;
import com.carvetrace.verify.spotlight.render.SpotlightRenderers;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

class SpotlightCommandTest {

    private static int run(String... args) {
        CommandLine cmd = new CommandLine(new SpotlightCommand());
        cmd.setOut(new PrintWriter(new StringWriter()));
        cmd.setErr(new PrintWriter(new StringWriter()));
        return cmd.execute(args);
    }

    private static KeyPair newKp() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    @Test
    void prove_event_pdf_e2e_verifies_offline(@TempDir Path tmp) throws Exception {
        // Produce events with parsable JSON payloads.
        KeyPair kp = newKp();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, kp)) {
            ctx.writeEvent("{\"tx_id\":\"a\",\"amount\":100}".getBytes(), new byte[32], List.of());
            ctx.writeEvent("{\"tx_id\":\"b\",\"amount\":200}".getBytes(), new byte[32], List.of());
            ctx.writeEvent("{\"tx_id\":\"c\",\"amount\":300}".getBytes(), new byte[32], List.of());
        }
        Path out = tmp.resolve("proof-b.pdf");
        int rc =
                run(
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--tx-id",
                        "b",
                        "--tx-id-field",
                        "tx_id",
                        "--output",
                        out.toString(),
                        "--format",
                        "pdf");
        assertEquals(0, rc);
        assertTrue(Files.exists(out));
        assertTrue(Files.size(out) > 1024);

        SpotlightProof proof = SpotlightRenderers.parse(Files.readAllBytes(out));
        assertEquals("b", proof.getTxId());
        assertEquals(1, proof.getLeafIndex(), "tx-b is the second event (index 1)");
        SpotlightProofVerifier.Result res = SpotlightProofVerifier.verify(proof);
        assertTrue(res.ok(), () -> "spotlight MUST verify ; got: " + res);
    }

    @Test
    void prove_event_json_format_works(@TempDir Path tmp) throws Exception {
        KeyPair kp = newKp();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, kp)) {
            ctx.writeEvent("{\"tx_id\":\"only\",\"amount\":1}".getBytes(), new byte[32], List.of());
        }
        Path out = tmp.resolve("proof.json");
        int rc =
                run(
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--tx-id",
                        "only",
                        "--tx-id-field",
                        "tx_id",
                        "--output",
                        out.toString(),
                        "--format",
                        "json");
        assertEquals(0, rc);
        SpotlightProof proof = SpotlightRenderers.parse(Files.readAllBytes(out));
        assertEquals("only", proof.getTxId());
        assertTrue(SpotlightProofVerifier.verify(proof).ok());
    }

    @Test
    void prove_event_html_format_works(@TempDir Path tmp) throws Exception {
        KeyPair kp = newKp();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, kp)) {
            ctx.writeEvent("{\"tx_id\":\"h\"}".getBytes(), new byte[32], List.of());
        }
        Path out = tmp.resolve("proof.html");
        int rc =
                run(
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--tx-id",
                        "h",
                        "--tx-id-field",
                        "tx_id",
                        "--output",
                        out.toString(),
                        "--format",
                        "html");
        assertEquals(0, rc);
        String html = Files.readString(out);
        assertTrue(html.contains("CarveTrace Spotlight Proof"));
        assertTrue(html.contains("application/x-carvetrace-spotlight+json"));
    }

    @Test
    void prove_event_unknown_tx_id_exits_3(@TempDir Path tmp) throws Exception {
        KeyPair kp = newKp();
        Path carve = tmp.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, kp)) {
            ctx.writeEvent("{\"tx_id\":\"present\"}".getBytes(), new byte[32], List.of());
        }
        Path out = tmp.resolve("nope.pdf");
        int rc =
                run(
                        "--carve-data",
                        carve.toString(),
                        "--read-only",
                        "--tx-id",
                        "absent",
                        "--tx-id-field",
                        "tx_id",
                        "--output",
                        out.toString());
        assertEquals(3, rc);
    }

    @Test
    void prove_event_missing_carve_data_exits_3(@TempDir Path tmp) {
        Path out = tmp.resolve("nope.pdf");
        int rc =
                run(
                        "--carve-data",
                        tmp.resolve("does-not-exist").toString(),
                        "--tx-id",
                        "x",
                        "--tx-id-field",
                        "tx_id",
                        "--output",
                        out.toString());
        assertEquals(3, rc);
    }
}
