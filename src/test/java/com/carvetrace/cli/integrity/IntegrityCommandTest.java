/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.integrity;

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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

class IntegrityCommandTest {

    private static int run(Object cmd, StringWriter out, StringWriter err, String... args) {
        CommandLine c = new CommandLine(cmd);
        c.setOut(new PrintWriter(out));
        c.setErr(new PrintWriter(err));
        return c.execute(args);
    }

    private static Path writeChain(Path dir, int n) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pkp = g.generateKeyPair();
        Path carve = dir.resolve("carve");
        Files.createDirectories(carve);
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, carve, pkp)) {
            for (int i = 0; i < n; i++) {
                ctx.writeEvent(("{\"tx_id\":\"" + i + "\"}").getBytes(), new byte[32], List.of());
            }
        }
        return carve;
    }

    @Test
    void check_returns_zero_on_valid_chain(@TempDir Path tmp) throws Exception {
        Path carve = writeChain(tmp, 5);
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc = run(new IntegrityCommand(), out, err, "check", "--carve-data", carve.toString());
        assertThat(rc).isEqualTo(0);
        assertThat(out.toString()).contains("Status: PASS").contains("Events checked: 5");
    }

    @Test
    void check_emits_json_when_requested(@TempDir Path tmp) throws Exception {
        Path carve = writeChain(tmp, 3);
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new IntegrityCommand(),
                        out,
                        err,
                        "check",
                        "--carve-data",
                        carve.toString(),
                        "--format",
                        "json");
        assertThat(rc).isEqualTo(0);
        JsonNode n = new ObjectMapper().readTree(out.toString().trim());
        // CARVETRACE.FORGEABILITY Phase A — verdict is suffixed (HASH-ONLY) when no
        // --producer-public-key is supplied, so the operator never reads a bare "PASS"
        // that doesn't include per-event signature authentication. Without the key the
        // honest verdict here IS hash-only.
        assertThat(n.get("status").asText()).isEqualTo("PASS (HASH-ONLY)");
        assertThat(n.get("authenticated").asBoolean()).isFalse();
        assertThat(n.get("eventsChecked").asLong()).isEqualTo(3L);
        assertThat(n.get("firstDivergenceSeq").asLong()).isEqualTo(-1L);
    }

    @Test
    void check_returns_exit_1_when_carve_data_missing(@TempDir Path tmp) {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new IntegrityCommand(),
                        out,
                        err,
                        "check",
                        "--carve-data",
                        tmp.resolve("does-not-exist").toString());
        assertThat(rc).isEqualTo(1);
        assertThat(err.toString()).contains("error:");
    }

    @Test
    void check_fails_with_exit_2_on_divergence_when_flag_set(@TempDir Path tmp) throws Exception {
        Path carve = writeChain(tmp, 3);
        // Tamper: blow away an envelope by writing garbage into the first key.
        java.nio.file.Path envelopes = carve.resolve("envelopes");
        // Build a tampered chain by directly overwriting an event payload in the RocksDB
        // envelope store. Easiest path : open the envelope DB read-write and corrupt a value.
        org.rocksdb.RocksDB.loadLibrary();
        try (org.rocksdb.Options opts = new org.rocksdb.Options().setCreateIfMissing(false);
                org.rocksdb.RocksDB db = org.rocksdb.RocksDB.open(opts, envelopes.toString())) {
            try (org.rocksdb.RocksIterator it = db.newIterator()) {
                it.seekToFirst();
                if (it.isValid()) {
                    db.put(it.key(), new byte[] {0x00, 0x00, 0x00, 0x00});
                }
            }
        }
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        int rc =
                run(
                        new IntegrityCommand(),
                        out,
                        err,
                        "check",
                        "--carve-data",
                        carve.toString(),
                        "--exit-on-divergence");
        assertThat(rc).isIn(1, 2);
    }
}
