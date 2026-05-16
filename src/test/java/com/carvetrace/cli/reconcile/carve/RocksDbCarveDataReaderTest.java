/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.carve;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.cli.reconcile.ctp.CtpRecord;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import java.io.IOException;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RocksDbCarveDataReaderTest {

    private static KeyPair kp;

    @BeforeAll
    static void setup() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        kp = g.generateKeyPair();
    }

    private static void seed(Path dataDir, String... payloads) throws IOException {
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, dataDir, kp)) {
            for (String p : payloads) {
                ctx.writeEvent(p.getBytes(), new byte[32], List.of());
            }
        }
    }

    @Test
    void open_secondary_iterate_all_events(@TempDir Path tmp) throws IOException {
        seed(
                tmp,
                "{\"tx_id\":\"t-1\",\"amount\":100}",
                "{\"tx_id\":\"t-2\",\"amount\":200}",
                "{\"tx_id\":\"t-3\",\"amount\":300}");
        try (RocksDbCarveDataReader r =
                new RocksDbCarveDataReader(
                        tmp, "tx_id", RocksDbCarveDataReader.OpenMode.SECONDARY)) {
            List<CtpRecord> records = new ArrayList<>();
            r.records(Optional.empty(), Optional.empty()).forEachRemaining(records::add);
            assertEquals(3, records.size());
            assertEquals("t-1", records.get(0).txId());
            assertEquals("t-2", records.get(1).txId());
            assertEquals("t-3", records.get(2).txId());
            assertEquals(100, ((Number) records.get(0).payload().get("amount")).intValue());
        }
    }

    @Test
    void open_read_only_iterate(@TempDir Path tmp) throws IOException {
        seed(tmp, "{\"tx_id\":\"a\"}", "{\"tx_id\":\"b\"}");
        try (RocksDbCarveDataReader r =
                new RocksDbCarveDataReader(
                        tmp, "tx_id", RocksDbCarveDataReader.OpenMode.READ_ONLY)) {
            int count = 0;
            for (Iterator<CtpRecord> it = r.records(Optional.empty(), Optional.empty());
                    it.hasNext(); ) {
                it.next();
                count++;
            }
            assertEquals(2, count);
        }
    }

    @Test
    void hlc_filter_since_until(@TempDir Path tmp) throws Exception {
        // Write 3 events ; capture their HLCs from the producer chain so we can filter.
        List<Long> hlcs = new ArrayList<>();
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, tmp, kp)) {
            for (int i = 0; i < 3; i++) {
                var w =
                        ctx.writeEvent(
                                ("{\"tx_id\":\"" + i + "\"}").getBytes(), new byte[32], List.of());
                hlcs.add(((com.carvetrace.protocol.producer.WriteResult.Written) w).event().hlc());
                Thread.sleep(2); // ensure distinct HLCs
            }
        }
        try (RocksDbCarveDataReader r =
                new RocksDbCarveDataReader(
                        tmp, "tx_id", RocksDbCarveDataReader.OpenMode.READ_ONLY)) {
            // Filter to ONLY the middle event.
            Instant since = Instant.ofEpochMilli(hlcs.get(1));
            Instant until = Instant.ofEpochMilli(hlcs.get(1));
            List<CtpRecord> filtered = new ArrayList<>();
            r.records(Optional.of(since), Optional.of(until)).forEachRemaining(filtered::add);
            assertEquals(1, filtered.size());
            assertEquals("1", filtered.get(0).txId());
        }
    }

    @Test
    void chain_position_increments(@TempDir Path tmp) throws IOException {
        seed(tmp, "{\"tx_id\":\"x\"}", "{\"tx_id\":\"y\"}", "{\"tx_id\":\"z\"}");
        try (RocksDbCarveDataReader r =
                new RocksDbCarveDataReader(
                        tmp, "tx_id", RocksDbCarveDataReader.OpenMode.READ_ONLY)) {
            List<CtpRecord> records = new ArrayList<>();
            r.records(Optional.empty(), Optional.empty()).forEachRemaining(records::add);
            assertEquals(0, records.get(0).chainPosition());
            assertEquals(1, records.get(1).chainPosition());
            assertEquals(2, records.get(2).chainPosition());
        }
    }

    @Test
    void close_idempotent(@TempDir Path tmp) throws IOException {
        seed(tmp, "{\"tx_id\":\"a\"}");
        RocksDbCarveDataReader r =
                new RocksDbCarveDataReader(tmp, "tx_id", RocksDbCarveDataReader.OpenMode.READ_ONLY);
        r.close();
        r.close(); // must not throw
    }

    @Test
    void missing_envelope_dir_clear_error(@TempDir Path tmp) {
        // Empty data dir, never written.
        IOException ex =
                assertThrows(
                        IOException.class,
                        () ->
                                new RocksDbCarveDataReader(
                                        tmp, "tx_id", RocksDbCarveDataReader.OpenMode.READ_ONLY));
        assertTrue(
                ex.getMessage().contains("no envelope log"),
                "missing envelope log MUST surface a clear error");
    }
}
