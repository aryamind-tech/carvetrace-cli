/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
                new RocksDbCarveDataReader(tmp, RocksDbCarveDataReader.OpenMode.SECONDARY)) {
            List<RocksDbCarveDataReader.IndexedCarveEvent> events = new ArrayList<>();
            r.events(Optional.empty(), Optional.empty()).forEachRemaining(events::add);
            assertEquals(3, events.size());
            assertEquals(0, events.get(0).chainPosition());
            assertEquals(1, events.get(1).chainPosition());
            assertEquals(2, events.get(2).chainPosition());
        }
    }

    @Test
    void open_read_only_iterate(@TempDir Path tmp) throws IOException {
        seed(tmp, "{\"tx_id\":\"a\"}", "{\"tx_id\":\"b\"}");
        try (RocksDbCarveDataReader r =
                new RocksDbCarveDataReader(tmp, RocksDbCarveDataReader.OpenMode.READ_ONLY)) {
            int count = 0;
            for (Iterator<RocksDbCarveDataReader.IndexedCarveEvent> it =
                            r.events(Optional.empty(), Optional.empty());
                    it.hasNext(); ) {
                it.next();
                count++;
            }
            assertEquals(2, count);
        }
    }

    @Test
    void hlc_filter_since_until(@TempDir Path tmp) throws Exception {
        List<Long> hlcs = new ArrayList<>();
        try (RocksDbProducerContext ctx = new RocksDbProducerContext("p", 0, tmp, kp)) {
            for (int i = 0; i < 3; i++) {
                var w =
                        ctx.writeEvent(
                                ("{\"tx_id\":\"" + i + "\"}").getBytes(), new byte[32], List.of());
                hlcs.add(((com.carvetrace.protocol.producer.WriteResult.Written) w).event().hlc());
                Thread.sleep(2);
            }
        }
        try (RocksDbCarveDataReader r =
                new RocksDbCarveDataReader(tmp, RocksDbCarveDataReader.OpenMode.READ_ONLY)) {
            Instant since = Instant.ofEpochMilli(hlcs.get(1));
            Instant until = Instant.ofEpochMilli(hlcs.get(1));
            List<RocksDbCarveDataReader.IndexedCarveEvent> filtered = new ArrayList<>();
            r.events(Optional.of(since), Optional.of(until)).forEachRemaining(filtered::add);
            assertEquals(1, filtered.size());
            assertEquals(hlcs.get(1).longValue(), filtered.get(0).event().hlc());
        }
    }

    @Test
    void chain_position_increments(@TempDir Path tmp) throws IOException {
        seed(tmp, "{\"tx_id\":\"x\"}", "{\"tx_id\":\"y\"}", "{\"tx_id\":\"z\"}");
        try (RocksDbCarveDataReader r =
                new RocksDbCarveDataReader(tmp, RocksDbCarveDataReader.OpenMode.READ_ONLY)) {
            List<RocksDbCarveDataReader.IndexedCarveEvent> events = new ArrayList<>();
            r.events(Optional.empty(), Optional.empty()).forEachRemaining(events::add);
            assertEquals(0, events.get(0).chainPosition());
            assertEquals(1, events.get(1).chainPosition());
            assertEquals(2, events.get(2).chainPosition());
        }
    }

    @Test
    void close_idempotent(@TempDir Path tmp) throws IOException {
        seed(tmp, "{\"tx_id\":\"a\"}");
        RocksDbCarveDataReader r =
                new RocksDbCarveDataReader(tmp, RocksDbCarveDataReader.OpenMode.READ_ONLY);
        r.close();
        r.close();
    }

    @Test
    void missing_envelope_dir_clear_error(@TempDir Path tmp) {
        IOException ex =
                assertThrows(
                        IOException.class,
                        () ->
                                new RocksDbCarveDataReader(
                                        tmp, RocksDbCarveDataReader.OpenMode.READ_ONLY));
        assertTrue(
                ex.getMessage().contains("no envelope log"),
                "missing envelope log MUST surface a clear error");
    }
}
