/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.ctp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CtpReaderTest {

    @Test
    void valid_json_ctp_parses(@TempDir Path tmp) throws IOException {
        Path ctp = tmp.resolve("evidence.ctp");
        Files.writeString(
                ctp,
                "[{\"tx_id\":\"tx-1\",\"amount\":100,\"hlc\":1715600000000,"
                        + "\"hash\":\"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\"},"
                        + "{\"tx_id\":\"tx-2\",\"amount\":200,\"hlc\":1715600001000,"
                        + "\"hash\":\"2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40\"}]");
        try (CtpReader r = new CtpReader(ctp, "tx_id")) {
            List<CtpRecord> all = new ArrayList<>();
            r.records().forEachRemaining(all::add);
            assertEquals(2, all.size());
            assertEquals("tx-1", all.get(0).txId());
            assertEquals(0, all.get(0).chainPosition());
            assertEquals(1, all.get(1).chainPosition());
            assertNotNull(all.get(0).hlc());
            // payload contains amount but not tx_id / hlc / hash
            assertTrue(all.get(0).payload().containsKey("amount"));
            assertFalse(all.get(0).payload().containsKey("tx_id"));
        }
    }

    @Test
    void missing_file_throws(@TempDir Path tmp) {
        assertThrows(
                IllegalArgumentException.class,
                () -> new CtpReader(tmp.resolve("nonexistent.ctp"), "tx_id"));
    }

    @Test
    void non_array_root_rejected(@TempDir Path tmp) throws IOException {
        Path ctp = tmp.resolve("bad.ctp");
        Files.writeString(ctp, "{\"tx_id\":\"single\"}");
        try (CtpReader r = new CtpReader(ctp, "tx_id")) {
            assertThrows(IllegalStateException.class, r::records);
        }
    }

    @Test
    void missing_tx_id_field_rejected(@TempDir Path tmp) throws IOException {
        Path ctp = tmp.resolve("bad.ctp");
        Files.writeString(ctp, "[{\"id\":\"tx-1\",\"amount\":100}]"); // tx_id field missing
        try (CtpReader r = new CtpReader(ctp, "tx_id")) {
            assertThrows(IllegalStateException.class, () -> r.records().next());
        }
    }

    @Test
    void null_values_in_payload_preserved(@TempDir Path tmp) throws IOException {
        Path ctp = tmp.resolve("nulls.ctp");
        Files.writeString(
                ctp, "[{\"tx_id\":\"tx-1\",\"optional\":null,\"required\":\"yes\",\"hlc\":1}]");
        try (CtpReader r = new CtpReader(ctp, "tx_id")) {
            CtpRecord rec = r.records().next();
            assertNull(rec.payload().get("optional"));
            assertEquals("yes", rec.payload().get("required"));
        }
    }
}
