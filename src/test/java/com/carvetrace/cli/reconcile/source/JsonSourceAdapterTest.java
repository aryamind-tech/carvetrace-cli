/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.source;

import static org.junit.jupiter.api.Assertions.assertEquals;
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

class JsonSourceAdapterTest {

    @Test
    void array_of_objects_iterates(@TempDir Path tmp) throws IOException {
        Path json = tmp.resolve("data.json");
        Files.writeString(
                json,
                "[{\"id\":\"tx-1\",\"amount\":100,\"merchant\":\"m-A\"},"
                        + "{\"id\":\"tx-2\",\"amount\":200,\"merchant\":\"m-B\"}]");
        JsonSourceAdapter src = new JsonSourceAdapter(json, "id", null);
        List<SourceRecord> all = new ArrayList<>();
        src.records().forEachRemaining(all::add);
        assertEquals(2, all.size());
        assertEquals("tx-1", all.get(0).txId());
        // Jackson coerces JSON numbers — get as Number
        Object amt = all.get(0).values().get("amount");
        assertTrue(amt instanceof Number);
        assertEquals(100, ((Number) amt).intValue());
    }

    @Test
    void timestamp_field_parsed(@TempDir Path tmp) throws IOException {
        Path json = tmp.resolve("timed.json");
        Files.writeString(json, "[{\"id\":\"tx-1\",\"timestamp\":\"2026-05-13T10:00:00Z\"}]");
        JsonSourceAdapter src = new JsonSourceAdapter(json, "id", "timestamp");
        SourceRecord r = src.records().next();
        assertTrue(r.timestamp().isPresent());
    }

    @Test
    void null_values_preserved(@TempDir Path tmp) throws IOException {
        Path json = tmp.resolve("nulls.json");
        Files.writeString(json, "[{\"id\":\"tx-1\",\"optional\":null,\"required\":\"yes\"}]");
        JsonSourceAdapter src = new JsonSourceAdapter(json, "id", null);
        SourceRecord r = src.records().next();
        assertNull(r.values().get("optional"));
        assertEquals("yes", r.values().get("required"));
    }

    @Test
    void non_array_root_rejected(@TempDir Path tmp) throws IOException {
        Path json = tmp.resolve("obj.json");
        Files.writeString(json, "{\"id\":\"tx-1\"}");
        assertThrows(IllegalArgumentException.class, () -> new JsonSourceAdapter(json, "id", null));
    }
}
