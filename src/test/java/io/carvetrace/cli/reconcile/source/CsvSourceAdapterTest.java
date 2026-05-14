/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.reconcile.source;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CsvSourceAdapterTest {

    @Test
    void headers_parsed_and_rows_iterate(@TempDir Path tmp) throws IOException {
        Path csv = tmp.resolve("data.csv");
        Files.writeString(csv,
                "id,amount,merchant_id\n"
                        + "tx-1,100.00,m-A\n"
                        + "tx-2,200.50,m-B\n"
                        + "tx-3,300.00,m-A\n");
        CsvSourceAdapter src = new CsvSourceAdapter(csv, "id", null);
        List<SourceRecord> all = new ArrayList<>();
        src.records().forEachRemaining(all::add);
        assertEquals(3, all.size());
        assertEquals("tx-1", all.get(0).txId());
        assertEquals("100.00", all.get(0).values().get("amount"));
        assertEquals("m-A", all.get(0).values().get("merchant_id"));
    }

    @Test
    void quoted_fields_with_commas_handled(@TempDir Path tmp) throws IOException {
        Path csv = tmp.resolve("quoted.csv");
        Files.writeString(csv,
                "id,description,amount\n"
                        + "tx-1,\"hello, world\",100\n"
                        + "tx-2,\"quote\"\"inside\",200\n");
        CsvSourceAdapter src = new CsvSourceAdapter(csv, "id", null);
        List<SourceRecord> all = new ArrayList<>();
        src.records().forEachRemaining(all::add);
        assertEquals(2, all.size());
        assertEquals("hello, world", all.get(0).values().get("description"));
        assertEquals("quote\"inside", all.get(1).values().get("description"));
    }

    @Test
    void time_column_parsed_as_instant(@TempDir Path tmp) throws IOException {
        Path csv = tmp.resolve("timed.csv");
        Files.writeString(csv,
                "id,created_at\n"
                        + "tx-1,2026-05-13T10:00:00Z\n");
        CsvSourceAdapter src = new CsvSourceAdapter(csv, "id", "created_at");
        SourceRecord r = src.records().next();
        assertTrue(r.timestamp().isPresent());
    }

    @Test
    void available_columns_returns_header_set(@TempDir Path tmp) throws IOException {
        Path csv = tmp.resolve("data.csv");
        Files.writeString(csv, "id,amount,merchant_id\n");
        CsvSourceAdapter src = new CsvSourceAdapter(csv, "id", null);
        var cols = src.availableColumns();
        assertEquals(3, cols.size());
        assertTrue(cols.contains("id"));
        assertTrue(cols.contains("amount"));
    }

    @Test
    void empty_lines_skipped(@TempDir Path tmp) throws IOException {
        Path csv = tmp.resolve("data.csv");
        Files.writeString(csv,
                "id,amount\n"
                        + "tx-1,100\n"
                        + "\n"
                        + "tx-2,200\n");
        CsvSourceAdapter src = new CsvSourceAdapter(csv, "id", null);
        List<SourceRecord> all = new ArrayList<>();
        src.records().forEachRemaining(all::add);
        assertEquals(2, all.size());
    }
}
