/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.source;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * CSV-backed {@link SourceAdapter}. Header-row required ; first line names the columns. Standard
 * RFC 4180 quoting with double-quoted fields and double-double escaping.
 */
public final class CsvSourceAdapter implements SourceAdapter {

    private final Path csvPath;
    private final String txIdColumn;
    private final String timeColumn;
    private final char separator;
    private List<String> headers;

    public CsvSourceAdapter(Path csvPath, String txIdColumn, String timeColumn) {
        this(csvPath, txIdColumn, timeColumn, ',');
    }

    public CsvSourceAdapter(Path csvPath, String txIdColumn, String timeColumn, char separator) {
        this.csvPath = Objects.requireNonNull(csvPath, "csvPath");
        this.txIdColumn = Objects.requireNonNull(txIdColumn, "txIdColumn");
        this.timeColumn = timeColumn;
        this.separator = separator;
        loadHeaders();
    }

    private void loadHeaders() {
        try (var lines = Files.lines(csvPath)) {
            String header =
                    lines.findFirst()
                            .orElseThrow(
                                    () -> new IllegalStateException("empty CSV file: " + csvPath));
            this.headers = parseLine(header);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    public Iterator<SourceRecord> records() {
        try {
            var reader = Files.newBufferedReader(csvPath);
            reader.readLine(); // skip header
            return new LineIterator(reader);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    public Set<String> availableColumns() {
        return Set.copyOf(headers);
    }

    @Override
    public void close() {
        // each iterator owns its own BufferedReader and closes it on exhaustion
    }

    private final class LineIterator implements Iterator<SourceRecord> {
        private final java.io.BufferedReader reader;
        private String pending;
        private boolean nextLoaded;

        LineIterator(java.io.BufferedReader reader) {
            this.reader = reader;
        }

        @Override
        public boolean hasNext() {
            if (!nextLoaded) {
                try {
                    pending = reader.readLine();
                    while (pending != null && pending.isBlank()) pending = reader.readLine();
                    if (pending == null) reader.close();
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
                nextLoaded = true;
            }
            return pending != null;
        }

        @Override
        public SourceRecord next() {
            if (!hasNext()) throw new NoSuchElementException();
            List<String> fields = parseLine(pending);
            nextLoaded = false;
            String txId = null;
            Map<String, Object> values = new LinkedHashMap<>();
            Optional<Instant> ts = Optional.empty();
            for (int i = 0; i < headers.size() && i < fields.size(); i++) {
                String name = headers.get(i);
                String val = fields.get(i);
                if (name.equalsIgnoreCase(txIdColumn)) {
                    txId = val;
                } else if (timeColumn != null
                        && name.equalsIgnoreCase(timeColumn)
                        && val != null
                        && !val.isBlank()) {
                    try {
                        ts = Optional.of(Instant.parse(val));
                    } catch (DateTimeParseException ignored) {
                        /* leave empty */
                    }
                    values.put(name.toLowerCase(), val);
                } else {
                    values.put(name.toLowerCase(), val);
                }
            }
            if (txId == null) {
                throw new IllegalStateException(
                        "row missing tx-id column " + txIdColumn + ": " + pending);
            }
            return new SourceRecord(txId, values, ts);
        }
    }

    /** Minimal RFC 4180 parser: handles double-quoted fields with double-double escapes. */
    private List<String> parseLine(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inQuotes = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (inQuotes) {
                if (c == '"') {
                    if (i + 1 < line.length() && line.charAt(i + 1) == '"') {
                        cur.append('"');
                        i++;
                    } else {
                        inQuotes = false;
                    }
                } else {
                    cur.append(c);
                }
            } else {
                if (c == '"') inQuotes = true;
                else if (c == separator) {
                    out.add(cur.toString());
                    cur.setLength(0);
                } else cur.append(c);
            }
        }
        out.add(cur.toString());
        return out;
    }
}
