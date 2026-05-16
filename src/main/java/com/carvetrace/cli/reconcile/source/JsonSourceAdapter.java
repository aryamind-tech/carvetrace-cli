/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.source;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * JSON-backed {@link SourceAdapter}. Expects a JSON file containing an array of objects, each
 * object representing one record. Nested objects are flattened with dot notation.
 *
 * <p>Type coercion : Jackson's {@code asText()} for strings ; {@code numberValue()} for numbers ;
 * {@code asBoolean()} for booleans.
 */
public final class JsonSourceAdapter implements SourceAdapter {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final JsonNode root;
    private final String txIdField;
    private final String timeField;

    public JsonSourceAdapter(Path jsonPath, String txIdField, String timeField) {
        Objects.requireNonNull(jsonPath, "jsonPath");
        this.txIdField = Objects.requireNonNull(txIdField, "txIdField");
        this.timeField = timeField;
        try {
            this.root = MAPPER.readTree(Files.newInputStream(jsonPath));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        if (!root.isArray()) {
            throw new IllegalArgumentException(
                    "JSON source must be an array of objects ; got " + root.getNodeType());
        }
    }

    @Override
    public Iterator<SourceRecord> records() {
        return new NodeIterator(root.elements());
    }

    @Override
    public Set<String> availableColumns() {
        Set<String> all = new HashSet<>();
        for (JsonNode n : root) {
            if (n.isObject()) {
                n.fieldNames().forEachRemaining(all::add);
            }
        }
        return Set.copyOf(all);
    }

    @Override
    public void close() {
        /* in-memory ; no resources */
    }

    private final class NodeIterator implements Iterator<SourceRecord> {
        private final Iterator<JsonNode> it;

        NodeIterator(Iterator<JsonNode> it) {
            this.it = it;
        }

        @Override
        public boolean hasNext() {
            return it.hasNext();
        }

        @Override
        public SourceRecord next() {
            if (!it.hasNext()) throw new NoSuchElementException();
            JsonNode obj = it.next();
            if (!obj.isObject()) {
                throw new IllegalStateException("JSON array element is not an object: " + obj);
            }
            JsonNode txIdNode = obj.get(txIdField);
            String txId = txIdNode == null ? null : txIdNode.asText();
            if (txId == null) {
                throw new IllegalStateException(
                        "JSON record missing tx-id field '" + txIdField + "': " + obj);
            }
            Map<String, Object> values = new LinkedHashMap<>();
            Optional<Instant> ts = Optional.empty();
            obj.fields()
                    .forEachRemaining(
                            entry -> {
                                String name = entry.getKey();
                                if (name.equals(txIdField)) return;
                                JsonNode v = entry.getValue();
                                values.put(name.toLowerCase(), coerce(v));
                            });
            if (timeField != null) {
                JsonNode tNode = obj.get(timeField);
                if (tNode != null && tNode.isTextual()) {
                    try {
                        ts = Optional.of(Instant.parse(tNode.asText()));
                    } catch (DateTimeParseException ignored) {
                    }
                }
            }
            return new SourceRecord(txId, values, ts);
        }

        private Object coerce(JsonNode v) {
            if (v == null || v.isNull()) return null;
            if (v.isTextual()) return v.asText();
            if (v.isNumber()) return v.numberValue();
            if (v.isBoolean()) return v.booleanValue();
            // Nested objects + arrays: stringify
            return v.toString();
        }
    }
}
