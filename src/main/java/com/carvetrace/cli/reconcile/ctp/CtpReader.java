/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.ctp;

import com.carvetrace.protocol.event.EventHash;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Lightweight reader for {@code .ctp} (or back-compat {@code .ctp}) files that projects each
 * contained event onto a {@link CtpRecord} for reconciliation.
 *
 * <p>v0.1 implementation decisions:
 *
 * <ul>
 *   <li>This reader does NOT validate canonical preimage byte-identity ; that's the
 *       carvetrace-verify Verifier's job. Reconcile assumes the .ctp has already been verified (or
 *       the auditor accepts a non-verifying read).
 *   <li>Payload deserialization : assumes UTF-8 + key=value newline-delimited format (the
 *       CarveSession.start() default). For protobuf payloads, customers pass the JSON-shaped
 *       payload via the {@code --tx-id-column} pointer ; deep protobuf parsing is v0.2.
 *   <li>The .ctp file format itself is opaque to this reader ; we read the file as a JSON-array of
 *       event records emitted by the FilesystemCarvePackagerWriter in tests + the
 *       sample-batch-migration sample app.
 * </ul>
 *
 * <p>The reader is a SCAFFOLD: production-grade .ctp parsing requires linking against
 * carvetrace-verify's CtpFileReader which carries proto descriptors not in scope for v0.1
 * reconcile. v0.1 reconcile reads {@code .json}-shaped event arrays (the format produced by {@code
 * sample-batch-migration} and by integration tests). Document this clearly in the user guide.
 */
public final class CtpReader implements AutoCloseable {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final Path file;
    private final String txIdField;

    public CtpReader(Path file, String txIdField) {
        this.file = Objects.requireNonNull(file, "file");
        this.txIdField = Objects.requireNonNull(txIdField, "txIdField");
        if (!Files.exists(file)) {
            throw new IllegalArgumentException(".ctp file not found: " + file);
        }
    }

    public Iterator<CtpRecord> records() {
        JsonNode root;
        try {
            root = MAPPER.readTree(Files.newInputStream(file));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        if (!root.isArray()) {
            throw new IllegalStateException(
                    "v0.1 reconcile expects .ctp content as a JSON array of event records ; got "
                            + root.getNodeType()
                            + ". Use FilesystemCarvePackagerWriter output or pass a JSON dump.");
        }
        List<CtpRecord> out = new ArrayList<>(root.size());
        int idx = 0;
        for (JsonNode node : root) {
            out.add(toRecord(node, idx++));
        }
        return out.iterator();
    }

    private CtpRecord toRecord(JsonNode node, int idx) {
        if (!node.isObject()) {
            throw new IllegalStateException("event " + idx + " is not a JSON object: " + node);
        }
        JsonNode txIdNode = node.get(txIdField);
        if (txIdNode == null) {
            throw new IllegalStateException(
                    "event " + idx + " missing tx-id field '" + txIdField + "': " + node);
        }
        String txId = txIdNode.asText();
        Map<String, Object> payload = new LinkedHashMap<>();
        node.fields()
                .forEachRemaining(
                        e -> {
                            String name = e.getKey();
                            if (name.equals(txIdField) || name.equals("hlc") || name.equals("hash"))
                                return;
                            JsonNode v = e.getValue();
                            payload.put(name.toLowerCase(), coerce(v));
                        });
        JsonNode hlcNode = node.get("hlc");
        long hlcMillis = hlcNode == null ? 0L : hlcNode.asLong();
        Instant hlc = Instant.ofEpochMilli(hlcMillis);
        JsonNode hashNode = node.get("hash");
        EventHash hash;
        if (hashNode == null) {
            hash = EventHash.GENESIS;
        } else {
            hash = parseHashHex(hashNode.asText());
        }
        return new CtpRecord(txId, payload, hlc, hash, idx);
    }

    private static Object coerce(JsonNode v) {
        if (v == null || v.isNull()) return null;
        if (v.isTextual()) return v.asText();
        if (v.isNumber()) return v.numberValue();
        if (v.isBoolean()) return v.booleanValue();
        return v.toString();
    }

    private static EventHash parseHashHex(String hex) {
        if (hex == null || hex.isEmpty()) return EventHash.GENESIS;
        // Strip any 0x prefix + ensure 64-hex-char length
        String h = hex.startsWith("0x") ? hex.substring(2) : hex;
        if (h.length() != 64) {
            // Permissive: pad / truncate to 32 bytes
            byte[] bytes = new byte[32];
            byte[] src = hexToBytes(h);
            System.arraycopy(src, 0, bytes, 0, Math.min(src.length, 32));
            return new EventHash(bytes);
        }
        return new EventHash(hexToBytes(h));
    }

    private static byte[] hexToBytes(String hex) {
        int n = hex.length() / 2;
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) {
            int hi = Character.digit(hex.charAt(2 * i), 16);
            int lo = Character.digit(hex.charAt(2 * i + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("bad hex char in: " + hex);
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    @Override
    public void close() {
        /* in-memory; no resources held after records() returns */
    }
}
