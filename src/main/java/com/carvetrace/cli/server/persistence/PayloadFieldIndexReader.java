/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.persistence;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import org.rocksdb.Options;
import org.rocksdb.RocksDB;
import org.rocksdb.RocksDBException;
import org.rocksdb.RocksIterator;

/**
 * Read-only scanner over the payload-field side-index (Phase D). The eventLog RocksDB at {@code
 * dataDir/events/} carries keys of the form :
 *
 * <pre>
 * idx:&lt;schema_hash_hex&gt;:&lt;field&gt;:&lt;lowercase_value&gt;
 *   :&lt;hlc&gt;:&lt;event_hash_hex&gt;  →  &lt;event_hash_bytes&gt;
 * </pre>
 *
 * populated by {@code RocksDbProducerContext.writeEvent} when an {@link
 * com.carvetrace.sdk.adapter.rocksdb.IndexableFieldExtractor} is configured (Phase D.2). Phase D.1
 * (read-side scaffolding) opens the eventLog read-only and exposes a prefix-scan lookup ; until D.2
 * lands no index keys exist and {@link #findEventHashes} returns the empty list — the API shape is
 * then ready for the write hook to drop in.
 *
 * <p>Counterpart to {@link EnvelopeLogReader} which lives at {@code dataDir/envelopes/}. The two
 * RocksDB instances live side-by-side ; this reader can coexist with the primary writer because we
 * open via {@link RocksDB#openReadOnly}.
 */
public final class PayloadFieldIndexReader implements AutoCloseable {

    static {
        RocksDB.loadLibrary();
    }

    /** Key prefix shared by every payload-field index entry. */
    public static final String KEY_PREFIX = "idx:";

    private final Options options;
    private final RocksDB db;

    public PayloadFieldIndexReader(Path dataDir) throws IOException {
        Path logDir = dataDir.resolve("events");
        this.options = new Options().setCreateIfMissing(false);
        try {
            this.db = RocksDB.openReadOnly(options, logDir.toString());
        } catch (RocksDBException e) {
            options.close();
            throw new IOException(
                    "no event log at " + logDir + " — this carve-data dir is empty or pre-v0.4", e);
        }
    }

    /**
     * Scan the index for events matching {@code (schemaHash, field, value)}. Returns up to {@code
     * limit} event hashes in HLC-ascending order (the order RocksDB iterator visits the prefix
     * range, since the HLC is a fixed-width prefix component of the key).
     *
     * <p>Value comparison is case-insensitive : the input is lowercased to match the index key
     * which was written lowercased by the extractor pipeline.
     */
    public List<byte[]> findEventHashes(byte[] schemaHash, String field, String value, int limit) {
        if (schemaHash == null || schemaHash.length != 32) {
            throw new IllegalArgumentException("schemaHash must be 32 bytes");
        }
        if (field == null || field.isEmpty()) {
            throw new IllegalArgumentException("field must be non-empty");
        }
        if (value == null) {
            throw new IllegalArgumentException("value must be non-null (use empty string)");
        }
        String prefix =
                KEY_PREFIX
                        + HexFormat.of().formatHex(schemaHash)
                        + ":"
                        + field
                        + ":"
                        + value.toLowerCase()
                        + ":";
        byte[] prefixBytes = prefix.getBytes(StandardCharsets.UTF_8);
        List<byte[]> out = new ArrayList<>();
        try (RocksIterator it = db.newIterator()) {
            it.seek(prefixBytes);
            while (it.isValid() && out.size() < limit) {
                byte[] key = it.key();
                if (!startsWith(key, prefixBytes)) break;
                out.add(it.value().clone());
                it.next();
            }
        }
        return out;
    }

    private static boolean startsWith(byte[] key, byte[] prefix) {
        if (key.length < prefix.length) return false;
        for (int i = 0; i < prefix.length; i++) {
            if (key[i] != prefix[i]) return false;
        }
        return true;
    }

    @Override
    public void close() {
        db.close();
        options.close();
    }
}
