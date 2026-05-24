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
        List<HashAtHlc> out = findEventHashesPaged(schemaHash, field, value, null, limit);
        List<byte[]> hashes = new ArrayList<>(out.size());
        for (HashAtHlc h : out) hashes.add(h.eventHash());
        return hashes;
    }

    /**
     * Cursor-paginated variant. Skips entries whose HLC is &lt;= {@code fromHlcExclusive} (when
     * non-null) ; returns up to {@code limit} {@link HashAtHlc} pairs in HLC-ascending order so the
     * caller can use the last entry's HLC as the next cursor.
     *
     * <p>Note : if a single value bucket has multiple events at the same HLC (unusual but legal —
     * different events on different shards could collide), the "&gt; HLC" comparison stops just
     * after the cursor's HLC and may skip ties. Acceptable trade-off for the demo where collision
     * is vanishingly rare ; a more precise cursor would carry hlc + event_hash together.
     */
    public List<HashAtHlc> findEventHashesPaged(
            byte[] schemaHash, String field, String value, Long fromHlcExclusive, int limit) {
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
        // Build the seek key — when paginating, position the iterator just past the cursor's HLC
        // so the next valid key is the start of the new page.
        byte[] seekBytes =
                fromHlcExclusive == null
                        ? prefixBytes
                        : (prefix + (fromHlcExclusive + 1L) + ":").getBytes(StandardCharsets.UTF_8);
        List<HashAtHlc> out = new ArrayList<>();
        try (RocksIterator it = db.newIterator()) {
            it.seek(seekBytes);
            while (it.isValid() && out.size() < limit) {
                byte[] key = it.key();
                if (!startsWith(key, prefixBytes)) break;
                long hlc = parseHlcFromKey(key, prefixBytes.length);
                out.add(new HashAtHlc(it.value().clone(), hlc));
                it.next();
            }
        }
        return out;
    }

    /** Page descriptor — pairs each returned hash with its HLC so callers can build a cursor. */
    public record HashAtHlc(byte[] eventHash, long hlc) {}

    /**
     * Extract the HLC segment from a key whose layout is {@code
     * idx:<prefix-up-to-and-including-value>:<hlc>:<event_hash_hex>}. The prefix length passed in
     * points at the start of the HLC segment ; we read decimal digits up to the next colon.
     */
    private static long parseHlcFromKey(byte[] key, int hlcStart) {
        long hlc = 0;
        for (int i = hlcStart; i < key.length; i++) {
            byte b = key[i];
            if (b == ':') return hlc;
            if (b < '0' || b > '9') {
                throw new IllegalStateException(
                        "malformed index key — HLC segment is not decimal at offset " + i);
            }
            hlc = hlc * 10 + (b - '0');
        }
        throw new IllegalStateException("malformed index key — missing colon after HLC");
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
