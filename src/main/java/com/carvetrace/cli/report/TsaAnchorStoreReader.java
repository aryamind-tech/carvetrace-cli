/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.google.protobuf.InvalidProtocolBufferException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.rocksdb.Options;
import org.rocksdb.RocksDB;
import org.rocksdb.RocksDBException;
import org.rocksdb.RocksIterator;

/**
 * CARVETRACE.V04.TSA_CADENCE_REFACTOR — CLI-side reader for the producer's TSA anchor store.
 *
 * <p>This is the read-only counterpart to {@code
 * com.carvetrace.sdk.pro.spring.tsa.RocksDbTsaAnchorStore} (in {@code
 * carvetrace-sdk-spring-boot-starter}). The producer's TSA scheduler writes anchors to a dedicated
 * RocksDB directory ; when {@code carvetrace report} runs, it opens that directory in read-only
 * mode and aggregates every anchor whose {@code covers_chain_seq} range overlaps the report's
 * chain_seq period.
 *
 * <p><b>Key format coupling</b> : the constants {@link #KEY_PREFIX} and {@link #SEQ_KEY_WIDTH} MUST
 * stay in sync with the writer in {@code RocksDbTsaAnchorStore}. If you change the writer's key
 * format, change the reader's format in the same commit. The minimal duplication is intentional —
 * the CLI cannot pull the Spring starter as a dependency without bloating the uber-jar with Spring
 * infrastructure it does not need.
 *
 * <p>Read-only mode means the producer's JVM can keep its writer open ; both processes can coexist.
 */
public final class TsaAnchorStoreReader implements AutoCloseable {

    /** Must match RocksDbTsaAnchorStore.KEY_PREFIX. */
    static final String KEY_PREFIX = "tsa_anchor:";

    /** Must match RocksDbTsaAnchorStore.SEQ_KEY_WIDTH. */
    static final int SEQ_KEY_WIDTH = 20;

    private static volatile boolean LIBRARY_LOADED = false;

    private final RocksDB db;
    private final Options options;

    private TsaAnchorStoreReader(RocksDB db, Options options) {
        this.db = db;
        this.options = options;
    }

    /** Open the anchor store at the given path in read-only mode. */
    public static TsaAnchorStoreReader openReadOnly(Path dataPath) throws IOException {
        loadLibrary();
        Options opts = new Options().setCreateIfMissing(false);
        try {
            RocksDB db = RocksDB.openReadOnly(opts, dataPath.toAbsolutePath().toString());
            return new TsaAnchorStoreReader(db, opts);
        } catch (RocksDBException e) {
            opts.close();
            throw new IOException(
                    "failed to open TSA anchor store at " + dataPath + " : " + e.getMessage(), e);
        }
    }

    /**
     * Return every anchor whose [{@code covers_chain_seq_from}, {@code covers_chain_seq_to}]
     * overlaps {@code [fromSeq, toSeq]}, inclusive. Ordered by {@code covers_chain_seq_to}
     * ascending (matches the RocksDB key ordering thanks to zero-padding).
     */
    public List<TsaAnchor> anchorsForRange(long fromSeq, long toSeq) {
        List<TsaAnchor> out = new ArrayList<>();
        try (RocksIterator it = db.newIterator()) {
            it.seek(keyFor(fromSeq));
            while (it.isValid()) {
                byte[] key = it.key();
                if (!startsWithPrefix(key)) break;
                TsaAnchor anchor;
                try {
                    anchor = TsaAnchor.parseFrom(it.value());
                } catch (InvalidProtocolBufferException e) {
                    it.next();
                    continue; // skip corrupt entries
                }
                if (anchor.getCoversChainSeqFrom() > toSeq) break;
                if (anchor.getCoversChainSeqTo() >= fromSeq) {
                    out.add(anchor);
                }
                it.next();
            }
        }
        return out;
    }

    /**
     * Return the anchor with the highest {@code covers_chain_seq_to} value, or empty if the store
     * holds no parseable anchors. Mirrors {@code RocksDbTsaAnchorStore#mostRecent} on the writer
     * side ; the cross-compat test in {@code TsaAnchorWriterReaderCrossCompatTest} asserts that
     * writer and reader agree.
     *
     * <p>Added in the pre-commit audit P2 patch so the cross-compat test can exercise this read
     * seam against bytes produced by the production writer.
     */
    public Optional<TsaAnchor> mostRecent() {
        try (RocksIterator it = db.newIterator()) {
            it.seekToLast();
            while (it.isValid()) {
                byte[] keyBytes = it.key();
                if (!startsWithPrefix(keyBytes)) {
                    it.prev();
                    continue;
                }
                try {
                    return Optional.of(TsaAnchor.parseFrom(it.value()));
                } catch (InvalidProtocolBufferException e) {
                    it.prev();
                }
            }
        }
        return Optional.empty();
    }

    /**
     * Convenience for callers that just want the latest anchored chain_seq position. Returns {@code
     * -1L} when the store is empty (matches the writer-side {@code
     * RocksDbTsaAnchorStore#lastAnchoredChainSeq} contract).
     */
    public long lastAnchoredChainSeq() {
        return mostRecent().map(TsaAnchor::getCoversChainSeqTo).orElse(-1L);
    }

    @Override
    public void close() {
        try {
            db.close();
        } finally {
            options.close();
        }
    }

    private static byte[] keyFor(long coversChainSeqTo) {
        String padded = String.format("%0" + SEQ_KEY_WIDTH + "d", Math.max(0L, coversChainSeqTo));
        return (KEY_PREFIX + padded).getBytes(StandardCharsets.UTF_8);
    }

    private static boolean startsWithPrefix(byte[] key) {
        if (key.length < KEY_PREFIX.length()) return false;
        for (int i = 0; i < KEY_PREFIX.length(); i++) {
            if (key[i] != (byte) KEY_PREFIX.charAt(i)) return false;
        }
        return true;
    }

    private static synchronized void loadLibrary() {
        if (!LIBRARY_LOADED) {
            RocksDB.loadLibrary();
            LIBRARY_LOADED = true;
        }
    }
}
