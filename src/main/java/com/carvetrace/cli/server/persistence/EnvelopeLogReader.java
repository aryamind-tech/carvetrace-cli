/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.persistence;

import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.sdk.adapter.rocksdb.CarveEventEnvelopeCodec;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Iterator;
import java.util.NoSuchElementException;
import org.rocksdb.Options;
import org.rocksdb.RocksDB;
import org.rocksdb.RocksDBException;
import org.rocksdb.RocksIterator;

/**
 * Read-only iterator over a producer's envelope log ({@code dataDir/envelopes/}). Decodes each
 * value via {@link CarveEventEnvelopeCodec} to yield full {@link CarveEvent} envelopes (parent
 * hash, schema hash, producer signature, fingerprint, intendedAfter — everything the chain stored
 * at write time).
 *
 * <p>This is the lightweight read-only counterpart to {@code RocksDbProducerContext.events()}: it
 * doesn't need a producer keypair, it doesn't write, and it doesn't take an exclusive lock — it
 * opens via {@link RocksDB#openReadOnly}. Multiple readers can coexist even while a live writer
 * holds the primary lock.
 */
public final class EnvelopeLogReader implements AutoCloseable {

    static {
        RocksDB.loadLibrary();
    }

    private final Options options;
    private final RocksDB db;

    public EnvelopeLogReader(Path dataDir) throws IOException {
        Path envDir = dataDir.resolve("envelopes");
        this.options = new Options().setCreateIfMissing(false);
        try {
            this.db = RocksDB.openReadOnly(options, envDir.toString());
        } catch (RocksDBException e) {
            options.close();
            throw new IOException(
                    "no envelope log at "
                            + envDir
                            + " — this carve-data dir is empty or v0.1-pre-envelope",
                    e);
        }
    }

    /**
     * Iterate every persisted envelope in seq order. The returned iterator owns a RocksIterator and
     * closes it when exhausted.
     */
    public Iterator<CarveEvent> iterator() {
        RocksIterator it = db.newIterator();
        it.seekToFirst();
        return new Iterator<>() {
            @Override
            public boolean hasNext() {
                if (it.isValid()) return true;
                it.close();
                return false;
            }

            @Override
            public CarveEvent next() {
                if (!hasNext()) throw new NoSuchElementException();
                byte[] bytes = it.value().clone();
                CarveEvent ev = CarveEventEnvelopeCodec.decode(bytes);
                it.next();
                return ev;
            }
        };
    }

    @Override
    public void close() {
        db.close();
        options.close();
    }
}
