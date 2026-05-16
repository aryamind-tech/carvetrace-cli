/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.carve;

import com.carvetrace.cli.reconcile.ctp.CtpRecord;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.sdk.adapter.rocksdb.CarveEventEnvelopeCodec;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import org.rocksdb.Options;
import org.rocksdb.RocksDB;
import org.rocksdb.RocksDBException;
import org.rocksdb.RocksIterator;

/**
 * v0.1.1 — reads {@link CtpRecord}s straight out of a producer's RocksDB data dir ({@code
 * dataDir/envelopes/}). The reconcile-direct alternative to {@code --ctp <json>} : no intermediate
 * file, no JSON synthetic fixture, just the real signed envelopes the {@code
 * RocksDbProducerContext} persisted at write time.
 *
 * <p>Two open modes :
 *
 * <ul>
 *   <li>{@link OpenMode#SECONDARY} — opens via {@link RocksDB#openAsSecondary} so the live
 *       application's RocksDB primary writer is undisturbed. Default for live reconcile.
 *   <li>{@link OpenMode#READ_ONLY} — opens via {@link RocksDB#openReadOnly}. Faster, but requires
 *       no live writer (e.g. nightly batch reconcile after the app stopped).
 * </ul>
 *
 * <p>Constructor errors clearly when the RocksDB lock prevents open ; operators see a message
 * pointing at the right flag rather than a raw RocksDB exception.
 *
 * <p>Single-party events only (matching the v0.1 envelope codec scope). If a multi-party event is
 * encountered, the codec throws and the iterator surfaces it as an {@link IllegalStateException}.
 */
public final class RocksDbCarveDataReader implements AutoCloseable {

    static {
        RocksDB.loadLibrary();
    }

    /** How to open the RocksDB envelope log. */
    public enum OpenMode {
        /** {@link RocksDB#openAsSecondary} — safe alongside a live primary writer. */
        SECONDARY,
        /** {@link RocksDB#openReadOnly} — no live writer ; faster ; cannot tail. */
        READ_ONLY
    }

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final RocksDB envelopeLog;
    private final Options options;
    private final Path secondaryPath;
    private final String txIdField;

    /**
     * Open a reader against {@code carveData/envelopes/}. The {@code txIdField} is the JSON key the
     * reader extracts from each event payload to produce {@link CtpRecord#txId()}.
     *
     * @throws IOException if the envelope log directory does not exist, the lock cannot be acquired
     *     (under {@link OpenMode#READ_ONLY}), or the secondary checkpoint dir cannot be prepared.
     */
    public RocksDbCarveDataReader(Path carveData, String txIdField, OpenMode mode)
            throws IOException {
        Objects.requireNonNull(carveData, "carveData");
        this.txIdField = Objects.requireNonNull(txIdField, "txIdField");
        Objects.requireNonNull(mode, "mode");

        Path envDir = carveData.resolve("envelopes");
        if (!Files.exists(envDir)) {
            throw new IOException(
                    "no envelope log at "
                            + envDir
                            + " — this carve-data dir was either"
                            + " written by v0.1 (envelopes/ unsupported) or has not yet received"
                            + " any writes from a v0.1.1+ producer. Run at least one event through"
                            + " a v0.1.1 producer to populate it, or use --ctp <json> for the"
                            + " v0.1 back-compat path.");
        }
        this.options = new Options().setCreateIfMissing(false);
        Path secondaryLocal = null;
        RocksDB db;
        try {
            switch (mode) {
                case SECONDARY -> {
                    secondaryLocal =
                            Files.createTempDirectory("carvetrace-secondary-").toAbsolutePath();
                    db =
                            RocksDB.openAsSecondary(
                                    options, envDir.toString(), secondaryLocal.toString());
                }
                case READ_ONLY -> db = RocksDB.openReadOnly(options, envDir.toString());
                default -> throw new IllegalStateException("unreachable mode: " + mode);
            }
        } catch (RocksDBException e) {
            options.close();
            String hint =
                    mode == OpenMode.READ_ONLY
                            ? " — the RocksDB at "
                                    + envDir
                                    + " is locked by another process"
                                    + " (likely the running application). Try --secondary to"
                                    + " open alongside the live writer, or stop the app first."
                            : " — failed to open as secondary at "
                                    + envDir
                                    + " (checkpoint at "
                                    + secondaryLocal
                                    + ")";
            throw new IOException("RocksDB open failed" + hint, e);
        }
        this.envelopeLog = db;
        this.secondaryPath = secondaryLocal;
    }

    /**
     * One {@link CarveEvent} paired with its 0-based chain position. Used by report-side callers
     * (USER.REPORT.UPGRADE.V2 Phase 1) that need the full event for manifest construction, not the
     * narrow {@link CtpRecord} projection used by reconcile-side comparison.
     */
    public record IndexedCarveEvent(CarveEvent event, int chainPosition) {}

    /**
     * Return an iterator over {@link IndexedCarveEvent}s in the requested HLC range, in chain
     * order. Exposes the full event (payload, schemaHash, additionalSigners, signatures) so the
     * report-side caller can build a complete EventManifestEntry per event without re-decoding.
     */
    public Iterator<IndexedCarveEvent> events(Optional<Instant> since, Optional<Instant> until) {
        Objects.requireNonNull(since, "since");
        Objects.requireNonNull(until, "until");
        long sinceMs = since.map(Instant::toEpochMilli).orElse(Long.MIN_VALUE);
        long untilMs = until.map(Instant::toEpochMilli).orElse(Long.MAX_VALUE);

        RocksIterator it = envelopeLog.newIterator();
        it.seekToFirst();
        return new Iterator<IndexedCarveEvent>() {
            int chainPosition = 0;
            IndexedCarveEvent nextOne = advanceToNext();

            private IndexedCarveEvent advanceToNext() {
                while (it.isValid()) {
                    byte[] envelopeBytes = it.value();
                    CarveEvent event = CarveEventEnvelopeCodec.decode(envelopeBytes);
                    int pos = chainPosition++;
                    it.next();
                    if (event.hlc() < sinceMs || event.hlc() > untilMs) {
                        continue;
                    }
                    return new IndexedCarveEvent(event, pos);
                }
                it.close();
                return null;
            }

            @Override
            public boolean hasNext() {
                return nextOne != null;
            }

            @Override
            public IndexedCarveEvent next() {
                if (nextOne == null) throw new NoSuchElementException();
                IndexedCarveEvent out = nextOne;
                nextOne = advanceToNext();
                return out;
            }
        };
    }

    /**
     * Return an iterator over {@link CtpRecord}s, optionally filtered by HLC range. The HLC of an
     * event is compared as epoch-millis ; records with HLC outside {@code [since, until]}
     * (inclusive) are skipped.
     */
    public Iterator<CtpRecord> records(Optional<Instant> since, Optional<Instant> until) {
        Objects.requireNonNull(since, "since");
        Objects.requireNonNull(until, "until");
        long sinceMs = since.map(Instant::toEpochMilli).orElse(Long.MIN_VALUE);
        long untilMs = until.map(Instant::toEpochMilli).orElse(Long.MAX_VALUE);

        RocksIterator it = envelopeLog.newIterator();
        it.seekToFirst();
        return new Iterator<CtpRecord>() {
            int chainPosition = 0;
            CtpRecord nextOne = advanceToNext();

            private CtpRecord advanceToNext() {
                while (it.isValid()) {
                    byte[] envelopeBytes = it.value();
                    CarveEvent event = CarveEventEnvelopeCodec.decode(envelopeBytes);
                    int pos = chainPosition++;
                    it.next();
                    if (event.hlc() < sinceMs || event.hlc() > untilMs) {
                        continue;
                    }
                    return projectToCtpRecord(event, pos);
                }
                it.close();
                return null;
            }

            @Override
            public boolean hasNext() {
                return nextOne != null;
            }

            @Override
            public CtpRecord next() {
                if (nextOne == null) throw new NoSuchElementException();
                CtpRecord out = nextOne;
                nextOne = advanceToNext();
                return out;
            }
        };
    }

    private CtpRecord projectToCtpRecord(CarveEvent event, int chainPosition) {
        Map<String, Object> payloadMap = new LinkedHashMap<>();
        String txId = "<no-tx-id>";
        try {
            JsonNode node = MAPPER.readTree(event.payload());
            if (node.isObject()) {
                JsonNode txIdNode = node.get(txIdField);
                if (txIdNode != null) {
                    txId = txIdNode.asText();
                }
                node.fields()
                        .forEachRemaining(
                                e -> {
                                    String name = e.getKey();
                                    if (name.equals(txIdField)) return;
                                    payloadMap.put(name.toLowerCase(), coerce(e.getValue()));
                                });
            }
        } catch (IOException jsonProblem) {
            // Payload is not JSON — surface the raw bytes as a single "_raw" field.
            payloadMap.put("_raw", new String(event.payload()));
        }
        return new CtpRecord(
                txId, payloadMap, Instant.ofEpochMilli(event.hlc()), event.hash(), chainPosition);
    }

    private static Object coerce(JsonNode v) {
        if (v == null || v.isNull()) return null;
        if (v.isTextual()) return v.asText();
        if (v.isNumber()) return v.numberValue();
        if (v.isBoolean()) return v.booleanValue();
        return v.toString();
    }

    /**
     * Try to catch up with primary writes (no-op under {@link OpenMode#READ_ONLY}). Useful to call
     * before iterating if the live writer may have appended events since the reader opened.
     */
    public void tryCatchUpWithPrimary() {
        if (secondaryPath != null) {
            try {
                envelopeLog.tryCatchUpWithPrimary();
            } catch (RocksDBException e) {
                // Best effort — caller continues with whatever snapshot is current.
            }
        }
    }

    @Override
    public void close() {
        try {
            envelopeLog.close();
        } catch (Exception ignored) {
        }
        try {
            options.close();
        } catch (Exception ignored) {
        }
        // secondaryPath checkpoint dir is in tmp ; leave for OS cleanup.
    }
}
