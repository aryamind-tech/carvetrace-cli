/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.carve;

import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.sdk.report.rich.ChainEventCursor;
import java.time.Instant;
import java.util.Iterator;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;

/**
 * CARVETRACE.V04.RICH_REPORTS Phase 5 — RocksDB-backed {@link ChainEventCursor} adapter for {@link
 * RichReportComputer} (and any downstream consumer needing a chain-iterator-injected SPI).
 *
 * <p><b>Sharing contract (Q4)</b> : this cursor accepts an EXISTING {@link RocksDbCarveDataReader}
 * instance owned by the caller (typically a CLI command holding the reader for the duration of one
 * report generation). The cursor does NOT open a second RocksDB connection on the same data path —
 * that would cause lock contention against the caller's reader (the LEAPILOT {@code
 * CommitFailedException} pattern). Lifecycle : the caller closes the reader after the cursor's
 * iteration completes.
 *
 * <p>{@code IndexedCarveEvent.chainPosition} (int) is widened to {@code chainSeq} (long) at the
 * adapter boundary to match {@link ChainEventCursor.IndexedEvent}. No information loss : chain
 * positions are non-negative and the reader already caps practical chain length below {@code
 * Integer.MAX_VALUE}.
 */
public final class RocksDbChainEventCursor implements ChainEventCursor {

    private final RocksDbCarveDataReader reader;
    private final Optional<Instant> since;
    private final Optional<Instant> until;

    /**
     * @param reader an OPEN reader owned by the caller — not closed by this cursor
     * @param since lower-bound filter on event HLC (inclusive)
     * @param until upper-bound filter on event HLC (inclusive)
     */
    public RocksDbChainEventCursor(
            RocksDbCarveDataReader reader, Optional<Instant> since, Optional<Instant> until) {
        this.reader = Objects.requireNonNull(reader, "reader");
        this.since = Objects.requireNonNull(since, "since");
        this.until = Objects.requireNonNull(until, "until");
    }

    @Override
    public Iterator<IndexedEvent> iterator() {
        Iterator<RocksDbCarveDataReader.IndexedCarveEvent> base = reader.events(since, until);
        return new Iterator<>() {
            @Override
            public boolean hasNext() {
                return base.hasNext();
            }

            @Override
            public IndexedEvent next() {
                if (!base.hasNext()) throw new NoSuchElementException();
                RocksDbCarveDataReader.IndexedCarveEvent ice = base.next();
                CarveEvent event = ice.event();
                long chainSeq = ice.chainPosition(); // widened int → long
                return new IndexedEvent(event, chainSeq);
            }
        };
    }
}
