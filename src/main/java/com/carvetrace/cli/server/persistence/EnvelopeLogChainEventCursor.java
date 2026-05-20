/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.persistence;

import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.sdk.report.rich.ChainEventCursor;
import java.util.Iterator;
import java.util.NoSuchElementException;

/**
 * CARVETRACE.V04.BUSINESS_DASHBOARD Phase 3a — server-side {@link ChainEventCursor} adapter over an
 * {@link EnvelopeLogReader}. Synthesizes {@code chainSeq} from iteration position (the envelope log
 * isn't IndexedCarveEvent-aware like the CLI's {@code RocksDbCarveDataReader}) and applies the
 * report-period HLC filter at the cursor boundary so {@link
 * com.carvetrace.sdk.report.rich.RichReportComputer} sees only in-period events.
 *
 * <p><b>Sharing contract</b> : caller owns the reader and closes it ; this cursor doesn't open or
 * close the RocksDB resources. Cursor is once-consumable per the {@link ChainEventCursor} contract.
 *
 * <p>Used by both {@link com.carvetrace.cli.server.service.AiEvidenceAuditService} (TD-010 closure)
 * and {@link com.carvetrace.cli.server.service.DashboardMetricsService} (recent-activity fallback
 * path) so both HTTP-side rich-report producers share one adapter rather than each inlining its own
 * filter loop.
 */
public final class EnvelopeLogChainEventCursor implements ChainEventCursor {

    private final EnvelopeLogReader reader;
    private final long fromHlc;
    private final long toHlc;

    public EnvelopeLogChainEventCursor(EnvelopeLogReader reader, long fromHlc, long toHlc) {
        this.reader = reader;
        this.fromHlc = fromHlc;
        this.toHlc = toHlc;
    }

    @Override
    public Iterator<IndexedEvent> iterator() {
        Iterator<CarveEvent> base = reader.iterator();
        return new Iterator<IndexedEvent>() {
            long chainSeq = -1L;
            IndexedEvent nextOne = advance();

            private IndexedEvent advance() {
                while (base.hasNext()) {
                    CarveEvent ev = base.next();
                    chainSeq++;
                    if (ev.hlc() < fromHlc || ev.hlc() > toHlc) continue;
                    return new IndexedEvent(ev, chainSeq);
                }
                return null;
            }

            @Override
            public boolean hasNext() {
                return nextOne != null;
            }

            @Override
            public IndexedEvent next() {
                if (nextOne == null) throw new NoSuchElementException();
                IndexedEvent out = nextOne;
                nextOne = advance();
                return out;
            }
        };
    }
}
