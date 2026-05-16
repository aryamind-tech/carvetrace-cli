/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.source;

import java.io.Closeable;
import java.util.Iterator;
import java.util.Optional;
import java.util.Set;

/**
 * Source-of-truth abstraction for {@code carvetrace reconcile}. Implementations adapt JDBC tables,
 * CSV files, or JSON arrays into a uniform {@link SourceRecord} iterator keyed by a configured
 * transaction-id column.
 */
public interface SourceAdapter extends Closeable {

    /** Iterate every record in the source ; consumers MUST close the adapter when finished. */
    Iterator<SourceRecord> records();

    /** Optional lookup by tx-id ; default streams {@link #records()} and filters. */
    default Optional<SourceRecord> findById(String txId) {
        Iterator<SourceRecord> it = records();
        while (it.hasNext()) {
            SourceRecord r = it.next();
            if (txId.equals(r.txId())) return Optional.of(r);
        }
        return Optional.empty();
    }

    /** Columns / field names available on each record (excluding the tx-id key). */
    Set<String> availableColumns();

    @Override
    void close();
}
