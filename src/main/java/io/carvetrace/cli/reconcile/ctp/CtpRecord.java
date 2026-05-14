/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.reconcile.ctp;

import io.carvetrace.protocol.event.EventHash;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * One event extracted from a .ctp / .owp file, projected onto the reconcile comparison shape :
 * tx-id + flat payload map + HLC.
 *
 * @param txId          Transaction identifier (extracted from payload via configured field name)
 * @param payload       Flat field map (values are String / Number / Boolean / null)
 * @param hlc           HLC of the event (epoch millis), as Instant for ergonomic comparison
 * @param hash          Chain hash of the event
 * @param chainPosition 0-based index within the .ctp file
 */
public record CtpRecord(
        String txId,
        Map<String, Object> payload,
        Instant hlc,
        EventHash hash,
        int chainPosition) {

    public CtpRecord {
        Objects.requireNonNull(txId, "txId");
        Objects.requireNonNull(hlc, "hlc");
        Objects.requireNonNull(hash, "hash");
        // Defensive copy preserving null values
        payload = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(payload, "payload")));
    }
}
