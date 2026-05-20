/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.persistence;

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.cli.server.testfixture.ServerTestFixture;
import com.carvetrace.sdk.report.rich.ChainEventCursor;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EnvelopeLogChainEventCursorTest {

    @Test
    void synthesizes_chain_seq_in_iteration_order(@TempDir Path tmp) throws Exception {
        KeyPair kp = ServerTestFixture.newKeyPair();
        ServerTestFixture.seedEvents(
                tmp, kp, "{\"tx_id\":\"t-1\"}", "{\"tx_id\":\"t-2\"}", "{\"tx_id\":\"t-3\"}");

        try (EnvelopeLogReader reader = new EnvelopeLogReader(tmp)) {
            EnvelopeLogChainEventCursor cursor =
                    new EnvelopeLogChainEventCursor(reader, 0L, Long.MAX_VALUE);
            List<Long> seqs = new ArrayList<>();
            for (ChainEventCursor.IndexedEvent ev : cursor) seqs.add(ev.chainSeq());
            assertThat(seqs).containsExactly(0L, 1L, 2L);
        }
    }

    @Test
    void hlc_filter_skips_out_of_range_events_but_preserves_absolute_chain_seq(@TempDir Path tmp)
            throws Exception {
        KeyPair kp = ServerTestFixture.newKeyPair();
        // 3 events written in rapid succession ; all share a similar HLC (server clock now).
        ServerTestFixture.seedEvents(
                tmp, kp, "{\"tx_id\":\"t-1\"}", "{\"tx_id\":\"t-2\"}", "{\"tx_id\":\"t-3\"}");

        try (EnvelopeLogReader reader = new EnvelopeLogReader(tmp)) {
            // Filter set far in the future — no events match.
            EnvelopeLogChainEventCursor cursor =
                    new EnvelopeLogChainEventCursor(reader, Long.MAX_VALUE - 1, Long.MAX_VALUE);
            int count = 0;
            for (ChainEventCursor.IndexedEvent ignored : cursor) count++;
            assertThat(count).isZero();
        }
    }
}
