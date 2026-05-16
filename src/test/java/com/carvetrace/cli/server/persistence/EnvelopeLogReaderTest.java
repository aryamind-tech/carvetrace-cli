/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.carvetrace.cli.server.testfixture.ServerTestFixture;
import com.carvetrace.protocol.event.CarveEvent;
import java.io.IOException;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EnvelopeLogReaderTest {

    @Test
    void iterates_seeded_envelopes_in_order(@TempDir Path tmp) throws Exception {
        KeyPair kp = ServerTestFixture.newKeyPair();
        ServerTestFixture.seedEvents(
                tmp, kp, "{\"tx_id\":\"t-1\"}", "{\"tx_id\":\"t-2\"}", "{\"tx_id\":\"t-3\"}");

        List<CarveEvent> all = new ArrayList<>();
        try (EnvelopeLogReader reader = new EnvelopeLogReader(tmp)) {
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                all.add(it.next());
            }
        }
        assertThat(all).hasSize(3);
        // Payloads come back exactly as written.
        assertThat(new String(all.get(0).payload())).contains("t-1");
        assertThat(new String(all.get(1).payload())).contains("t-2");
        assertThat(new String(all.get(2).payload())).contains("t-3");
    }

    @Test
    void missing_envelope_log_throws_clear_ioexception(@TempDir Path tmp) {
        assertThatThrownBy(
                        () -> {
                            try (EnvelopeLogReader r = new EnvelopeLogReader(tmp)) {
                                r.iterator().hasNext();
                            }
                        })
                .isInstanceOf(IOException.class)
                .hasMessageContaining("no envelope log");
    }
}
