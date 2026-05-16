/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.SpotlightProofDto;
import com.carvetrace.cli.server.error.NotFoundException;
import com.carvetrace.cli.server.testfixture.ServerTestFixture;
import java.nio.file.Path;
import java.security.KeyPair;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SpotlightServiceTest {

    private CarveTraceProperties props;
    private EventQueryService events;

    @BeforeEach
    void seed(@TempDir Path tmp) throws Exception {
        KeyPair kp = ServerTestFixture.newKeyPair();
        ServerTestFixture.seedEvents(
                tmp,
                kp,
                "{\"tx_id\":\"t-1\",\"event_type\":\"created\"}",
                "{\"tx_id\":\"t-2\",\"event_type\":\"updated\"}");
        props = ServerTestFixture.props(tmp, null, null);
        events = new EventQueryService(props);
    }

    @Test
    void submit_by_tx_id_builds_real_proof() {
        SpotlightService svc = new SpotlightService(events, props);
        SpotlightProofDto dto = svc.submit("t-2", "json");

        assertThat(dto.status()).isEqualTo("COMPLETED");
        assertThat(dto.txId()).isEqualTo("t-2");
        assertThat(dto.eventHash()).hasSize(64);
        assertThat(dto.format()).isEqualTo("json");
        assertThat(dto.sizeBytes()).isPositive();
        // Rendered bytes are retrievable via download(jobId).
        assertThat(svc.download(dto.jobId())).hasSize(dto.sizeBytes().intValue());
    }

    @Test
    void submit_by_event_hash_finds_the_event() {
        SpotlightService a = new SpotlightService(events, props);
        // Discover a real event hash from the seeded log.
        String hash = a.submit("t-1", "json").eventHash();

        SpotlightProofDto dto = new SpotlightService(events, props).submit(hash, "md");
        assertThat(dto.status()).isEqualTo("COMPLETED");
        assertThat(dto.eventHash()).isEqualTo(hash);
        assertThat(dto.txId()).isEqualTo("t-1");
        assertThat(dto.format()).isEqualTo("md");
    }

    @Test
    void unknown_subject_throws_NotFound() {
        SpotlightService svc = new SpotlightService(events, props);
        assertThatThrownBy(() -> svc.submit("no-such-tx", "json"))
                .isInstanceOf(NotFoundException.class);
    }
}
