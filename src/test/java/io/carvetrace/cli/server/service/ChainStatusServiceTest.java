/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.service;

import static org.assertj.core.api.Assertions.assertThat;
import io.carvetrace.cli.server.config.CarveTraceProperties;
import io.carvetrace.cli.server.dto.ChainStatusDto;
import io.carvetrace.cli.server.testfixture.ServerTestFixture;
import java.nio.file.Path;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ChainStatusServiceTest {

    @Test
    void status_returns_fingerprint_when_public_key_loaded(@TempDir Path tmp) throws Exception {
        KeyPair kp = ServerTestFixture.newKeyPair();
        Path pem = ServerTestFixture.writePublicKeyPem(tmp, kp);
        ServerTestFixture.seedEvents(tmp, kp,
                "{\"tx_id\":\"t-1\"}",
                "{\"tx_id\":\"t-2\"}");

        CarveTraceProperties props = ServerTestFixture.props(tmp, pem.toString(), null);
        ProducerKeyService key = new ProducerKeyService(props);
        key.load();
        EventQueryService events = new EventQueryService(props);

        ChainStatusDto status = new ChainStatusService(events, key, props).status();
        assertThat(status.keyFingerprint()).hasSize(64);
        // ChainStatusService maps the envelope-log count via `count - 1`, so 2 events → 1.
        assertThat(status.currentSeq()).isEqualTo(1L);
        assertThat(status.chainSizeBytes()).isGreaterThan(0L);
    }

    @Test
    void status_uses_empty_fingerprint_when_no_public_key(@TempDir Path tmp) throws Exception {
        KeyPair kp = ServerTestFixture.newKeyPair();
        ServerTestFixture.seedEvents(tmp, kp, "{\"tx_id\":\"t-1\"}");

        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        ProducerKeyService key = new ProducerKeyService(props);
        key.load();
        EventQueryService events = new EventQueryService(props);

        ChainStatusDto status = new ChainStatusService(events, key, props).status();
        assertThat(status.keyFingerprint()).isEmpty();
    }
}
