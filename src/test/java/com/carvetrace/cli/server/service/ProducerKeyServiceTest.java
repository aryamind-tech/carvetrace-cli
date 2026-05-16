/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.testfixture.ServerTestFixture;
import java.nio.file.Path;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ProducerKeyServiceTest {

    @Test
    void load_returns_fingerprint_when_public_key_configured(@TempDir Path tmp) throws Exception {
        KeyPair kp = ServerTestFixture.newKeyPair();
        Path pem = ServerTestFixture.writePublicKeyPem(tmp, kp);
        CarveTraceProperties props = ServerTestFixture.props(tmp, pem.toString(), null);

        ProducerKeyService svc = new ProducerKeyService(props);
        svc.load();

        assertThat(svc.isLoaded()).isTrue();
        assertThat(svc.fingerprintHex()).hasSize(64);
        assertThat(svc.publicKey()).isNotNull();
    }

    @Test
    void load_skips_silently_when_public_key_missing(@TempDir Path tmp) {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);

        ProducerKeyService svc = new ProducerKeyService(props);
        svc.load();

        assertThat(svc.isLoaded()).isFalse();
        assertThat(svc.fingerprintHex()).isEmpty();
        assertThat(svc.publicKey()).isNull();
    }
}
