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

class ProducerSigningKeyServiceTest {

    @Test
    void load_exposes_private_key_when_signing_key_configured(@TempDir Path tmp) throws Exception {
        KeyPair kp = ServerTestFixture.newKeyPair();
        Path pem = ServerTestFixture.writePrivateKeyPem(tmp, kp);
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, pem.toString());

        ProducerSigningKeyService svc = new ProducerSigningKeyService(props);
        svc.load();

        assertThat(svc.isLoaded()).isTrue();
        assertThat(svc.privateKey()).isNotNull();
        assertThat(svc.publicKey()).isNotNull();
        assertThat(svc.fingerprint()).hasSize(32);
        assertThat(svc.fingerprintHex()).hasSize(64);
    }

    @Test
    void load_skips_silently_when_signing_key_missing(@TempDir Path tmp) {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);

        ProducerSigningKeyService svc = new ProducerSigningKeyService(props);
        svc.load();

        assertThat(svc.isLoaded()).isFalse();
        assertThat(svc.privateKey()).isNull();
        assertThat(svc.fingerprintHex()).isEmpty();
    }
}
