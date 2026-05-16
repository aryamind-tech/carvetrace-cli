/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class LoopbackUtilTest {

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "localhost", "::1", "0:0:0:0:0:0:0:1"})
    void canonical_loopback_addresses_accepted(String address) {
        assertThat(LoopbackUtil.isLoopback(address)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "127.0.0.2",
                "127.1.1.1",
                "192.168.1.1",
                "10.0.0.5",
                "0.0.0.0",
                "::2",
                "fe80::1",
                "example.com"
            })
    void non_canonical_addresses_rejected(String address) {
        assertThat(LoopbackUtil.isLoopback(address)).isFalse();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   ", "\t"})
    void null_and_blank_addresses_rejected(String address) {
        assertThat(LoopbackUtil.isLoopback(address)).isFalse();
    }
}
