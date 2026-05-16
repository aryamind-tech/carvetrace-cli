/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.testfixture.ServerTestFixture;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ManualAnchorServiceTest {

    @Test
    void isAvailable_false_when_no_provider_configured(@TempDir Path tmp) {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        EventQueryService events = new EventQueryService(props);

        ManualAnchorService svc = new ManualAnchorService(events, props);
        svc.init();

        assertThat(svc.isAvailable()).isFalse();
        assertThatThrownBy(svc::anchor).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void malformed_provider_specs_disable_anchoring(@TempDir Path tmp) {
        CarveTraceProperties props = ServerTestFixture.props(tmp, null, null);
        // All providers are malformed (no = separator) — service should refuse to start.
        props.setTsaProviders(List.of("not-a-spec", "another-not-a-spec"));
        EventQueryService events = new EventQueryService(props);

        ManualAnchorService svc = new ManualAnchorService(events, props);
        svc.init();

        assertThat(svc.isAvailable()).isFalse();
    }
}
