/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.service.ProducerKeyService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = SettingsController.class)
@org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc(addFilters = false)
class SettingsControllerTest {

    @Autowired MockMvc mvc;
    @MockBean CarveTraceProperties props;
    @MockBean ProducerKeyService keyService;

    @Test
    void GET_settings_returns_runtime_config_with_fingerprint() throws Exception {
        when(props.getDataPath()).thenReturn("/var/lib/carvetrace");
        when(props.getProducerId()).thenReturn("p");
        when(props.getShardId()).thenReturn(0);
        when(props.getPublicKeyPath()).thenReturn(null);
        when(keyService.fingerprintHex()).thenReturn("deadbeef");
        when(keyService.isLoaded()).thenReturn(true);

        mvc.perform(get("/api/v1/settings"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dataPath").value("/var/lib/carvetrace"))
                .andExpect(jsonPath("$.producerId").value("p"))
                .andExpect(jsonPath("$.publicKeyFingerprint").value("deadbeef"))
                .andExpect(jsonPath("$.publicKeyLoaded").value(true));
    }
}
