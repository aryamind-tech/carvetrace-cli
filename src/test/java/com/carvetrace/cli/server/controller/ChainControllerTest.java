/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.dto.ChainStatusDto;
import com.carvetrace.cli.server.service.ChainStatusService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = ChainController.class)
@org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc(addFilters = false)
class ChainControllerTest {

    @Autowired MockMvc mvc;
    @MockBean ChainStatusService service;

    @Test
    void GET_chain_status_returns_dto_json() throws Exception {
        when(service.status())
                .thenReturn(
                        new ChainStatusDto(
                                "p", 0, "deadbeef", 42L, 1_700_000_000_000L, "fp", 1234L));

        mvc.perform(get("/api/v1/chain/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.producerId").value("p"))
                .andExpect(jsonPath("$.currentHead").value("deadbeef"))
                .andExpect(jsonPath("$.keyFingerprint").value("fp"));
    }
}
