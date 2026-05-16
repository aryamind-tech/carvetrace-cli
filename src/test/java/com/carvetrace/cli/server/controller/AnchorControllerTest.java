/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.dto.AnchorDto;
import com.carvetrace.cli.server.service.AnchorQueryService;
import com.carvetrace.cli.server.service.ManualAnchorService;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = AnchorController.class)
@org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc(addFilters = false)
class AnchorControllerTest {

    @Autowired MockMvc mvc;
    @MockBean AnchorQueryService query;
    @MockBean ManualAnchorService manual;
    @MockBean AuditLogger audit;

    @Test
    void GET_anchors_returns_list() throws Exception {
        when(query.list())
                .thenReturn(
                        List.of(
                                new AnchorDto(2_000L, "head-2", "tsa-b", 0L, "UNVERIFIED"),
                                new AnchorDto(1_000L, "head-1", "tsa-a", 100L, "UNVERIFIED")));

        mvc.perform(get("/api/v1/anchors"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[0].tsaProvider").value("tsa-b"));
    }

    @Test
    void POST_manual_returns_FAILED_when_not_available() throws Exception {
        when(manual.isAvailable()).thenReturn(false);

        mvc.perform(post("/api/v1/anchors/manual"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("FAILED"))
                .andExpect(
                        jsonPath("$.message")
                                .value(org.hamcrest.Matchers.containsString("--tsa-provider")));
    }
}
