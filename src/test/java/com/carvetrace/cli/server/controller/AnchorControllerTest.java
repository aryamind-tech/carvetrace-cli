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

import com.carvetrace.cli.server.dto.AnchorDto;
import com.carvetrace.cli.server.service.AnchorQueryService;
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

    @Test
    void GET_anchors_returns_list() throws Exception {
        when(query.list())
                .thenReturn(
                        List.of(
                                new AnchorDto(
                                        2_000L,
                                        "head-2",
                                        "tsa-b",
                                        0L,
                                        "UNVERIFIED",
                                        0L,
                                        "",
                                        0L,
                                        "",
                                        ""),
                                new AnchorDto(
                                        1_000L,
                                        "head-1",
                                        "tsa-a",
                                        100L,
                                        "UNVERIFIED",
                                        0L,
                                        "",
                                        0L,
                                        "",
                                        "")));

        mvc.perform(get("/api/v1/anchors"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[0].tsaProvider").value("tsa-b"));
    }

    @Test
    void POST_manual_endpoint_no_longer_succeeds() throws Exception {
        // ANCHOR_SIMPLIFICATION : the manual anchor endpoint was deleted. The exact non-success
        // status code depends on Spring MVC's no-handler resolver configuration ; what matters
        // is the absence of a 2xx outcome. Any 4xx (no such route) or 5xx (no handler →
        // dispatcher error) is acceptable — the contract is "this endpoint is gone".
        int status =
                mvc.perform(post("/api/v1/anchors/manual")).andReturn().getResponse().getStatus();
        org.junit.jupiter.api.Assertions.assertTrue(
                status >= 400 && status < 600,
                "expected non-2xx for removed endpoint, got " + status);
    }
}
