/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.dto.SpotlightProofDto;
import com.carvetrace.cli.server.service.SpotlightService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = ProveEventController.class)
@org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc(addFilters = false)
class ProveEventControllerTest {

    @Autowired MockMvc mvc;
    @MockBean SpotlightService service;
    @MockBean AuditLogger audit;

    @Test
    void POST_submit_by_tx_id_returns_dto() throws Exception {
        when(service.submit(anyString(), anyString()))
                .thenReturn(
                        new SpotlightProofDto(
                                "job-1",
                                "COMPLETED",
                                "hash-abc",
                                "tx-1",
                                "md",
                                123L,
                                "/api/v1/prove-event/job-1/download",
                                null));

        mvc.perform(
                        post("/api/v1/prove-event")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"txId\":\"tx-1\",\"format\":\"md\"}"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("COMPLETED"))
                .andExpect(jsonPath("$.format").value("md"));
    }

    @Test
    void GET_download_serves_bytes_with_format_extension() throws Exception {
        when(service.download("job-1")).thenReturn("# proof".getBytes());
        when(service.format("job-1")).thenReturn("md");

        mvc.perform(get("/api/v1/prove-event/job-1/download"))
                .andExpect(status().isOk())
                .andExpect(
                        header().string(
                                        "Content-Disposition",
                                        org.hamcrest.Matchers.containsString(".md")))
                .andExpect(content().contentType(MediaType.parseMediaType("text/markdown")));
    }
}
