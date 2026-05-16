/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.dto.ReconcileJobDto;
import com.carvetrace.cli.server.dto.ReconcileRequestDto;
import com.carvetrace.cli.server.service.ReconcileJobService;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = ReconcileController.class)
@org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc(addFilters = false)
class ReconcileControllerTest {

    @Autowired MockMvc mvc;
    @MockBean ReconcileJobService service;
    @MockBean AuditLogger audit;

    @Test
    void POST_reconcile_returns_QUEUED_job_with_202() throws Exception {
        when(service.submit(any(ReconcileRequestDto.class)))
                .thenReturn(
                        new ReconcileJobDto(
                                "job-1",
                                "QUEUED",
                                "queued.",
                                System.currentTimeMillis(),
                                null,
                                null,
                                0,
                                null));

        String body =
                "{\"sourceType\":\"csv\",\"sourceUrl\":\"/tmp/source.csv\","
                        + "\"txIdColumn\":\"tx_id\",\"compareColumns\":[],\"piiColumns\":[]}";

        mvc.perform(post("/api/v1/reconcile").contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("QUEUED"))
                .andExpect(jsonPath("$.jobId").value("job-1"));
    }

    @Test
    void GET_history_returns_recent_jobs() throws Exception {
        when(service.history())
                .thenReturn(
                        List.of(
                                new ReconcileJobDto(
                                        "j1", "COMPLETED", "done", 1L, 2L, 3L, 100, null)));

        mvc.perform(get("/api/v1/reconcile/history"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].jobId").value("j1"))
                .andExpect(jsonPath("$[0].status").value("COMPLETED"));
    }
}
