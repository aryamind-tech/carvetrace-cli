/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.dto.IntegrityResultDto;
import com.carvetrace.cli.server.service.IntegrityService;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = IntegrityController.class)
@org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc(addFilters = false)
class IntegrityControllerTest {

    @Autowired MockMvc mvc;
    @MockBean IntegrityService service;
    @MockBean AuditLogger audit;

    @Test
    void GET_status_returns_pass() throws Exception {
        when(service.last())
                .thenReturn(
                        new IntegrityResultDto(
                                "PASS",
                                Instant.parse("2026-05-16T14:32:18Z"),
                                142,
                                1230,
                                -1,
                                null));
        mvc.perform(get("/api/v1/integrity/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("PASS"))
                .andExpect(jsonPath("$.eventsChecked").value(142))
                .andExpect(jsonPath("$.firstDivergenceSeq").value(-1));
    }

    @Test
    void GET_status_returns_pending_initially() throws Exception {
        when(service.last()).thenReturn(IntegrityResultDto.pending());
        mvc.perform(get("/api/v1/integrity/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("PENDING"))
                .andExpect(jsonPath("$.lastCheckedAt").isEmpty());
    }

    @Test
    void POST_check_triggers_run_and_returns_fresh_result() throws Exception {
        IntegrityResultDto fail =
                new IntegrityResultDto(
                        "FAIL",
                        Instant.parse("2026-05-16T14:33:18Z"),
                        87,
                        810,
                        42,
                        "parent_hash mismatch");
        when(service.runCheck()).thenReturn(fail);
        mvc.perform(post("/api/v1/integrity/check"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("FAIL"))
                .andExpect(jsonPath("$.firstDivergenceSeq").value(42))
                .andExpect(jsonPath("$.divergenceReason").value("parent_hash mismatch"));
        verify(service).runCheck();
    }
}
