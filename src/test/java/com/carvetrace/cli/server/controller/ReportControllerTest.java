/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.dto.ReportJobDto;
import com.carvetrace.cli.server.dto.ReportRequestDto;
import com.carvetrace.cli.server.service.ReportJobService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = ReportController.class)
@org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc(addFilters = false)
class ReportControllerTest {

    @Autowired MockMvc mvc;
    @MockBean ReportJobService service;
    @MockBean AuditLogger audit;

    @Test
    void POST_reports_returns_QUEUED_job() throws Exception {
        when(service.submit(any(ReportRequestDto.class)))
                .thenReturn(
                        new ReportJobDto(
                                "j",
                                "QUEUED",
                                "json",
                                null,
                                null,
                                System.currentTimeMillis(),
                                null,
                                "queued."));

        mvc.perform(
                        post("/api/v1/reports")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"format\":\"json\"}"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("QUEUED"))
                .andExpect(jsonPath("$.format").value("json"));
    }

    @Test
    void GET_download_serves_with_format_aware_content_type() throws Exception {
        when(service.get("j"))
                .thenReturn(
                        new ReportJobDto(
                                "j",
                                "COMPLETED",
                                "pdf",
                                100L,
                                "/api/v1/reports/j/download",
                                1L,
                                2L,
                                "done"));
        when(service.download("j")).thenReturn("%PDF-1.4 fake".getBytes());

        mvc.perform(get("/api/v1/reports/j/download"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", MediaType.APPLICATION_PDF_VALUE))
                .andExpect(
                        header().string(
                                        "Content-Disposition",
                                        org.hamcrest.Matchers.containsString(".pdf")));
    }
}
