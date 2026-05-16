/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.dto.VerifyResultDto;
import com.carvetrace.cli.server.service.VerifyApiService;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = VerifyController.class)
@org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc(addFilters = false)
class VerifyControllerTest {

    @Autowired MockMvc mvc;
    @MockBean VerifyApiService service;
    @MockBean AuditLogger audit;

    @Test
    void POST_verify_returns_service_verdict() throws Exception {
        when(service.verify(anyString(), any(byte[].class)))
                .thenReturn(
                        new VerifyResultDto(
                                "evidence.pdf",
                                "sha",
                                "pdf",
                                "VERIFIED",
                                Map.of("file_format", "PASS", "signature", "PASS"),
                                null,
                                Map.of(),
                                List.of()));

        MockMultipartFile file =
                new MockMultipartFile(
                        "file", "evidence.pdf", "application/pdf", "%PDF-1.4 fake".getBytes());

        mvc.perform(multipart("/api/v1/verify").file(file))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.result").value("VERIFIED"))
                .andExpect(jsonPath("$.checks.file_format").value("PASS"));
    }
}
