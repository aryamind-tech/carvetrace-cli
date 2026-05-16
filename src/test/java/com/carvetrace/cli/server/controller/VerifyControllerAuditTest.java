/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.auth.Role;
import com.carvetrace.cli.server.dto.VerifyResultDto;
import com.carvetrace.cli.server.service.VerifyApiService;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Audit-coverage tests for {@link VerifyController}. Confirms the VERIFY_COMPLETED operation entry
 * lands with the right outcome for each verdict the verifier can produce (B.1 audit-fix).
 */
@WebMvcTest(controllers = VerifyController.class)
@AutoConfigureMockMvc(addFilters = false)
class VerifyControllerAuditTest {

    @Autowired MockMvc mvc;
    @MockBean VerifyApiService service;
    @MockBean AuditLogger audit;

    @Test
    void successful_verify_emits_VERIFY_COMPLETED_audit_with_VERIFIED_outcome() throws Exception {
        when(service.verify(anyString(), any(byte[].class)))
                .thenReturn(
                        new VerifyResultDto(
                                "evidence.pdf",
                                "deadbeefsha",
                                "pdf",
                                "VERIFIED",
                                Map.of("file_format", "PASS", "signature", "PASS"),
                                null,
                                Map.of(),
                                List.of()));

        MockMultipartFile file =
                new MockMultipartFile(
                        "file", "evidence.pdf", "application/pdf", "%PDF-1.4 fake".getBytes());
        mvc.perform(multipart("/api/v1/verify").file(file)).andExpect(status().isOk());

        // Resource target is the SHA-256 of the uploaded bytes (stable per file).
        verify(audit)
                .logOperation(
                        anyString(),
                        any(Role.class),
                        Mockito_eq("VERIFY_COMPLETED"),
                        Mockito_eq("deadbeefsha"),
                        Mockito_eq("VERIFIED"));
    }

    @Test
    void warnings_verify_emits_WARNINGS_outcome() throws Exception {
        when(service.verify(anyString(), any(byte[].class)))
                .thenReturn(
                        new VerifyResultDto(
                                "evidence.md",
                                "shashashasha",
                                "md",
                                "VERIFIED_WITH_WARNINGS",
                                Map.of(),
                                null,
                                Map.of(),
                                List.of("no --public-key")));

        MockMultipartFile file =
                new MockMultipartFile("file", "evidence.md", "text/markdown", "# r".getBytes());
        mvc.perform(multipart("/api/v1/verify").file(file)).andExpect(status().isOk());

        verify(audit)
                .logOperation(
                        anyString(),
                        any(Role.class),
                        Mockito_eq("VERIFY_COMPLETED"),
                        Mockito_eq("shashashasha"),
                        Mockito_eq("WARNINGS"));
    }

    @Test
    void failed_verify_emits_FAILED_outcome() throws Exception {
        when(service.verify(anyString(), any(byte[].class)))
                .thenReturn(
                        new VerifyResultDto(
                                "tampered.pdf",
                                "deadbeef",
                                "pdf",
                                "FAILED",
                                Map.of("signature", "FAIL"),
                                new VerifyResultDto.FailureDto(
                                        "signature", "bad sig", "attestation"),
                                Map.of(),
                                List.of()));

        MockMultipartFile file =
                new MockMultipartFile(
                        "file", "tampered.pdf", "application/pdf", "%PDF-1.4".getBytes());
        mvc.perform(multipart("/api/v1/verify").file(file)).andExpect(status().isOk());

        verify(audit)
                .logOperation(
                        anyString(),
                        any(Role.class),
                        Mockito_eq("VERIFY_COMPLETED"),
                        Mockito_eq("deadbeef"),
                        Mockito_eq("FAILED"));
    }

    @Test
    void unknown_format_emits_FAILED_outcome() throws Exception {
        when(service.verify(anyString(), any(byte[].class)))
                .thenReturn(
                        new VerifyResultDto(
                                "garbage.bin",
                                "sha-of-garbage",
                                "unknown",
                                "ERROR",
                                Map.of("file_format", "FAIL"),
                                new VerifyResultDto.FailureDto(
                                        "file_format", "unrecognised", "file"),
                                Map.of(),
                                List.of()));

        MockMultipartFile file =
                new MockMultipartFile(
                        "file", "garbage.bin", "application/octet-stream", "junk".getBytes());
        mvc.perform(multipart("/api/v1/verify").file(file)).andExpect(status().isOk());

        verify(audit)
                .logOperation(
                        anyString(),
                        any(Role.class),
                        Mockito_eq("VERIFY_COMPLETED"),
                        Mockito_eq("sha-of-garbage"),
                        Mockito_eq("FAILED"));
    }

    // Helper : Mockito.eq has a static-import conflict with hamcrest, so we
    // alias it here.
    private static <T> T Mockito_eq(T value) {
        return org.mockito.ArgumentMatchers.eq(value);
    }
}
