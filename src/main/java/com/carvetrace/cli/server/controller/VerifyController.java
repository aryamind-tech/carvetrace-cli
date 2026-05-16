/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.auth.AuthContext;
import com.carvetrace.cli.server.dto.VerifyResultDto;
import com.carvetrace.cli.server.service.VerifyApiService;
import java.io.IOException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/**
 * {@code POST /api/v1/verify} accepts a multipart file upload and runs real cryptographic
 * verification via {@link VerifyApiService}.
 *
 * <p>The v0.2.2 URL-mode endpoint ({@code POST /api/v1/verify/url}) was removed during FIX Phase
 * 3.3 — no frontend caller, no use case in the local-only positioning, and the always-ERROR return
 * was misleading dead code per audit finding 1.6.
 */
@RestController
@RequestMapping("/api/v1/verify")
@PreAuthorize("hasRole('VIEWER')")
public class VerifyController {

    private final VerifyApiService service;
    private final AuditLogger audit;

    public VerifyController(VerifyApiService service, AuditLogger audit) {
        this.service = service;
        this.audit = audit;
    }

    @PostMapping
    public VerifyResultDto verifyMultipart(@RequestParam("file") MultipartFile file)
            throws IOException {
        String filename = file.getOriginalFilename();
        try {
            VerifyResultDto result = service.verify(filename, file.getBytes());
            // v0.2.3 audit-fix B.1 : record the verdict as a distinct audit
            // operation so compliance reviews can filter on outcome without
            // re-parsing the access log. Target = SHA-256 of the uploaded
            // bytes (stable per file).
            audit.logOperation(
                    AuthContext.currentUser(),
                    AuthContext.currentRole(),
                    "VERIFY_COMPLETED",
                    result.fileSha256(),
                    auditOutcomeFor(result.result()));
            return result;
        } catch (RuntimeException e) {
            audit.logOperation(
                    AuthContext.currentUser(),
                    AuthContext.currentRole(),
                    "VERIFY_COMPLETED",
                    filename == null ? "(no-filename)" : filename,
                    "FAILED:" + e.getMessage());
            throw e;
        }
    }

    /**
     * Maps the verifier's verdict string to a stable audit-outcome verb so the audit pipeline can
     * filter by VERIFIED / WARNINGS / FAILED.
     */
    private static String auditOutcomeFor(String verdict) {
        if (verdict == null) return "FAILED";
        return switch (verdict) {
            case "VERIFIED" -> "VERIFIED";
            case "VERIFIED_WITH_WARNINGS" -> "WARNINGS";
            case "FAILED" -> "FAILED";
            case "ERROR" -> "FAILED";
            default -> "FAILED:" + verdict;
        };
    }
}
