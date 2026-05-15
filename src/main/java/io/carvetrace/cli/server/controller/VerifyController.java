/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.controller;

import io.carvetrace.cli.server.dto.VerifyResultDto;
import io.carvetrace.cli.server.service.VerifyApiService;
import java.io.IOException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

/**
 * {@code POST /api/v1/verify} accepts a multipart file upload and runs
 * real cryptographic verification via {@link VerifyApiService}.
 *
 * <p>The v0.2.2 URL-mode endpoint ({@code POST /api/v1/verify/url}) was
 * removed during FIX Phase 3.3 — no frontend caller, no use case in the
 * local-only positioning, and the always-ERROR return was misleading
 * dead code per audit finding 1.6.
 */
@RestController
@RequestMapping("/api/v1/verify")
@PreAuthorize("hasRole('VIEWER')")
public class VerifyController {

    private final VerifyApiService service;

    public VerifyController(VerifyApiService service) {
        this.service = service;
    }

    @PostMapping
    public VerifyResultDto verifyMultipart(@RequestParam("file") MultipartFile file)
            throws IOException {
        return service.verify(file.getOriginalFilename(), file.getBytes());
    }
}
