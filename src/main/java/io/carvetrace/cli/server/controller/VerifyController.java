/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.controller;

import io.carvetrace.cli.server.dto.VerifyResultDto;
import io.carvetrace.cli.server.service.VerifyApiService;
import java.io.IOException;
import java.util.Map;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/v1/verify")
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

    @PostMapping("/url")
    public VerifyResultDto verifyUrl(@RequestBody Map<String, String> body) {
        // v0.2.2 simplification — URL-mode verify deferred until the server can
        // optionally reach out (today's default is no outbound to honour the
        // local-only privacy stance).
        return new VerifyResultDto(
                body.getOrDefault("url", "(none)"),
                "",
                "url",
                "ERROR",
                Map.of("network_fetch", "FAIL"),
                new VerifyResultDto.FailureDto(
                        "network_fetch",
                        "v0.2.2: URL-mode verify disabled (local-only stance). Upload the "
                                + "file via /api/v1/verify instead.",
                        "server"),
                Map.of(),
                java.util.List.of());
    }
}
