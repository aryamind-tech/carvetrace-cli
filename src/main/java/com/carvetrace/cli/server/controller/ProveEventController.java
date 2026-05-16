/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.auth.AuthContext;
import com.carvetrace.cli.server.dto.SpotlightProofDto;
import com.carvetrace.cli.server.service.SpotlightService;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/prove-event")
public class ProveEventController {

    private final SpotlightService service;
    private final AuditLogger audit;

    public ProveEventController(SpotlightService service, AuditLogger audit) {
        this.service = service;
        this.audit = audit;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.ACCEPTED)
    @PreAuthorize("hasRole('OPERATOR')")
    public SpotlightProofDto submit(@RequestBody Map<String, String> body) {
        String subject = body.getOrDefault("hash", body.getOrDefault("txId", ""));
        if (subject.isBlank()) {
            throw new IllegalArgumentException("provide either 'hash' or 'txId'");
        }
        String format = body.getOrDefault("format", "pdf").toLowerCase();
        try {
            SpotlightProofDto dto = service.submit(subject, format);
            audit.logOperation(
                    AuthContext.currentUser(),
                    AuthContext.currentRole(),
                    "SPOTLIGHT_GENERATED",
                    dto.jobId(),
                    "SUCCESS");
            return dto;
        } catch (RuntimeException e) {
            audit.logOperation(
                    AuthContext.currentUser(),
                    AuthContext.currentRole(),
                    "SPOTLIGHT_GENERATED",
                    subject,
                    "FAILED:" + e.getMessage());
            throw e;
        }
    }

    @GetMapping("/{jobId}/download")
    @PreAuthorize("hasRole('VIEWER')")
    public ResponseEntity<byte[]> download(@PathVariable String jobId) {
        byte[] body = service.download(jobId);
        String fmt = service.format(jobId);
        String extension =
                switch (fmt) {
                    case "pdf" -> "pdf";
                    case "html" -> "html";
                    case "md", "markdown" -> "md";
                    case "json" -> "json";
                    default -> "bin";
                };
        MediaType mediaType =
                switch (fmt) {
                    case "pdf" -> MediaType.APPLICATION_PDF;
                    case "html" -> MediaType.TEXT_HTML;
                    case "md", "markdown" -> MediaType.parseMediaType("text/markdown");
                    case "json" -> MediaType.APPLICATION_JSON;
                    default -> MediaType.APPLICATION_OCTET_STREAM;
                };
        return ResponseEntity.ok()
                .header(
                        HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"spotlight-" + jobId + "." + extension + "\"")
                .contentType(mediaType)
                .body(body);
    }
}
