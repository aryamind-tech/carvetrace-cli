/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.auth.AuthContext;
import com.carvetrace.cli.server.dto.ReportJobDto;
import com.carvetrace.cli.server.dto.ReportRequestDto;
import com.carvetrace.cli.server.service.ReportJobService;
import jakarta.validation.Valid;
import java.util.List;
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
@RequestMapping("/api/v1/reports")
public class ReportController {

    private final ReportJobService service;
    private final AuditLogger audit;

    public ReportController(ReportJobService service, AuditLogger audit) {
        this.service = service;
        this.audit = audit;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.ACCEPTED)
    @PreAuthorize("hasRole('OPERATOR')")
    public ReportJobDto submit(@Valid @RequestBody ReportRequestDto request) {
        try {
            ReportJobDto job = service.submit(request);
            audit.logOperation(
                    AuthContext.currentUser(),
                    AuthContext.currentRole(),
                    "REPORT_SUBMITTED",
                    job.jobId(),
                    "SUCCESS");
            return job;
        } catch (RuntimeException e) {
            audit.logOperation(
                    AuthContext.currentUser(),
                    AuthContext.currentRole(),
                    "REPORT_SUBMITTED",
                    "request",
                    "FAILED:" + e.getMessage());
            throw e;
        }
    }

    @GetMapping("/{jobId}")
    @PreAuthorize("hasRole('VIEWER')")
    public ReportJobDto get(@PathVariable String jobId) {
        return service.get(jobId);
    }

    @GetMapping("/history")
    @PreAuthorize("hasRole('VIEWER')")
    public List<ReportJobDto> history(
            @org.springframework.web.bind.annotation.RequestParam(required = false) String type,
            @org.springframework.web.bind.annotation.RequestParam(
                            name = "from_hlc",
                            defaultValue = "0")
                    long fromHlc,
            @org.springframework.web.bind.annotation.RequestParam(
                            name = "to_hlc",
                            defaultValue = "0")
                    long toHlc,
            @org.springframework.web.bind.annotation.RequestParam(
                            name = "generated_by",
                            required = false)
                    String generatedBy) {
        return service.history(type, fromHlc, toHlc, generatedBy);
    }

    @GetMapping("/{jobId}/download")
    @PreAuthorize("hasRole('VIEWER')")
    public ResponseEntity<byte[]> download(@PathVariable String jobId) {
        byte[] body = service.download(jobId);
        ReportJobDto job = service.get(jobId);
        String filename = "carvetrace-report-" + jobId + "." + job.format();
        return ResponseEntity.ok()
                .header(
                        HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + filename + "\"")
                .contentType(mediaTypeFor(job.format()))
                .body(body);
    }

    private static MediaType mediaTypeFor(String format) {
        return switch (format == null ? "json" : format.toLowerCase()) {
            case "pdf" -> MediaType.APPLICATION_PDF;
            case "html" -> MediaType.TEXT_HTML;
            case "md", "markdown" -> MediaType.parseMediaType("text/markdown");
            default -> MediaType.APPLICATION_JSON;
        };
    }
}
