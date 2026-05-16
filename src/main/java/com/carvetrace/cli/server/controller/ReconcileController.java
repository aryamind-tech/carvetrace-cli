/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.auth.AuthContext;
import com.carvetrace.cli.server.dto.ReconcileJobDto;
import com.carvetrace.cli.server.dto.ReconcileRequestDto;
import com.carvetrace.cli.server.service.ReconcileJobService;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Reconcile job submit + status + history. The v0.2.2 {@code GET /{jobId}/result} sibling was
 * removed during FIX Phase 6 — {@link ReconcileJobDto#result()} is already inlined in the {@code
 * /{jobId}} response once the job completes, so the separate endpoint was unused dead weight.
 */
@RestController
@RequestMapping("/api/v1/reconcile")
public class ReconcileController {

    private final ReconcileJobService service;
    private final AuditLogger audit;

    public ReconcileController(ReconcileJobService service, AuditLogger audit) {
        this.service = service;
        this.audit = audit;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.ACCEPTED)
    @PreAuthorize("hasRole('OPERATOR')")
    public ReconcileJobDto submit(@Valid @RequestBody ReconcileRequestDto request) {
        try {
            ReconcileJobDto job = service.submit(request);
            audit.logOperation(
                    AuthContext.currentUser(),
                    AuthContext.currentRole(),
                    "RECONCILE_SUBMITTED",
                    job.jobId(),
                    "SUCCESS");
            return job;
        } catch (RuntimeException e) {
            audit.logOperation(
                    AuthContext.currentUser(),
                    AuthContext.currentRole(),
                    "RECONCILE_SUBMITTED",
                    "request",
                    "FAILED:" + e.getMessage());
            throw e;
        }
    }

    @GetMapping("/{jobId}")
    @PreAuthorize("hasRole('VIEWER')")
    public ReconcileJobDto get(@PathVariable String jobId) {
        return service.get(jobId);
    }

    @GetMapping("/history")
    @PreAuthorize("hasRole('VIEWER')")
    public List<ReconcileJobDto> history() {
        return service.history();
    }
}
