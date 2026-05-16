/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.auth.AuthContext;
import com.carvetrace.cli.server.dto.IntegrityResultDto;
import com.carvetrace.cli.server.service.IntegrityService;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * v0.2.4 chain-integrity REST surface.
 *
 * <ul>
 *   <li>{@code GET  /api/v1/integrity/status} — VIEWER. Returns the cached last result.
 *   <li>{@code POST /api/v1/integrity/check}  — OPERATOR. Triggers an immediate synchronous check
 *       and returns the fresh result.
 * </ul>
 */
@RestController
@RequestMapping("/api/v1/integrity")
public class IntegrityController {

    private final IntegrityService service;
    private final AuditLogger audit;

    public IntegrityController(IntegrityService service, AuditLogger audit) {
        this.service = service;
        this.audit = audit;
    }

    @GetMapping("/status")
    @PreAuthorize("hasRole('VIEWER')")
    public IntegrityResultDto status() {
        return service.last();
    }

    @PostMapping("/check")
    @PreAuthorize("hasRole('OPERATOR')")
    public IntegrityResultDto check() {
        String id = UUID.randomUUID().toString();
        String user = AuthContext.currentUser();
        var role = AuthContext.currentRole();
        IntegrityResultDto r = service.runCheck();
        audit.logOperation(user, role, "INTEGRITY_CHECK", id, r.status());
        return r;
    }
}
