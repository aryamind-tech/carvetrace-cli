/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.dto.AnchorDto;
import com.carvetrace.cli.server.service.AnchorQueryService;
import java.io.IOException;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Read-only access to anchor records persisted in (or on top of) the chain. ANCHOR_SIMPLIFICATION
 * removed the {@code POST /api/v1/anchors/manual} trigger : initial Bitcoin anchoring is now the
 * sole responsibility of the hourly OTS scheduler, and RFC 3161 timestamps are obtained on every
 * {@code carvetrace report} invocation. The UI shows historical anchors via these GET endpoints.
 */
@RestController
@RequestMapping("/api/v1/anchors")
public class AnchorController {

    private final AnchorQueryService query;

    public AnchorController(AnchorQueryService query) {
        this.query = query;
    }

    @GetMapping
    @PreAuthorize("hasRole('VIEWER')")
    public List<AnchorDto> list() throws IOException {
        return query.list();
    }

    @GetMapping("/latest")
    @PreAuthorize("hasRole('VIEWER')")
    public AnchorDto latest() throws IOException {
        return query.latest();
    }
}
