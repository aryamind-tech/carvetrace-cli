/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.dto.ChainStatsDto;
import com.carvetrace.cli.server.dto.ChainStatusDto;
import com.carvetrace.cli.server.service.ChainStatusService;
import java.io.IOException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Chain head + chain-wide statistics. The {@code /chain/stats} sibling was previously removed in
 * FIX Phase 6 on the assumption that no frontend caller existed ; the AI Decisions hub was later
 * wired to {@code GET /chain/stats} for its obligation counts and event-type distribution, which
 * silently 500'd against the removed endpoint. Re-exposed here.
 */
@RestController
@RequestMapping("/api/v1/chain")
@PreAuthorize("hasRole('VIEWER')")
public class ChainController {

    private final ChainStatusService service;

    public ChainController(ChainStatusService service) {
        this.service = service;
    }

    @GetMapping("/status")
    public ChainStatusDto status() throws IOException {
        return service.status();
    }

    @GetMapping("/stats")
    public ChainStatsDto stats() throws IOException {
        return service.stats();
    }
}
