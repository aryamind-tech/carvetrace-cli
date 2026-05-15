/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.controller;

import io.carvetrace.cli.server.dto.ChainStatusDto;
import io.carvetrace.cli.server.service.ChainStatusService;
import java.io.IOException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Chain head endpoint. The v0.2.2 {@code /chain/stats} sibling was
 * removed during FIX Phase 6 — no frontend caller and the events-by-type
 * pie chart envisioned in the work order never landed; if a future page
 * needs it, {@link ChainStatusService#stats()} is still available
 * programmatically.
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
}
