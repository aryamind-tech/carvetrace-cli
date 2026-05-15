/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.controller;

import io.carvetrace.cli.server.dto.ChainStatsDto;
import io.carvetrace.cli.server.dto.ChainStatusDto;
import io.carvetrace.cli.server.service.ChainStatusService;
import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/chain")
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
