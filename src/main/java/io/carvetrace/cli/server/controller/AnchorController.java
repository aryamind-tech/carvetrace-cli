/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.controller;

import io.carvetrace.cli.server.dto.AnchorDto;
import io.carvetrace.cli.server.dto.AnchorJobDto;
import io.carvetrace.cli.server.service.AnchorQueryService;
import java.io.IOException;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/anchors")
public class AnchorController {

    private final AnchorQueryService service;

    public AnchorController(AnchorQueryService service) {
        this.service = service;
    }

    @GetMapping
    public List<AnchorDto> list() throws IOException {
        return service.list();
    }

    @GetMapping("/latest")
    public AnchorDto latest() throws IOException {
        return service.latest();
    }

    @PostMapping("/manual")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public AnchorJobDto triggerManual() {
        // v0.2.2: manual anchoring requires the TSA scheduler bean to be wired
        // alongside the producer keypair. Returns a placeholder job so the UI
        // can show the architecturally-correct flow; v0.2.3 wires the scheduler.
        return new AnchorJobDto(
                UUID.randomUUID().toString(),
                "DEFERRED",
                "v0.2.2: manual TSA anchoring via the web UI requires the TSA scheduler "
                        + "to be bound at server startup; configure it through the Spring "
                        + "Boot starter and re-run. Scheduled for v0.2.3.",
                null);
    }
}
