/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.controller;

import io.carvetrace.cli.server.dto.ReconcileJobDto;
import io.carvetrace.cli.server.dto.ReconcileRequestDto;
import io.carvetrace.cli.server.dto.ReconcileResultDto;
import io.carvetrace.cli.server.error.NotFoundException;
import io.carvetrace.cli.server.service.ReconcileJobService;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/reconcile")
public class ReconcileController {

    private final ReconcileJobService service;

    public ReconcileController(ReconcileJobService service) {
        this.service = service;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.ACCEPTED)
    public ReconcileJobDto submit(@Valid @RequestBody ReconcileRequestDto request) {
        return service.submit(request);
    }

    @GetMapping("/{jobId}")
    public ReconcileJobDto get(@PathVariable String jobId) {
        return service.get(jobId);
    }

    @GetMapping("/{jobId}/result")
    public ReconcileResultDto result(@PathVariable String jobId) {
        ReconcileJobDto job = service.get(jobId);
        if (!"COMPLETED".equals(job.status()) || job.result() == null) {
            throw new NotFoundException(
                    "reconcile job " + jobId + " has status " + job.status()
                            + " (no result yet)");
        }
        return job.result();
    }

    @GetMapping("/history")
    public List<ReconcileJobDto> history() {
        return service.history();
    }
}
