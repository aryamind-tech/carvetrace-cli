/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.controller;

import io.carvetrace.cli.server.dto.AnchorDto;
import io.carvetrace.cli.server.dto.AnchorJobDto;
import io.carvetrace.cli.server.service.AnchorQueryService;
import io.carvetrace.cli.server.service.ManualAnchorService;
import java.io.IOException;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/anchors")
public class AnchorController {

    private final AnchorQueryService query;
    private final ManualAnchorService manual;

    public AnchorController(AnchorQueryService query, ManualAnchorService manual) {
        this.query = query;
        this.manual = manual;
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

    @PostMapping("/manual")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @PreAuthorize("hasRole('ADMIN')")
    public AnchorJobDto triggerManual() {
        String id = UUID.randomUUID().toString();
        if (!manual.isAvailable()) {
            return new AnchorJobDto(id, "FAILED",
                    "Manual TSA anchoring requires at least one --tsa-provider name=url "
                            + "on the serve command.",
                    null);
        }
        try {
            AnchorDto result = manual.anchor();
            return new AnchorJobDto(id, "COMPLETED",
                    "Anchor written via " + result.tsaProvider(), result);
        } catch (Exception e) {
            return new AnchorJobDto(id, "FAILED",
                    "TSA anchor request failed: " + e.getMessage(), null);
        }
    }
}
