/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.dto.EventDetailDto;
import com.carvetrace.cli.server.dto.EventSummaryDto;
import com.carvetrace.cli.server.dto.PageResultDto;
import com.carvetrace.cli.server.service.EventQueryService;
import java.io.IOException;
import java.util.Optional;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/events")
@PreAuthorize("hasRole('VIEWER')")
public class EventsController {

    private final EventQueryService service;

    public EventsController(EventQueryService service) {
        this.service = service;
    }

    @GetMapping
    public PageResultDto<EventSummaryDto> list(
            @RequestParam Optional<String> cursor,
            @RequestParam(defaultValue = "50") int limit,
            @RequestParam Optional<String> type,
            @RequestParam Optional<Long> from,
            @RequestParam Optional<Long> to)
            throws IOException {
        return service.page(cursor, Math.min(limit, 500), type, from, to);
    }

    @GetMapping("/by-field")
    public PageResultDto<EventSummaryDto> byField(
            @RequestParam String schema,
            @RequestParam String field,
            @RequestParam String value,
            @RequestParam Optional<String> cursor,
            @RequestParam(defaultValue = "50") int limit)
            throws IOException {
        byte[] schemaHash;
        try {
            schemaHash = java.util.HexFormat.of().parseHex(schema);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("schema must be a 64-char hex string");
        }
        if (schemaHash.length != 32) {
            throw new IllegalArgumentException("schema must decode to 32 bytes");
        }
        return service.findByField(schemaHash, field, value, cursor, Math.min(limit, 500));
    }

    @GetMapping("/{hash}")
    public EventDetailDto byHash(@PathVariable String hash) throws IOException {
        return service.byHash(hash);
    }

    @GetMapping("/by-tx/{txId}")
    public EventDetailDto byTxId(@PathVariable String txId) throws IOException {
        return service.byTxId(txId);
    }
}
