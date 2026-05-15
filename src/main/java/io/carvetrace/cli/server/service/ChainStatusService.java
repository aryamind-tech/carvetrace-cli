/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.service;

import io.carvetrace.cli.server.config.CarveTraceProperties;
import io.carvetrace.cli.server.dto.ChainStatsDto;
import io.carvetrace.cli.server.dto.ChainStatusDto;
import java.io.IOException;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * Reads chain head + stats. Composes {@link EventQueryService} (the
 * single point that knows how to open the read-only envelope log) and
 * {@link ProducerKeyService} (for the producer fingerprint loaded at
 * startup).
 */
@Service
public class ChainStatusService {

    private final EventQueryService events;
    private final ProducerKeyService keyService;
    private final CarveTraceProperties props;

    public ChainStatusService(EventQueryService events, ProducerKeyService keyService,
                              CarveTraceProperties props) {
        this.events = events;
        this.keyService = keyService;
        this.props = props;
    }

    public ChainStatusDto status() throws IOException {
        Map<String, Object> head = events.chainHead();
        long count = (long) head.getOrDefault("count", 0L);
        long lastHlc = (long) head.getOrDefault("lastHlc", -1L);
        String lastHash = (String) head.getOrDefault("lastHash", "");
        return new ChainStatusDto(
                props.getProducerId(),
                props.getShardId(),
                lastHash,
                count - 1,
                lastHlc,
                keyService.fingerprintHex(),
                events.sizeBytes());
    }

    public ChainStatsDto stats() throws IOException {
        Map<String, Object> head = events.chainHead();
        long count = (long) head.getOrDefault("count", 0L);
        long firstHlc = (long) head.getOrDefault("firstHlc", -1L);
        long lastHlc = (long) head.getOrDefault("lastHlc", -1L);
        Map<String, Long> byType = events.eventsByType();
        return new ChainStatsDto(
                count,
                byType,
                firstHlc < 0 ? null : firstHlc,
                lastHlc < 0 ? null : lastHlc);
    }
}
