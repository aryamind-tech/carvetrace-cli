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
 * Reads the chain head + stats. Wraps {@link EventQueryService} because that's the
 * single point that already knows how to open the RocksDB reader.
 */
@Service
public class ChainStatusService {

    private final EventQueryService eventQueryService;
    private final CarveTraceProperties props;

    public ChainStatusService(EventQueryService eventQueryService, CarveTraceProperties props) {
        this.eventQueryService = eventQueryService;
        this.props = props;
    }

    public ChainStatusDto status() throws IOException {
        Map<String, Object> head = eventQueryService.chainHead();
        long count = (long) head.getOrDefault("count", 0L);
        long lastHlc = (long) head.getOrDefault("lastHlc", -1L);
        String lastHash = (String) head.getOrDefault("lastHash", "");
        return new ChainStatusDto(
                props.getProducerId(),
                props.getShardId(),
                lastHash,
                count - 1,
                lastHlc,
                "", // key fingerprint exposed in v0.3 (requires loading the producer key)
                eventQueryService.sizeBytes());
    }

    public ChainStatsDto stats() throws IOException {
        Map<String, Object> head = eventQueryService.chainHead();
        long count = (long) head.getOrDefault("count", 0L);
        long lastHlc = (long) head.getOrDefault("lastHlc", -1L);
        Map<String, Long> byType = eventQueryService.eventsByType();
        return new ChainStatsDto(count, byType, count > 0 ? null : null, lastHlc < 0 ? null : lastHlc);
    }
}
