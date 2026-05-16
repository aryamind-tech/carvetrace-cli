/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.Map;

public record ChainStatsDto(
        long totalEvents,
        Map<String, Long> eventsByType,
        Long oldestEventHlc,
        Long newestEventHlc) {}
