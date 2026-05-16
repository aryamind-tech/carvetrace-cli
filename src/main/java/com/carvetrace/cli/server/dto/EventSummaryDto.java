/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

/** Lightweight event view for list endpoints. */
public record EventSummaryDto(
        String hash,
        String parentHash,
        long seq,
        long hlc,
        String eventType,
        String schemaHash,
        String payloadPreview) {}
