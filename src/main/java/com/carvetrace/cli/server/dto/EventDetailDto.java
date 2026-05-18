/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.List;

/** Full event envelope for detail endpoints. */
public record EventDetailDto(
        String hash,
        String parentHash,
        long seq,
        long hlc,
        String eventType,
        String schemaHash,
        String producerKeyFingerprint,
        String signature,
        String payloadHex,
        String payloadPreview,
        List<String> intendedAfter,
        // CARVETRACE.UI.PROD_GRADE_ESSENTIAL F1 — crypto-visible fields
        String nextHash,
        Long preAnchorHlc,
        String preAnchorUtc,
        Long postAnchorHlc,
        String postAnchorUtc,
        Boolean signatureValid,
        Boolean chainPositionValid) {}
