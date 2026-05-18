/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

public record AnchorDto(
        long anchorTimeHlc,
        String chainHeadAtAnchor,
        String tsaProvider,
        long ageSeconds,
        String status,
        // v0.3 CARVETRACE.OTS.COMPLETE_ROUNDTRIP — populated only for OpenTimestamps
        // anchors whose partial proof has been upgraded into a Bitcoin block. Zero /
        // empty for RFC 3161 anchors and for OTS anchors still in PENDING state.
        long btcBlockHeight,
        String btcBlockHash,
        long btcBlockTimeUnix,
        String otsUpgradeStatus) {}
