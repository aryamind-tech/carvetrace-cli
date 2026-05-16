/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

public record ChainStatusDto(
        String producerId,
        int shardId,
        String currentHead,
        long currentSeq,
        long lastEventHlc,
        String keyFingerprint,
        long chainSizeBytes) {}
