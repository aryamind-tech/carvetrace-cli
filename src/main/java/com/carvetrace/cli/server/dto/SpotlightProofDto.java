/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

public record SpotlightProofDto(
        String jobId,
        String status,
        String eventHash,
        String txId,
        String format,
        Long sizeBytes,
        String downloadUrl,
        String message) {}
