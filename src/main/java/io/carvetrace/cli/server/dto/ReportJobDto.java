/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.dto;

public record ReportJobDto(
        String jobId,
        String status,           // QUEUED, RUNNING, COMPLETED, FAILED
        String format,
        Long sizeBytes,
        String downloadUrl,
        long submittedAtEpochMs,
        Long completedAtEpochMs,
        String message) {}
