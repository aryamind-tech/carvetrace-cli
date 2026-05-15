/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.dto;

public record ReconcileJobDto(
        String jobId,
        String status,           // QUEUED, RUNNING, COMPLETED, FAILED
        String message,
        long submittedAtEpochMs,
        Long startedAtEpochMs,
        Long completedAtEpochMs,
        Integer progressPercent,
        ReconcileResultDto result) {}
