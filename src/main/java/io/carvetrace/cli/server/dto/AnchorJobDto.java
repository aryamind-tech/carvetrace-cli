/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.dto;

public record AnchorJobDto(
        String jobId,
        String status,
        String message,
        AnchorDto result) {}
