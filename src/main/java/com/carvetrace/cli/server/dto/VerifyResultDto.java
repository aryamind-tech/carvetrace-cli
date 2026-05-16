/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

import java.util.List;
import java.util.Map;

public record VerifyResultDto(
        String filename,
        String fileSha256,
        String format,
        String result,
        Map<String, String> checks,
        FailureDto failure,
        Map<String, Object> subject,
        List<String> warnings) {

    public record FailureDto(String check, String reason, String attribution) {}
}
