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
        String status) {}
