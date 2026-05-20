/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.article12;

import com.carvetrace.cli.spi.CarveSubcommand;

/**
 * ServiceLoader entry point for the {@code carvetrace coverage-report} subcommand (RICH_REPORTS
 * Phase 5). Registered in {@code META-INF/services/com.carvetrace.cli.spi.CarveSubcommand}.
 */
public final class AiEvidenceCoverageReportSubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new AiEvidenceCoverageReportCommand();
    }
}
