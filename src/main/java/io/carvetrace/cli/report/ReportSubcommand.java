/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.report;

import io.carvetrace.cli.spi.CarveSubcommand;

/**
 * ServiceLoader entry point for the {@code carvetrace report} subcommand. Registered in {@code
 * META-INF/services/io.carvetrace.cli.spi.CarveSubcommand}.
 */
public final class ReportSubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new ReportCommand();
    }
}
