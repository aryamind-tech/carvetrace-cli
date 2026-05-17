/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.annexiv;

import com.carvetrace.cli.spi.CarveSubcommand;

/** ServiceLoader entry point for {@code carvetrace ai-act-report}. */
public final class AnnexIvReportSubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new AnnexIvReportCommand();
    }
}
