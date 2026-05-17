/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.tamper;

import com.carvetrace.cli.spi.CarveSubcommand;

/** ServiceLoader entry point for {@code carvetrace tamper-report}. */
public final class TamperReportSubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new TamperReportCommand();
    }
}
