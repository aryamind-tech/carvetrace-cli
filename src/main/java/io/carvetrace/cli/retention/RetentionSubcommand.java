/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package io.carvetrace.cli.retention;

import io.carvetrace.cli.spi.CarveSubcommand;

/**
 * ServiceLoader entry point for the {@code carvetrace retention} subcommand
 * (REPACKAGING.FULL Step 25). Registered in
 * {@code META-INF/services/io.carvetrace.cli.spi.CarveSubcommand}.
 */
public final class RetentionSubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new RetentionCommand();
    }
}
