/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.verify;

import com.carvetrace.cli.spi.CarveSubcommand;

/**
 * ServiceLoader entry point for the {@code verify-bundle} subcommand (CARVETRACE.V04.BUNDLE_EXPORT
 * Phase 4a). Registered in {@code META-INF/services/com.carvetrace.cli.spi.CarveSubcommand}.
 */
public final class VerifyBundleSubcommand implements CarveSubcommand {

    @Override
    public Object command() {
        return new VerifyBundleCommand();
    }
}
