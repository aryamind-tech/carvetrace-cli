/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile;

import com.carvetrace.cli.spi.CarveSubcommand;

/**
 * ServiceLoader entry point for the {@code carvetrace reconcile} subcommand. Registered in {@code
 * META-INF/services/com.carvetrace.cli.spi.CarveSubcommand}.
 */
public final class ReconcileSubcommand implements CarveSubcommand {

    @Override
    public Object command() {
        return new ReconcileCommand();
    }
}
