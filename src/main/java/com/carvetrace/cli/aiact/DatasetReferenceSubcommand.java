/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.cli.spi.CarveSubcommand;

/** ServiceLoader entry point for {@code carvetrace dataset-reference}. */
public final class DatasetReferenceSubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new DatasetReferenceCommand();
    }
}
