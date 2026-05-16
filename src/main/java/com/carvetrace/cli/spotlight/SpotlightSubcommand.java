/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.spotlight;

import com.carvetrace.cli.spi.CarveSubcommand;

/** ServiceLoader entry for {@code carvetrace prove-event}. */
public final class SpotlightSubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new SpotlightCommand();
    }
}
