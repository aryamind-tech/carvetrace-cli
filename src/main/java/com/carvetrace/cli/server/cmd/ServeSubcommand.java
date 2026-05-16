/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.cmd;

import com.carvetrace.cli.spi.CarveSubcommand;

/** ServiceLoader entry for {@code carvetrace serve}. */
public final class ServeSubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new ServeCommand();
    }
}
