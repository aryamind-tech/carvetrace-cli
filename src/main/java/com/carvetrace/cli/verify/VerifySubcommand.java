/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.verify;

import com.carvetrace.cli.spi.CarveSubcommand;

/** ServiceLoader entry for {@code carvetrace verify}. */
public final class VerifySubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new VerifyCommand();
    }
}
