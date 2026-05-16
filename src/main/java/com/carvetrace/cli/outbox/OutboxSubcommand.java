/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli.outbox;

import com.carvetrace.cli.spi.CarveSubcommand;

/** ServiceLoader entry for {@code carvetrace outbox} (v0.2.11). */
public final class OutboxSubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new OutboxCommand();
    }
}
