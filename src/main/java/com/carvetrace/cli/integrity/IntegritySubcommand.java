/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli.integrity;

import com.carvetrace.cli.spi.CarveSubcommand;

/** ServiceLoader entry for {@code carvetrace integrity} (CARVETRACE.SELFVERIFY.WIRE Phase 4). */
public final class IntegritySubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new IntegrityCommand();
    }
}
