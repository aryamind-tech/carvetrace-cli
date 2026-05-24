/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli.index;

import com.carvetrace.cli.spi.CarveSubcommand;

/** ServiceLoader entry for {@code carvetrace index} (Phase D backlog item — offline rebuild). */
public final class IndexSubcommand implements CarveSubcommand {
    @Override
    public Object command() {
        return new IndexCommand();
    }
}
