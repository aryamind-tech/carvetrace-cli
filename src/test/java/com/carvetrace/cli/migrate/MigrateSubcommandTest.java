/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli.migrate;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import org.junit.jupiter.api.Test;

class MigrateSubcommandTest {

    @Test
    void command_factory_returns_non_null() {
        MigrateSubcommand sub = new MigrateSubcommand();
        Object cmd = sub.command();
        assertNotNull(cmd);
        assertInstanceOf(MigrateCommand.class, cmd);
    }
}
