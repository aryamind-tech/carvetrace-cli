/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli.anchor;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import org.junit.jupiter.api.Test;

class AnchorSubcommandTest {

    @Test
    void command_factory_returns_non_null() {
        AnchorSubcommand sub = new AnchorSubcommand();
        Object cmd = sub.command();
        assertNotNull(cmd);
        // The returned object should be a picocli @Command-annotated AnchorCommand
        assertInstanceOf(AnchorCommand.class, cmd);
    }
}
