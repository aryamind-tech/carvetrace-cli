/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli.spi;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.ServiceLoader;
import org.junit.jupiter.api.Test;

class CarveSubcommandTest {

    @Test
    void service_loader_discovers_subcommands() {
        // ServiceLoader should find the META-INF-registered subcommands
        ServiceLoader<CarveSubcommand> loader = ServiceLoader.load(CarveSubcommand.class);
        List<CarveSubcommand> subs = loader.stream().map(ServiceLoader.Provider::get).toList();
        assertFalse(subs.isEmpty(), "at least one subcommand should be registered");
        // Every registered subcommand must return a non-null command object
        for (CarveSubcommand sub : subs) {
            assertNotNull(
                    sub.command(),
                    "subcommand " + sub.getClass().getName() + " returns null command");
        }
    }

    @Test
    void retention_subcommand_present() {
        ServiceLoader<CarveSubcommand> loader = ServiceLoader.load(CarveSubcommand.class);
        boolean found = loader.stream().anyMatch(p -> p.type().getName().contains("Retention"));
        assertTrue(found, "RetentionSubcommand should be registered");
    }
}
