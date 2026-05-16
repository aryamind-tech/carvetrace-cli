/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.reconcile;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.carvetrace.cli.spi.CarveSubcommand;
import java.util.ServiceLoader;
import org.junit.jupiter.api.Test;

class ReconcileSubcommandRegistrationTest {

    @Test
    void service_loader_finds_reconcile_subcommand() {
        ServiceLoader<CarveSubcommand> loader = ServiceLoader.load(CarveSubcommand.class);
        boolean found =
                loader.stream()
                        .anyMatch(
                                p ->
                                        p.type()
                                                .getName()
                                                .equals(
                                                        "io.carvetrace.cli.reconcile.ReconcileSubcommand"));
        assertTrue(found, "ReconcileSubcommand should be registered in META-INF/services");
    }

    @Test
    void subcommand_returns_non_null_reconcile_command() {
        ReconcileSubcommand sub = new ReconcileSubcommand();
        Object cmd = sub.command();
        assertNotNull(cmd);
        assertInstanceOf(ReconcileCommand.class, cmd);
    }
}
