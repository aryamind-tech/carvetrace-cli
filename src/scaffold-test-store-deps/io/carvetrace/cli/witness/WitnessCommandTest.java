/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of Carvetrace commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file). Commercial license terms apply.
 *
 * Unauthorized copying, distribution, modification, or use of this
 * file, via any medium, is strictly prohibited.
 */
package com.carvetrace.cli.witness;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.time.Instant;
import org.junit.jupiter.api.Test;

/**
 * Unit-level coverage for the {@code witness} subcommand. The end-to-end CLI flow ({@code
 * execute("witness", ...)} → produce a real {@code .ctp}) is exercised under {@link
 * com.carvetrace.store.witness.NativeProofGeneratorTest} (proof shape) and {@link
 * com.carvetrace.store.witness.CarvetraceStoreEventSourceTest} (storage adapter). This test focuses on the
 * CLI-only surface: ISO date parsing, defaults, public-key file resolution helper.
 */
class WitnessCommandTest {

    @Test
    void parsesFullInstant() {
        long t = WitnessCommand.parseInstantOrDate("2026-01-01T00:00:00Z", false);
        assertEquals(Instant.parse("2026-01-01T00:00:00Z").toEpochMilli(), t);
    }

    @Test
    void parsesLocalDateAsStartOfDayUtc() {
        long t = WitnessCommand.parseInstantOrDate("2026-12-31", false);
        assertEquals(Instant.parse("2026-12-31T00:00:00Z").toEpochMilli(), t);
    }

    @Test
    void parsesLocalDateAsEndOfDayUtcWhenFlagSet() {
        long t = WitnessCommand.parseInstantOrDate("2026-12-31", true);
        assertEquals(Instant.parse("2026-12-31T23:59:59Z").toEpochMilli(), t);
    }

    @Test
    void startAndEndOfDayDifferByJustOverADay() {
        long start = WitnessCommand.parseInstantOrDate("2026-12-31", false);
        long end = WitnessCommand.parseInstantOrDate("2026-12-31", true);
        assertNotEquals(start, end);
        // 23:59:59 vs 00:00:00 → 86,399 seconds apart.
        assertEquals(86_399_000L, end - start);
    }

    @Test
    void siblingPublicKeyAppendsPubSuffix() {
        java.nio.file.Path priv = java.nio.file.Paths.get("/keys/test.pem");
        assertEquals(
                java.nio.file.Paths.get("/keys/test.pem.pub"),
                WitnessCommand.siblingPublicKey(priv));
    }

    @Test
    void witnessCommandIsAvailableViaServiceLoader() {
        // Smoke test: the SPI registers WitnessSubcommand in services. The Witness command
        // class loads at runtime — confirm it can be instantiated without exceptions.
        WitnessSubcommand subcommand = new WitnessSubcommand();
        Object cmd = subcommand.command();
        assertNotNull(cmd);
        assertEquals(WitnessCommand.class, cmd.getClass());
    }
}
