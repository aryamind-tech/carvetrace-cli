/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of Onde commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file). Commercial license terms apply.
 *
 * Unauthorized copying, distribution, modification, or use of this
 * file, via any medium, is strictly prohibited.
 */
package io.carvetrace.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.io.StringWriter;
import org.junit.jupiter.api.Test;
import picocli.CommandLine;

class OndeCliTest {

    @Test
    void versionFlagPrintsExpectedString() {
        StringWriter out = new StringWriter();
        CommandLine cmd = CarveTraceCli.buildCommandLine();
        cmd.setOut(new PrintWriter(out));
        int exit = cmd.execute("--version");
        assertEquals(0, exit);
        assertTrue(
                out.toString().contains("onde-cli v0.1.0 — no commands implemented yet"),
                "actual output: " + out);
    }

    @Test
    void helpFlagShowsUsage() {
        StringWriter out = new StringWriter();
        CommandLine cmd = CarveTraceCli.buildCommandLine();
        cmd.setOut(new PrintWriter(out));
        int exit = cmd.execute("--help");
        assertEquals(0, exit);
        String text = out.toString();
        assertTrue(text.contains("Usage:"), "actual output: " + text);
        assertTrue(text.contains("onde"), "actual output: " + text);
    }
}
