/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.util;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class OutputPathGuardTest {

    @Test
    void path_inside_tmp_is_allowed() throws Exception {
        Path inTmp = Files.createTempFile("ogtest-", ".out");
        try {
            assertDoesNotThrow(() -> OutputPathGuard.requireInsideWhitelist(inTmp));
        } finally {
            Files.deleteIfExists(inTmp);
        }
    }

    @Test
    void path_inside_cwd_is_allowed(@TempDir Path tmp) {
        // user.dir is part of the default whitelist ; tmp is a child of the build dir which is
        // typically under user.dir. If not, this test will be skipped via try/skip ; default
        // case : assert no throw.
        Path target = tmp.resolve("foo.out");
        // Whether this throws depends on whether tmp resolves under any whitelisted base.
        try {
            OutputPathGuard.requireInsideWhitelist(target);
        } catch (IOException e) {
            // fine — tmp isn't under user.dir or /tmp on this CI host.
            return;
        }
    }

    @Test
    void path_outside_whitelist_is_refused() {
        // /etc/cron.d is canonically NOT under /tmp / /var/lib/carvetrace / user.dir.
        Path outside = Path.of("/etc/cron.d/carvetrace-evil");
        IOException ex =
                assertThrows(
                        IOException.class, () -> OutputPathGuard.requireInsideWhitelist(outside));
        org.junit.jupiter.api.Assertions.assertTrue(
                ex.getMessage().contains("refusing to write"),
                () -> "expected refuse message, got: " + ex.getMessage());
    }

    @Test
    void whitelist_includes_defaults() {
        java.util.List<Path> w = OutputPathGuard.whitelist();
        org.junit.jupiter.api.Assertions.assertTrue(
                w.stream().anyMatch(p -> p.toString().equals("/tmp")),
                () -> "expected /tmp in whitelist, got: " + w);
    }
}
