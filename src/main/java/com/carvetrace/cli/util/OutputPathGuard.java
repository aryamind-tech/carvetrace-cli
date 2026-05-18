/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.util;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * SEC-005 remediation : canonical-path validation for operator-supplied {@code --output} args.
 *
 * <p>Refuses writes outside a whitelisted set of base directories. The whitelist is
 * operator-configured via {@code CARVETRACE_OUTPUT_DIRS} env var (colon-separated absolute paths) ;
 * when unset, defaults to {@code /tmp}, {@code /var/lib/carvetrace}, and the current working
 * directory.
 *
 * <p>Operators who deliberately want to write elsewhere set the env var. Operators in containerised
 * environments without writable {@code /var/lib/carvetrace} can scope the whitelist to their
 * mounted volume.
 */
public final class OutputPathGuard {

    private OutputPathGuard() {}

    /**
     * Verify that {@code candidate} resolves (canonically) to a path inside one of the whitelisted
     * base directories.
     *
     * @throws IOException when the path resolves outside the whitelist (caller should print and
     *     return exit 3).
     */
    public static void requireInsideWhitelist(Path candidate) throws IOException {
        List<Path> whitelist = whitelist();
        Path real;
        try {
            // toAbsolutePath() handles paths that don't yet exist (we're about to write the file).
            // Walk back up to the nearest existing ancestor and canonicalise that.
            Path probe = candidate.toAbsolutePath().normalize();
            Path existing = probe;
            while (existing != null && !Files.exists(existing)) {
                existing = existing.getParent();
            }
            if (existing == null) {
                throw new IOException("could not resolve " + candidate + " — no existing ancestor");
            }
            real = existing.toRealPath().resolve(existing.relativize(probe));
        } catch (IOException e) {
            throw new IOException("could not canonicalise output path " + candidate, e);
        }
        for (Path base : whitelist) {
            if (real.startsWith(base)) {
                return;
            }
        }
        throw new IOException(
                "refusing to write to "
                        + real
                        + " — outside CARVETRACE_OUTPUT_DIRS whitelist "
                        + whitelist
                        + ". Set CARVETRACE_OUTPUT_DIRS=/path1:/path2 to override.");
    }

    static List<Path> whitelist() {
        String env = System.getenv("CARVETRACE_OUTPUT_DIRS");
        if (env != null && !env.isBlank()) {
            return java.util.Arrays.stream(env.split(":"))
                    .filter(s -> !s.isBlank())
                    .map(s -> Path.of(s).toAbsolutePath().normalize())
                    .toList();
        }
        return List.of(
                Path.of("/tmp").toAbsolutePath().normalize(),
                Path.of("/var/lib/carvetrace").toAbsolutePath().normalize(),
                Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize());
    }
}
