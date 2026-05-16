/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.verify;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Convention-driven public key auto-discovery for the v0.1.2 unified verifier (Issue 12.7 fix).
 * Tries — in order :
 *
 * <ol>
 *   <li>Explicit {@code --public-key <path>} (handled by the caller before this helper)
 *   <li>{@code <reportFile-dir>/producer-pubkey.pem}
 *   <li>{@code <reportFile-dir>/producer-key.pem}
 *   <li>{@code <reportFile-dir>/../keys/producer-key.pem}
 *   <li>{@code <reportFile-dir>/../keys/producer-pubkey.pem}
 *   <li>{@code ${HOME}/carvetrace-sample/keys/producer-key.pem} (sample-app convention)
 * </ol>
 *
 * <p>If none of those exist, returns a {@link Result} with {@code found=false} and the full list of
 * locations tried — the verifier surfaces it as a clear error message.
 */
public final class PublicKeyDiscovery {

    public record Result(boolean found, Path path, List<Path> triedLocations) {}

    private PublicKeyDiscovery() {}

    public static Result discover(Path reportFile) {
        Path dir = reportFile == null ? null : reportFile.toAbsolutePath().getParent();
        List<Path> tried = new ArrayList<>();
        if (dir != null) {
            tried.add(dir.resolve("producer-pubkey.pem"));
            tried.add(dir.resolve("producer-key.pem"));
            Path parent = dir.getParent();
            if (parent != null) {
                tried.add(parent.resolve("keys").resolve("producer-key.pem"));
                tried.add(parent.resolve("keys").resolve("producer-pubkey.pem"));
            }
        }
        String home = System.getProperty("user.home");
        if (home != null) {
            tried.add(Path.of(home, "carvetrace-sample", "keys", "producer-key.pem"));
        }
        for (Path p : tried) {
            if (Files.isRegularFile(p)) {
                return new Result(true, p, tried);
            }
        }
        return new Result(false, null, tried);
    }
}
