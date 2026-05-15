/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.persistence;

import io.carvetrace.protocol.report.proto.TsaAnchor;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * Stateless reader for the {@code dataDir/anchors/} directory used by
 * the producer's TSA scheduler to persist anchored proofs. Replaces the
 * v0.2.2 pattern of constructing a synthetic {@code TsaAnchorService}
 * with a {@code "noop"} provider just to call its {@code readAll()}
 * method — read-only enumeration doesn't need any client, supplier, or
 * scheduler.
 */
public final class TsaAnchorFileReader {

    private TsaAnchorFileReader() {}

    /** Enumerate every {@code anchor-*.tsaa} file in {@code anchorsDir},
     *  decode each, sort by anchor-time ascending. Malformed files are
     *  silently skipped (matching the producer-side TsaAnchorService
     *  behaviour). Returns an empty list if {@code anchorsDir} doesn't
     *  exist or contains no anchor files. */
    public static List<TsaAnchor> readAll(Path anchorsDir) throws IOException {
        if (!Files.isDirectory(anchorsDir)) return List.of();
        List<TsaAnchor> out = new ArrayList<>();
        try (Stream<Path> walk = Files.list(anchorsDir)) {
            for (Path p : walk.filter(p -> p.getFileName().toString().endsWith(".tsaa")).toList()) {
                try {
                    out.add(TsaAnchor.parseFrom(Files.readAllBytes(p)));
                } catch (Exception ignored) {
                    // Skip malformed entry; preserves the producer-side contract.
                }
            }
        }
        out.sort(Comparator.comparingLong(TsaAnchor::getAnchorTimeHlc));
        return out;
    }
}
