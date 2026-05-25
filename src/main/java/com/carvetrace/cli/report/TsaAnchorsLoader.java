/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

/**
 * Filesystem reader for RFC 3161 TSA anchor blobs (one {@code .tsaa} file per anchor, each a
 * serialized {@link TsaAnchor} proto). Returns anchors in HLC-ascending order. Used by report
 * builders that embed external-time anchors in their {@code CanonicalReport} output (tamper report,
 * AI decision audit, reconcile-historical pre Phase B, and report command).
 *
 * <p>Lifted out of the legacy {@code CanonicalReportFromReconcileAdapter} class in the reconcile
 * package — the method was reconcile-named for historical reasons but had zero reconcile coupling.
 * The reconcile-specific {@code adapt(...)} method stays with reconcile and is removed when the
 * feature is decommissioned.
 */
public final class TsaAnchorsLoader {

    private TsaAnchorsLoader() {}

    /**
     * Read every {@code .tsaa} file in {@code dir} and parse as {@link TsaAnchor} protos. Malformed
     * files are skipped silently. Returns an empty list when {@code dir} is missing, not a
     * directory, or unreadable. Result is sorted by {@code anchorTimeHlc} ascending.
     */
    public static List<TsaAnchor> loadAnchorsFromDir(Path dir) {
        List<TsaAnchor> out = new ArrayList<>();
        if (!Files.isDirectory(dir)) return out;
        try (Stream<Path> walk = Files.list(dir)) {
            for (Path p : walk.filter(p -> p.getFileName().toString().endsWith(".tsaa")).toList()) {
                try {
                    out.add(TsaAnchor.parseFrom(Files.readAllBytes(p)));
                } catch (Exception ignored) {
                    // skip malformed file
                }
            }
        } catch (IOException ignored) {
            // directory unreadable — return whatever we collected so far
        }
        out.sort((a, b) -> Long.compare(a.getAnchorTimeHlc(), b.getAnchorTimeHlc()));
        return out;
    }
}
