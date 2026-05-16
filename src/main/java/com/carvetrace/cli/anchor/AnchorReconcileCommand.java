/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 *
 * This file is part of CarveTrace commercial software.
 * Use is governed by the proprietary license at the repository root
 * (see LICENSE file).
 */
package com.carvetrace.cli.anchor;

import com.carvetrace.cli.server.persistence.EnvelopeLogReader;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.lifecycle.LifecycleSchemaHashes;
import com.carvetrace.protocol.lifecycle.proto.ExternalTimeAnchor;
import com.carvetrace.protocol.lifecycle.proto.LifecycleEvent;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.Callable;
import java.util.stream.Stream;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParentCommand;

/**
 * v0.2.11 follow-up (F5) — operator-side reconciliation between the producer's local chain and the
 * external anchor archive populated by {@code AnchorPublisher}s (typically a directory of {@code
 * FileAnchorPublisher} JSONL files, an exported S3 listing, or a syslog archive normalised to the
 * canonical JSON shape).
 *
 * <p>Closes the "DETECTED CONDITIONALLY" qualifier on RECON scenario 5 (chain rewrite under
 * compromised producer key) — the reconciliation is the operational discipline that converts the
 * cryptographic invariant into an active alarm.
 *
 * <p>Comparison rules :
 *
 * <ul>
 *   <li>For each {@code ExternalTimeAnchor} event in the local chain, look for a matching seq in
 *       the archive. {@code anchored_chain_hash} (hex) MUST match byte-for-byte.
 *   <li>An archived entry with no local counterpart at the same seq is an "archive-only" finding —
 *       possibly the producer was rolled back, or the archive carries entries from a different
 *       chain.
 *   <li>A local anchor with no archived counterpart is a "local-only" finding — possibly the
 *       publisher's dead-letter queue still holds the record, or the customer's destination was
 *       offline.
 *   <li>Same seq but different {@code anchored_chain_hash} is a "divergent" finding — the strongest
 *       signal of an offline rewrite.
 * </ul>
 *
 * <p>Exit codes :
 *
 * <ul>
 *   <li>{@code 0} — clean (every local anchor matches its archived counterpart).
 *   <li>{@code 1} — local-only or archive-only findings (missing entries, not necessarily
 *       tampered).
 *   <li>{@code 2} — at least one divergent finding (suspected scenario-5 rewrite).
 *   <li>{@code 3} — input or transport error.
 * </ul>
 */
@Command(
        name = "reconcile",
        description =
                "Compare the local chain's ExternalTimeAnchor events against an external archive"
                        + " of published anchor records (FileAnchorPublisher JSONL or equivalent)."
                        + " Returns 0 on a clean match, 1 on missing entries, 2 on a divergent"
                        + " anchor (suspected chain rewrite), 3 on input error.",
        mixinStandardHelpOptions = true)
public final class AnchorReconcileCommand implements Callable<Integer> {

    @ParentCommand AnchorCommand parent;

    @Option(
            names = "--carve-data",
            required = true,
            description = "Path to the producer's carve-data directory (contains envelopes/).")
    Path carveData;

    @Option(
            names = "--archive",
            required = true,
            description =
                    "Path to the external anchor archive : either a directory of"
                            + " FileAnchorPublisher JSONL files OR a single JSONL file. Each line"
                            + " is the canonical AnchorRecord JSON produced by"
                            + " carvetrace-sdk-java-pro/AnchorRecordJson.")
    Path archive;

    @Option(
            names = "--format",
            description = "Output format : ${COMPLETION-CANDIDATES} (default text).",
            defaultValue = "text")
    Format format = Format.text;

    public enum Format {
        text,
        json
    }

    @Override
    public Integer call() {
        java.io.PrintWriter out = parent.spec.commandLine().getOut();
        java.io.PrintWriter err = parent.spec.commandLine().getErr();
        Map<Long, LocalAnchor> local;
        try {
            local = readLocalAnchors(carveData);
        } catch (IOException e) {
            err.println("error: local chain read failed: " + e.getMessage());
            return 3;
        } catch (RuntimeException e) {
            err.println("error: local chain parse failed: " + e.getMessage());
            return 3;
        }
        Map<Long, ArchivedAnchor> archived;
        try {
            archived = readArchive(archive);
        } catch (IOException e) {
            err.println("error: archive read failed: " + e.getMessage());
            return 3;
        }
        ReconcileResult result = compare(local, archived);
        if (format == Format.json) {
            out.println(toJson(result));
        } else {
            writeText(out, result);
        }
        if (!result.divergent.isEmpty()) return 2;
        if (!result.localOnly.isEmpty() || !result.archiveOnly.isEmpty()) return 1;
        return 0;
    }

    private static Map<Long, LocalAnchor> readLocalAnchors(Path carveData) throws IOException {
        Map<Long, LocalAnchor> out = new HashMap<>();
        try (EnvelopeLogReader reader = new EnvelopeLogReader(carveData)) {
            long seq = -1;
            for (Iterator<CarveEvent> it = reader.iterator(); it.hasNext(); ) {
                CarveEvent ev = it.next();
                seq++;
                if (!Arrays.equals(ev.schemaHash(), LifecycleSchemaHashes.EXTERNAL_TIME_ANCHOR)) {
                    continue;
                }
                LifecycleEvent lc;
                try {
                    lc = LifecycleEvent.parseFrom(ev.payload());
                } catch (Exception e) {
                    throw new RuntimeException(
                            "ExternalTimeAnchor event at seq=" + seq + " failed to parse", e);
                }
                if (!lc.hasExternalTimeAnchor()) continue;
                ExternalTimeAnchor a = lc.getExternalTimeAnchor();
                out.put(
                        seq,
                        new LocalAnchor(
                                seq,
                                HexFormat.of().formatHex(a.getAnchoredChainHash().toByteArray()),
                                a.getAnchoredHlc(),
                                a.getTsaIdentity()));
            }
        }
        return out;
    }

    private static Map<Long, ArchivedAnchor> readArchive(Path archive) throws IOException {
        Map<Long, ArchivedAnchor> out = new HashMap<>();
        List<Path> files;
        if (Files.isDirectory(archive)) {
            try (Stream<Path> s = Files.list(archive)) {
                files = s.filter(p -> p.toString().endsWith(".jsonl")).sorted().toList();
            }
        } else if (Files.isRegularFile(archive)) {
            files = List.of(archive);
        } else {
            throw new IOException("archive path is neither a directory nor a file: " + archive);
        }
        ObjectMapper m = new ObjectMapper();
        for (Path f : files) {
            for (String line : Files.readAllLines(f, StandardCharsets.UTF_8)) {
                if (line.isBlank()) continue;
                JsonNode n;
                try {
                    n = m.readTree(line);
                } catch (Exception e) {
                    throw new IOException(
                            "archive line in " + f + " is not valid JSON: " + e.getMessage(), e);
                }
                long seq = n.path("seq").asLong();
                String hash = n.path("anchored_chain_hash_hex").asText();
                String tsa = n.path("tsa_authority_subject").asText("");
                String anchoredAt = n.path("anchored_at").asText("");
                String producer = n.path("producer_id").asText("");
                out.put(seq, new ArchivedAnchor(seq, hash, anchoredAt, tsa, producer, f));
            }
        }
        return out;
    }

    private static ReconcileResult compare(
            Map<Long, LocalAnchor> local, Map<Long, ArchivedAnchor> archive) {
        ReconcileResult r = new ReconcileResult();
        TreeSet<Long> allSeqs = new TreeSet<>();
        allSeqs.addAll(local.keySet());
        allSeqs.addAll(archive.keySet());
        for (Long seq : allSeqs) {
            LocalAnchor l = local.get(seq);
            ArchivedAnchor a = archive.get(seq);
            if (l != null && a == null) {
                r.localOnly.add(l);
            } else if (l == null && a != null) {
                r.archiveOnly.add(a);
            } else if (l != null && a != null) {
                if (!l.chainHashHex.equalsIgnoreCase(a.chainHashHex)) {
                    r.divergent.add(new DivergentAnchor(l, a));
                } else {
                    r.matched++;
                }
            }
        }
        return r;
    }

    private static void writeText(java.io.PrintWriter out, ReconcileResult r) {
        out.println("Anchor reconciliation");
        out.println("  Matched              : " + r.matched);
        out.println("  Local-only           : " + r.localOnly.size());
        out.println("  Archive-only         : " + r.archiveOnly.size());
        out.println("  Divergent            : " + r.divergent.size());
        out.println();
        if (!r.divergent.isEmpty()) {
            out.println("⚠ DIVERGENT ANCHORS — suspected chain rewrite under compromised key:");
            for (DivergentAnchor d : r.divergent) {
                out.println("  seq=" + d.local.seq);
                out.println("    local    : " + d.local.chainHashHex);
                out.println("    archive  : " + d.archive.chainHashHex);
                out.println("    source   : " + d.archive.sourceFile);
            }
            out.println();
        }
        if (!r.localOnly.isEmpty()) {
            out.println(
                    "Local-only anchors (in producer chain but missing from archive — possibly"
                            + " publisher offline or DLQ-held):");
            for (LocalAnchor l : r.localOnly) {
                out.println("  seq=" + l.seq + " tsa=" + l.tsaIdentity + " hash=" + l.chainHashHex);
            }
            out.println();
        }
        if (!r.archiveOnly.isEmpty()) {
            out.println(
                    "Archive-only anchors (published but missing from producer chain — possibly"
                            + " producer rolled back or different chain):");
            for (ArchivedAnchor a : r.archiveOnly) {
                out.println(
                        "  seq=" + a.seq + " producer=" + a.producerId + " tsa=" + a.tsaIdentity);
            }
        }
    }

    private static String toJson(ReconcileResult r) {
        ObjectMapper m = new ObjectMapper();
        ObjectNode root = m.createObjectNode();
        root.put("matched", r.matched);
        ArrayNode div = root.putArray("divergent");
        for (DivergentAnchor d : r.divergent) {
            ObjectNode n = div.addObject();
            n.put("seq", d.local.seq);
            n.put("local_hash", d.local.chainHashHex);
            n.put("archive_hash", d.archive.chainHashHex);
            n.put("archive_source", d.archive.sourceFile.toString());
        }
        ArrayNode loc = root.putArray("local_only");
        for (LocalAnchor l : r.localOnly) {
            ObjectNode n = loc.addObject();
            n.put("seq", l.seq);
            n.put("hash", l.chainHashHex);
            n.put("tsa", l.tsaIdentity);
        }
        ArrayNode arc = root.putArray("archive_only");
        for (ArchivedAnchor a : r.archiveOnly) {
            ObjectNode n = arc.addObject();
            n.put("seq", a.seq);
            n.put("producer", a.producerId);
            n.put("tsa", a.tsaIdentity);
        }
        return root.toString();
    }

    record LocalAnchor(long seq, String chainHashHex, long anchoredHlc, String tsaIdentity) {}

    record ArchivedAnchor(
            long seq,
            String chainHashHex,
            String anchoredAt,
            String tsaIdentity,
            String producerId,
            Path sourceFile) {}

    record DivergentAnchor(LocalAnchor local, ArchivedAnchor archive) {}

    static final class ReconcileResult {
        long matched;
        final List<LocalAnchor> localOnly = new ArrayList<>();
        final List<ArchivedAnchor> archiveOnly = new ArrayList<>();
        final List<DivergentAnchor> divergent = new ArrayList<>();
    }

    /** Visible for tests : run the comparison directly without spawning a CommandLine. */
    static ReconcileResult reconcileForTest(
            Map<Long, LocalAnchor> local, Map<Long, ArchivedAnchor> archive) {
        return compare(local, archive);
    }

    /** Visible for tests : construct LocalAnchor without poking into the package internals. */
    static LocalAnchor localAnchor(long seq, String hashHex, long hlc, String tsa) {
        return new LocalAnchor(seq, hashHex, hlc, tsa);
    }

    /** Visible for tests. */
    static ArchivedAnchor archivedAnchor(long seq, String hashHex, String tsa, String producer) {
        return new ArchivedAnchor(seq, hashHex, "", tsa, producer, Path.of("(test)"));
    }
}
