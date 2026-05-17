/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.e2e;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import com.carvetrace.protocol.report.proto.CanonicalReport;
import com.carvetrace.protocol.report.proto.EventManifestEntry;
import com.carvetrace.verify.MerkleTree;
import com.carvetrace.verify.report.RangeCompletenessVerifier;
import com.google.protobuf.ByteString;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * USER.REPORT.UPGRADE.V2 E2E.3 — selective omission attack scenario.
 *
 * <p>Honest producer generates a 30-event report with a Merkle commitment. A malicious producer
 * omits event #15 from the manifest. The verifier MUST detect the omission via one of the four
 * range-completeness checks.
 */
class UserReportE2ESelectiveOmissionTest {

    private static byte[] hashFor(int i) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(("event-" + i).getBytes());
    }

    private static CanonicalReport buildReport(int eventCount, int omitIndex) throws Exception {
        List<EventManifestEntry> manifest = new ArrayList<>();
        List<byte[]> leaves = new ArrayList<>();
        long seq = 0;
        for (int i = 0; i < eventCount; i++) {
            if (i == omitIndex) continue; // attacker omits this one
            byte[] h = hashFor(i);
            EventManifestEntry e =
                    EventManifestEntry.newBuilder()
                            .setEventHash(ByteString.copyFrom(h))
                            .setHlc(1000L + i)
                            .setChainSeq(seq++)
                            .build();
            manifest.add(e);
            leaves.add(h);
        }
        byte[] root = MerkleTree.computeRoot(leaves);
        CanonicalReport.Builder b =
                CanonicalReport.newBuilder()
                        .setSchemaVersion("carvetrace.report.v1")
                        .setVerdict(CanonicalReport.Verdict.VERIFIED)
                        .setChainRoot(
                                ByteString.copyFrom(hashFor(eventCount - 1))) // claim full chain
                        .setRangeMerkleRoot(ByteString.copyFrom(root))
                        .setRangeFirstSeq(0)
                        .setRangeLastSeq(manifest.size() - 1)
                        .setPreRangeChainHead(ByteString.copyFrom(new byte[32]))
                        .setPostRangeChainHead(manifest.get(manifest.size() - 1).getEventHash());
        for (EventManifestEntry e : manifest) b.addEventManifest(e);
        return b.build();
    }

    @Test
    void honest_30_event_report_verifies() throws Exception {
        // Sanity : the honest construction passes.
        CanonicalReport honest = buildReport(30, -1);
        RangeCompletenessVerifier.Result res = RangeCompletenessVerifier.verify(honest);
        assertEquals(RangeCompletenessVerifier.Verdict.VERIFIED, res.verdict());
    }

    @Test
    void selective_omission_against_honest_root_is_detected() throws Exception {
        // Realistic attack : the honest producer signed a 30-event Merkle root. The attacker
        // can't re-Merkle without re-signing (which needs the producer key). So they distribute
        // the original root but a tampered manifest. Verifier catches the mismatch on check #1.
        CanonicalReport honest = buildReport(30, -1);
        CanonicalReport.Builder tampered = honest.toBuilder();
        tampered.removeEventManifest(15);
        tampered.setRangeLastSeq(28); // make seq cardinality match (29 entries)
        // Renumber subsequent chain_seqs to look continuous.
        for (int i = 15; i < tampered.getEventManifestCount(); i++) {
            tampered.setEventManifest(
                    i, tampered.getEventManifest(i).toBuilder().setChainSeq(i).build());
        }
        // Update post_chain_head so check #4 passes — attacker is being diligent.
        tampered.setPostRangeChainHead(
                tampered.getEventManifest(tampered.getEventManifestCount() - 1).getEventHash());
        // The DECLARED Merkle root is still the honest 30-leaf root, but the manifest is now 29
        // leaves — recomputation fails.
        RangeCompletenessVerifier.Result res = RangeCompletenessVerifier.verify(tampered.build());
        assertNotEquals(
                RangeCompletenessVerifier.Verdict.VERIFIED,
                res.verdict(),
                "selective omission against an honest root MUST be detected");
    }

    @Test
    void substituted_event_in_position_is_detected() throws Exception {
        // Attacker keeps the count right but swaps event #10's hash for a different hash. The
        // Merkle recomputation surfaces the substitution.
        CanonicalReport honest = buildReport(30, -1);
        CanonicalReport.Builder tampered = honest.toBuilder();
        EventManifestEntry forged =
                tampered.getEventManifest(10).toBuilder()
                        .setEventHash(
                                ByteString.copyFrom(
                                        MessageDigest.getInstance("SHA-256")
                                                .digest("forged".getBytes())))
                        .build();
        tampered.setEventManifest(10, forged);
        RangeCompletenessVerifier.Result res = RangeCompletenessVerifier.verify(tampered.build());
        assertEquals(RangeCompletenessVerifier.Verdict.MERKLE_ROOT_MISMATCH, res.verdict());
    }
}
