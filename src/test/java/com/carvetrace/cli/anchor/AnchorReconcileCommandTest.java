/*
 * Copyright (c) 2026 Aryamind SARL. All rights reserved.
 * Proprietary commercial license.
 */
package com.carvetrace.cli.anchor;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AnchorReconcileCommandTest {

    @Test
    void clean_match_returns_matched_count_only() {
        Map<Long, AnchorReconcileCommand.LocalAnchor> local = new HashMap<>();
        Map<Long, AnchorReconcileCommand.ArchivedAnchor> archive = new HashMap<>();
        local.put(0L, AnchorReconcileCommand.localAnchor(0, "abc", 1L, "DigiCert"));
        local.put(1L, AnchorReconcileCommand.localAnchor(1, "def", 2L, "Sectigo"));
        archive.put(0L, AnchorReconcileCommand.archivedAnchor(0, "abc", "DigiCert", "payments"));
        archive.put(1L, AnchorReconcileCommand.archivedAnchor(1, "def", "Sectigo", "payments"));
        AnchorReconcileCommand.ReconcileResult r =
                AnchorReconcileCommand.reconcileForTest(local, archive);
        assertThat(r.matched).isEqualTo(2L);
        assertThat(r.divergent).isEmpty();
        assertThat(r.localOnly).isEmpty();
        assertThat(r.archiveOnly).isEmpty();
    }

    @Test
    void divergent_hash_at_same_seq_reports_divergent() {
        Map<Long, AnchorReconcileCommand.LocalAnchor> local = new HashMap<>();
        Map<Long, AnchorReconcileCommand.ArchivedAnchor> archive = new HashMap<>();
        local.put(5L, AnchorReconcileCommand.localAnchor(5, "REWRITTEN_HASH", 1L, "DigiCert"));
        archive.put(
                5L, AnchorReconcileCommand.archivedAnchor(5, "ORIGINAL_HASH", "DigiCert", "p"));
        AnchorReconcileCommand.ReconcileResult r =
                AnchorReconcileCommand.reconcileForTest(local, archive);
        assertThat(r.matched).isEqualTo(0L);
        assertThat(r.divergent).hasSize(1);
        assertThat(r.divergent.get(0).local().seq()).isEqualTo(5L);
        assertThat(r.divergent.get(0).local().chainHashHex()).isEqualTo("REWRITTEN_HASH");
        assertThat(r.divergent.get(0).archive().chainHashHex()).isEqualTo("ORIGINAL_HASH");
    }

    @Test
    void local_only_anchors_reported_when_archive_missing_entries() {
        Map<Long, AnchorReconcileCommand.LocalAnchor> local = new HashMap<>();
        Map<Long, AnchorReconcileCommand.ArchivedAnchor> archive = new HashMap<>();
        local.put(10L, AnchorReconcileCommand.localAnchor(10, "abc", 1L, "tsa"));
        local.put(11L, AnchorReconcileCommand.localAnchor(11, "def", 2L, "tsa"));
        archive.put(10L, AnchorReconcileCommand.archivedAnchor(10, "abc", "tsa", "p"));
        // seq 11 not in archive
        AnchorReconcileCommand.ReconcileResult r =
                AnchorReconcileCommand.reconcileForTest(local, archive);
        assertThat(r.matched).isEqualTo(1L);
        assertThat(r.localOnly).hasSize(1);
        assertThat(r.localOnly.get(0).seq()).isEqualTo(11L);
        assertThat(r.divergent).isEmpty();
    }

    @Test
    void archive_only_anchors_reported_when_chain_missing_entries() {
        Map<Long, AnchorReconcileCommand.LocalAnchor> local = new HashMap<>();
        Map<Long, AnchorReconcileCommand.ArchivedAnchor> archive = new HashMap<>();
        archive.put(99L, AnchorReconcileCommand.archivedAnchor(99, "abc", "tsa", "p"));
        AnchorReconcileCommand.ReconcileResult r =
                AnchorReconcileCommand.reconcileForTest(local, archive);
        assertThat(r.archiveOnly).hasSize(1);
        assertThat(r.archiveOnly.get(0).seq()).isEqualTo(99L);
        assertThat(r.matched).isEqualTo(0L);
        assertThat(r.divergent).isEmpty();
    }

    @Test
    void hash_comparison_is_case_insensitive() {
        Map<Long, AnchorReconcileCommand.LocalAnchor> local = new HashMap<>();
        Map<Long, AnchorReconcileCommand.ArchivedAnchor> archive = new HashMap<>();
        local.put(1L, AnchorReconcileCommand.localAnchor(1, "abcdef", 1L, "tsa"));
        archive.put(1L, AnchorReconcileCommand.archivedAnchor(1, "ABCDEF", "tsa", "p"));
        AnchorReconcileCommand.ReconcileResult r =
                AnchorReconcileCommand.reconcileForTest(local, archive);
        assertThat(r.matched).isEqualTo(1L);
        assertThat(r.divergent).isEmpty();
    }
}
