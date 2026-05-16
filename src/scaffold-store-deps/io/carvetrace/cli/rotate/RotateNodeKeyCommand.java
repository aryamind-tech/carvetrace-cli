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
package com.carvetrace.cli.rotate;

import com.carvetrace.protocol.time.HybridLogicalClock;
import com.carvetrace.store.crypto.KeyManager;
import com.carvetrace.store.crypto.TlsConfig;
import com.carvetrace.store.internal.crypto.NodeCertManager;
import com.carvetrace.store.internal.crypto.NodeIdentity;
import com.carvetrace.store.internal.crypto.NodeTrustLog;
import com.carvetrace.store.internal.crypto.NodeTrustStore;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.HexFormat;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace rotate-node-key} — generate a fresh ECDSA P-256 keypair + self-signed cert and record
 * a {@code node.cert-rotated} event on the local node-trust log per D46.5 (prompt 09.10). Direct
 * on-disk access; node must be offline.
 *
 * <p>The new cert becomes active immediately on disk. The old cert remains valid until the
 * configurable retire TTL (default {@link TlsConfig#DEFAULT_OLD_CERT_RETIRE_TTL 7 days}) after
 * which a follow-up {@code node.trust-revoked(reason="rotation_complete")} is expected (operator
 * runs {@code carvetrace trust revoke-node ... --confirm} or schedules an automatic retire job — v0.1.0
 * doesn't ship the automatic retire, only the manual path).
 */
@Command(
        name = "rotate-node-key",
        description =
                "Rotate this node's TLS keypair + cert; record node.cert-rotated on the trust"
                        + " chain.",
        mixinStandardHelpOptions = true)
public final class RotateNodeKeyCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Option(
            names = "--data-dir",
            required = true,
            description = "Node data directory (containing keys/ and node-trust/).")
    Path dataDir;

    @Option(
            names = "--node-id",
            required = true,
            description = "Logical node id (matches CN= component of the cert subject).")
    String nodeId;

    @Option(
            names = "--cluster-id",
            required = true,
            description = "Cluster id (matches OU= component of the cert subject).")
    String clusterId;

    @Option(
            names = "--retire-ttl-days",
            description = "How long the previous cert remains valid after rotation (default 7).")
    int retireTtlDays = 7;

    @Option(
            names = "--validity-days",
            description = "Validity period for the new cert (default 365).")
    int validityDays = 365;

    @Override
    public Integer call() throws Exception {
        // 1. Capture old cert (if any) so we can reference its hash in the rotation event.
        Path keysDir = dataDir.resolve("keys");
        Path certPath = keysDir.resolve("node.crt");
        X509Certificate oldCert = null;
        if (java.nio.file.Files.exists(certPath)) {
            oldCert = NodeCertManager.loadOrCreate(dataDir, nodeId, clusterId).certificate();
        }

        // 2. Force-generate a fresh keypair + cert (overwrites the existing files).
        NodeCertManager fresh =
                NodeCertManager.generate(dataDir, nodeId, clusterId, Duration.ofDays(validityDays));

        // 3. Append node.cert-rotated to the trust log.
        NodeIdentity identity = ephemeralIdentity();
        try (NodeTrustLog log = NodeTrustLog.open(dataDir, identity, new HybridLogicalClock())) {
            NodeTrustStore store = NodeTrustStore.build(log);
            if (oldCert != null) {
                long retireHlc =
                        new HybridLogicalClock().now()
                                + Duration.ofDays(retireTtlDays).toMillis() * 1_000_000L;
                store.recordRotated(nodeId, oldCert, fresh.certificate(), retireHlc);
            } else {
                // First-time bootstrap: no prior cert, just establish.
                store.recordEstablished(nodeId, fresh.certificate(), "rotate-node-key (bootstrap)");
            }
        }

        PrintWriter out = spec.commandLine().getOut();
        HexFormat hex = HexFormat.of();
        out.printf(
                "rotated: new_cert_hash=%s%n",
                hex.formatHex(NodeCertManager.computeCertHash(fresh.certificate())));
        if (oldCert != null) {
            out.printf(
                    "         old_cert_hash=%s (retires in %d days)%n",
                    hex.formatHex(NodeCertManager.computeCertHash(oldCert)), retireTtlDays);
        } else {
            out.println("         (no previous cert; bootstrapped a fresh trust entry)");
        }
        out.flush();
        return 0;
    }

    private static NodeIdentity ephemeralIdentity() {
        KeyPair kp = new KeyManager().generateKeyPair();
        return NodeIdentity.fromKeyPair(kp);
    }
}
