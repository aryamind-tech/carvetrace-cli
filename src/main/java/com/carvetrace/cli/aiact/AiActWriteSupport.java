/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.aiact;

import com.carvetrace.cli.key.SigningKeyProviders;
import com.carvetrace.sdk.adapter.rocksdb.RocksDbProducerContext;
import com.carvetrace.sdk.key.SigningKeyProvider;
import java.io.IOException;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;

/**
 * Shared open-RocksDB-writer + load-key plumbing for the three AI Act CLI subcommands ({@code
 * carvetrace model-register}, {@code dataset-reference}, {@code bias-attest}).
 *
 * <p>Differs from the read-only {@code RocksDbCarveDataReader} used by {@code report} : these
 * subcommands WRITE new events to the chain, so we open the RocksDB as a primary writer. The
 * application's live writer MUST be stopped before any of these commands run (RocksDB does not
 * support concurrent primary writers). Operators get a clear error if a lock is held.
 */
public final class AiActWriteSupport {

    private AiActWriteSupport() {}

    /**
     * Open a writeable {@link RocksDbProducerContext} at the supplied carve-data dir, using the
     * supplied PKCS#8 PEM EC private key as the signer.
     */
    public static RocksDbProducerContext openWriter(
            String producerId, int shardId, Path carveData, Path signingKeyPem) throws IOException {
        try {
            SigningKeyProvider keyProvider = SigningKeyProviders.fromPemPath(signingKeyPem);
            PrivateKey priv = keyProvider.privateKey();
            PublicKey pub = keyProvider.publicKey();
            KeyPair kp = new KeyPair(pub, priv);
            return new RocksDbProducerContext(producerId, shardId, carveData, kp);
        } catch (RuntimeException e) {
            throw new IOException(
                    "could not open RocksDB writer at " + carveData + ": " + e.getMessage(), e);
        } catch (Exception e) {
            throw new IOException("signing key load failed: " + e.getMessage(), e);
        }
    }

    /**
     * Derive the public EC key from a PKCS#8 EC private key without re-reading the PEM. Uses
     * BouncyCastle (already on the verify-side classpath transitively).
     */
    public static PublicKey derivePublic(PrivateKey priv) throws Exception {
        PrivateKeyInfo info = PrivateKeyInfo.getInstance(priv.getEncoded());
        // Add BC provider if not already registered.
        if (java.security.Security.getProvider("BC") == null) {
            java.security.Security.addProvider(
                    new org.bouncycastle.jce.provider.BouncyCastleProvider());
        }
        var ec = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(info.parsePrivateKey());
        var params = org.bouncycastle.asn1.nist.NISTNamedCurves.getByName("P-256");
        var q = params.getG().multiply(ec.getKey());
        var spec =
                new org.bouncycastle.jce.spec.ECParameterSpec(
                        params.getCurve(), params.getG(), params.getN(), params.getH());
        var pubSpec = new org.bouncycastle.jce.spec.ECPublicKeySpec(q, spec);
        return KeyFactory.getInstance("EC", "BC").generatePublic(pubSpec);
    }

    /** Reusable for callers that have an already-loaded X.509 DER PEM (testing). */
    @SuppressWarnings("unused")
    public static PublicKey loadX509Pem(byte[] derBytes) throws Exception {
        return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(derBytes));
    }

    /** Decode lowercase hex string to bytes ; tolerant of leading "0x" and whitespace. */
    public static byte[] hexDecode(String hex) {
        if (hex == null) return new byte[0];
        String clean = hex.trim().toLowerCase();
        if (clean.startsWith("0x")) clean = clean.substring(2);
        clean = clean.replaceAll("\\s+", "");
        if (clean.isEmpty()) return new byte[0];
        int n = clean.length() / 2;
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) {
            out[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    /**
     * Use BC's PEM converter for unattended JcaPEMKeyConverter setup (mirrors the cli-spring
     * starter pattern). Returns a configured converter ready to convert PEM-loaded EC keys.
     */
    @SuppressWarnings("unused")
    public static JcaPEMKeyConverter bcConverter() {
        return new JcaPEMKeyConverter().setProvider("BC");
    }
}
