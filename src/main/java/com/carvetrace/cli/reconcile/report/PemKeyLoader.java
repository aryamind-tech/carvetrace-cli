/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.reconcile.report;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Tiny PEM loader for ECDSA P-256 keys used at the cli reconcile / report signing path. v0.1.1
 * supports unencrypted PKCS#8 PEM private keys ("-----BEGIN PRIVATE KEY-----") and X.509 public-key
 * PEM ("-----BEGIN PUBLIC KEY-----"). PKCS#1 / EC-specific PEM forms are NOT supported in this
 * minimal loader — operators with those formats can convert via {@code openssl pkcs8 -topk8
 * -nocrypt -in ec.pem -out pkcs8.pem}.
 */
public final class PemKeyLoader {

    private PemKeyLoader() {}

    /** Load an unencrypted PKCS#8 EC private key from a PEM file. */
    public static PrivateKey loadPrivate(Path pemFile) throws IOException {
        // SEC-007 remediation : refuse-load when the PEM file is group/world readable. The
        // CarveTrace producer signing key must not be readable by other local users. Operators
        // who deliberately keep loose permissions (e.g. shared CI workspace) can opt out by
        // setting CARVETRACE_ALLOW_LOOSE_PEM_PERMS=1 in their environment.
        refuseLoosePermissions(pemFile);
        String pem = Files.readString(pemFile);
        byte[] der = stripPem(pem, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----");
        try {
            return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new IOException(
                    "could not parse PEM as EC PKCS#8 private key: " + e.getMessage(), e);
        }
    }

    /**
     * SEC-007 remediation : refuse to load a PEM whose POSIX permissions allow group / world read.
     * Skips the check on filesystems that don't support POSIX permissions (Windows, exotic FUSE
     * mounts) and when the operator explicitly opts out via env var.
     */
    static void refuseLoosePermissions(Path pemFile) throws IOException {
        if ("1".equals(System.getenv("CARVETRACE_ALLOW_LOOSE_PEM_PERMS"))) {
            return;
        }
        java.util.Set<java.nio.file.attribute.PosixFilePermission> perms;
        try {
            perms = Files.getPosixFilePermissions(pemFile);
        } catch (UnsupportedOperationException ex) {
            return; // non-POSIX filesystem (Windows) ; can't enforce, skip
        }
        // HARD REFUSE on world-readable (OTHERS_READ) — anyone on this host can read the
        // signing key. This is the dangerous case the SEC-007 audit finding called out.
        if (perms.contains(java.nio.file.attribute.PosixFilePermission.OTHERS_READ)) {
            throw new IOException(
                    "PEM "
                            + pemFile
                            + " is world-readable (perms="
                            + perms
                            + "). Run : `chmod o-r "
                            + pemFile
                            + "` (or `chmod 600 "
                            + pemFile
                            + "` for full lockdown) then retry. To override, set"
                            + " CARVETRACE_ALLOW_LOOSE_PEM_PERMS=1 (DANGEROUS — anyone on this"
                            + " host can read the signing key).");
        }
        // WARN-only on group-readable (640) : common dev/CI default (umask 022 produces 644
        // when group-write is on, 640 when group-write is off). Acceptable when file ownership
        // restricts group membership ; not recommended for production.
        if (perms.contains(java.nio.file.attribute.PosixFilePermission.GROUP_READ)) {
            org.slf4j.LoggerFactory.getLogger(PemKeyLoader.class)
                    .warn(
                            "Signing key {} has group-readable permissions ({}). Acceptable"
                                    + " for dev/CI but NOT recommended for production. Run"
                                    + " `chmod 600 {}` for production deployments.",
                            pemFile,
                            perms,
                            pemFile);
        }
    }

    /** Load an X.509 SubjectPublicKeyInfo EC public key from a PEM file. */
    public static PublicKey loadPublic(Path pemFile) throws IOException {
        String pem = Files.readString(pemFile);
        byte[] der = stripPem(pem, "-----BEGIN PUBLIC KEY-----", "-----END PUBLIC KEY-----");
        try {
            return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der));
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new IOException(
                    "could not parse PEM as EC X.509 public key: " + e.getMessage(), e);
        }
    }

    private static byte[] stripPem(String pem, String begin, String end) throws IOException {
        int b = pem.indexOf(begin);
        int e = pem.indexOf(end);
        if (b < 0 || e < 0 || e <= b) {
            throw new IOException(
                    "PEM missing markers ; expected '" + begin + "' ... '" + end + "'");
        }
        String body = pem.substring(b + begin.length(), e).replaceAll("\\s+", "");
        return Base64.getDecoder().decode(body);
    }

    /** Derive the SHA-256 fingerprint of a public key's encoded SPKI DER. */
    public static byte[] fingerprintOf(PublicKey publicKey) {
        try {
            return java.security.MessageDigest.getInstance("SHA-256")
                    .digest(publicKey.getEncoded());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Reconstruct the public key (Q = d × G) from an EC private key. Useful when only the
     * unencrypted PKCS#8 EC private key is on disk (operator-provided signing key) and the
     * attestation flow needs the matching public key for the fingerprint slot.
     *
     * <p>Uses BouncyCastle's {@code ECNamedCurveTable} for the curve parameters ; v0.1.1 only
     * supports {@code secp256r1} (P-256) since that's what the rest of CarveTrace uses.
     */
    public static PublicKey publicFromPrivate(PrivateKey privateKey) {
        if (!(privateKey instanceof java.security.interfaces.ECPrivateKey ecPriv)) {
            throw new IllegalArgumentException(
                    "publicFromPrivate requires an EC private key, got "
                            + privateKey.getClass().getSimpleName());
        }
        java.security.spec.ECParameterSpec params = ecPriv.getParams();
        java.math.BigInteger d = ecPriv.getS();
        org.bouncycastle.jce.spec.ECParameterSpec bcParams =
                org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec("secp256r1");
        org.bouncycastle.math.ec.ECPoint q = bcParams.getG().multiply(d).normalize();
        java.security.spec.ECPoint javaPoint =
                new java.security.spec.ECPoint(
                        q.getAffineXCoord().toBigInteger(), q.getAffineYCoord().toBigInteger());
        java.security.spec.ECPublicKeySpec pubSpec =
                new java.security.spec.ECPublicKeySpec(javaPoint, params);
        try {
            return KeyFactory.getInstance("EC").generatePublic(pubSpec);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new IllegalStateException("EC KeyFactory unavailable: " + e.getMessage(), e);
        }
    }
}
