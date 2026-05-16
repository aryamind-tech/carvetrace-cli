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
package com.carvetrace.cli.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.verify.CtpFileReader;
import com.carvetrace.verify.CtpVerifier;
import com.carvetrace.verify.VerificationReport;
import com.carvetrace.verify.spec.CtpWitnessProof;
import com.google.protobuf.ByteString;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

/**
 * Round-trip test for {@code carvetrace evidence-package}: build a ZIP from a couple of synthetic
 * .ctp fixtures, then unzip and re-verify each {@code proofs/*.ctp} via the open {@link
 * CtpVerifier} so the bundling does not perturb the bytes (D53.5 acceptance).
 */
class EvidencePackageCommandTest {

    @TempDir Path tmp;

    @Test
    void evidencePackageRoundTrips() throws Exception {
        // Two synthetic .ctp fixtures.
        Path proofA = tmp.resolve("a.ctp");
        Path proofB = tmp.resolve("b.ctp");
        writeFixture(proofA);
        writeFixture(proofB);
        Path zip = tmp.resolve("evidence.zip");

        EvidencePackageCommand cmd = new EvidencePackageCommand();
        CommandLine cl = new CommandLine(cmd);
        cl.setOut(new PrintWriter(new StringWriter()));
        cl.setErr(new PrintWriter(new StringWriter()));
        int exit =
                cl.execute(
                        "--output",
                        zip.toString(),
                        "--proofs",
                        proofA + "," + proofB,
                        "--case-reference",
                        "TEST-2026-1",
                        "--custodian",
                        "Acme Corp Internal Audit",
                        "--include-public-keys");

        assertEquals(0, exit);
        assertTrue(Files.exists(zip));

        // Unpack and verify the ZIP contains the expected entries.
        Set<String> entries = listZipEntries(zip);
        assertThat(entries)
                .contains(
                        EvidencePackageCommand.MANIFEST_JSON,
                        EvidencePackageCommand.CUSTODY_TXT,
                        EvidencePackageCommand.INSTRUCTIONS_MD,
                        EvidencePackageCommand.SUMMARY_HTML,
                        EvidencePackageCommand.SUMMARY_PDF,
                        "proofs/a.ctp",
                        "proofs/b.ctp")
                .anyMatch(e -> e.startsWith("public_keys/") && e.endsWith(".pem"));

        // Extract each proof and verify it independently — the bundling MUST NOT corrupt
        // the underlying .ctp bytes.
        Path extractDir = tmp.resolve("extracted");
        Files.createDirectories(extractDir);
        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(zip))) {
            ZipEntry e;
            while ((e = zis.getNextEntry()) != null) {
                if (e.isDirectory()) continue;
                Path target = extractDir.resolve(e.getName());
                Files.createDirectories(target.getParent());
                Files.write(target, zis.readAllBytes());
            }
        }
        for (String name : new String[] {"a.ctp", "b.ctp"}) {
            Path p = extractDir.resolve("proofs").resolve(name);
            assertTrue(Files.exists(p), "extracted proof missing: " + p);
            VerificationReport report = CtpVerifier.verify(CtpFileReader.read(p));
            assertEquals(VerificationReport.Result.VERIFIED, report.result(), name);
        }

        // Manifest content sanity.
        String manifest =
                Files.readString(
                        extractDir.resolve(EvidencePackageCommand.MANIFEST_JSON),
                        StandardCharsets.UTF_8);
        assertTrue(manifest.contains("\"case_reference\": \"TEST-2026-1\""), manifest);
        assertTrue(manifest.contains("\"custodian\": \"Acme Corp Internal Audit\""), manifest);
        assertTrue(manifest.contains("\"file\": \"a.ctp\""), manifest);
        assertTrue(manifest.contains("\"file\": \"b.ctp\""), manifest);
    }

    @Test
    void evidencePackageWithSoftwareSigningEmitsValidManifestSig() throws Exception {
        Path proof = tmp.resolve("p.ctp");
        writeFixture(proof);

        // Generate a fresh ECDSA P-256 keypair, write the private key as PKCS#8 PEM.
        KeyPair kp = newKeyPair();
        Path keyPem = tmp.resolve("custodian.key.pem");
        writePkcs8Pem(kp, keyPem);
        Path zip = tmp.resolve("signed.zip");

        CommandLine cl = new CommandLine(new EvidencePackageCommand());
        cl.setOut(new PrintWriter(new StringWriter()));
        cl.setErr(new PrintWriter(new StringWriter()));
        int exit =
                cl.execute(
                        "--output", zip.toString(),
                        "--proofs", proof.toString(),
                        "--custodian-signing-key", keyPem.toString());
        assertEquals(0, exit);

        // Extract manifest.json + manifest.sig and verify the signature against the public key.
        byte[] manifestBytes = readZipEntry(zip, EvidencePackageCommand.MANIFEST_JSON);
        byte[] sigBytes = readZipEntry(zip, EvidencePackageCommand.MANIFEST_SIG);
        assertThat(sigBytes).isNotEmpty();
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(kp.getPublic());
        verifier.update(manifestBytes);
        assertTrue(verifier.verify(sigBytes), "manifest.sig must verify under the custodian key");
    }

    @Test
    void evidencePackageRejectsMutuallyExclusiveSigningFlags() throws Exception {
        Path proof = tmp.resolve("p.ctp");
        writeFixture(proof);
        Path keyPem = tmp.resolve("k.pem");
        Files.writeString(keyPem, "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n");
        CommandLine cl = new CommandLine(new EvidencePackageCommand());
        cl.setOut(new PrintWriter(new StringWriter()));
        StringWriter err = new StringWriter();
        cl.setErr(new PrintWriter(err));
        int exit =
                cl.execute(
                        "--output", tmp.resolve("z.zip").toString(),
                        "--proofs", proof.toString(),
                        "--custodian-signing-key", keyPem.toString(),
                        "--pkcs11-library", "/dev/null");
        assertEquals(2, exit);
        assertTrue(err.toString().contains("mutually exclusive"));
    }

    @Test
    void evidencePackageRejectsMissingProofFile() throws Exception {
        CommandLine cl = new CommandLine(new EvidencePackageCommand());
        cl.setOut(new PrintWriter(new StringWriter()));
        StringWriter err = new StringWriter();
        cl.setErr(new PrintWriter(err));
        int exit =
                cl.execute(
                        "--output", tmp.resolve("z.zip").toString(),
                        "--proofs", tmp.resolve("nope.ctp").toString());
        assertEquals(3, exit);
        assertTrue(err.toString().contains("not found"));
    }

    // ----- fixture helpers -----

    private static Set<String> listZipEntries(Path zip) throws Exception {
        Set<String> names = new HashSet<>();
        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(zip))) {
            ZipEntry e;
            while ((e = zis.getNextEntry()) != null) {
                names.add(e.getName());
            }
        }
        return names;
    }

    private static byte[] readZipEntry(Path zip, String name) throws Exception {
        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(zip))) {
            ZipEntry e;
            while ((e = zis.getNextEntry()) != null) {
                if (e.getName().equals(name)) {
                    return zis.readAllBytes();
                }
            }
        }
        throw new IllegalStateException("zip entry not found: " + name);
    }

    /**
     * Build a minimal valid .ctp fixture using the same algorithm as
     * carvetrace-verify/src/test/java/io/carvetrace/verify/CtpFixture.java, but inlined here so the
     * test doesn't need a cross-repo test-jar dependency.
     */
    private void writeFixture(Path target) throws Exception {
        KeyPair kp = newKeyPair();
        CtpWitnessProof unsigned = buildUnsignedProof(kp);
        byte[] sig = sign(kp, unsigned.toByteArray());
        CtpWitnessProof signed =
                unsigned.toBuilder().setProofSignature(ByteString.copyFrom(sig)).build();
        byte[] framed = com.carvetrace.verify.gen.CtpFileWriter.encode(signed);
        Files.write(target, framed);
    }

    private static CtpWitnessProof buildUnsignedProof(KeyPair kp) {
        byte[] genesis = new byte[32];
        byte[] root = new byte[32];
        java.util.Arrays.fill(root, (byte) 0x42);
        byte[] spki = kp.getPublic().getEncoded();
        byte[] fp;
        try {
            fp = java.security.MessageDigest.getInstance("SHA-256").digest(spki);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return CtpWitnessProof.newBuilder()
                .setVersion(1 << 16)
                .setGeneratedAtHlc(5L)
                .setSubject(
                        com.carvetrace.verify.spec.ProofSubject.newBuilder()
                                .setLog("test")
                                .setProducerId("test/producer")
                                .setEventCount(1)
                                .setFromHash(ByteString.copyFrom(genesis))
                                .setToHash(ByteString.copyFrom(root))
                                .setFromHlc(4L)
                                .setToHlc(5L)
                                .build())
                .setChainProof(
                        com.carvetrace.verify.spec.ChainProof.newBuilder()
                                .addAnchors(ByteString.copyFrom(genesis))
                                .addAnchors(ByteString.copyFrom(root))
                                .addMerklePaths(ByteString.EMPTY)
                                .setAlgorithm("SHA256")
                                .setFullAudit(true)
                                .build())
                .setProducer(
                        com.carvetrace.verify.spec.ProducerIdentity.newBuilder()
                                .setPublicKeyPem(ByteString.copyFrom(pemEncode(spki)))
                                .setKeyFingerprint(java.util.HexFormat.of().formatHex(fp))
                                .setValidFromHlc(0L)
                                .build())
                .setVerification(
                        com.carvetrace.verify.spec.VerificationResult.newBuilder()
                                .setIntegrity(
                                        com.carvetrace.verify.spec.VerificationStatus.VERIFIED)
                                .setOrdering(com.carvetrace.verify.spec.VerificationStatus.VERIFIED)
                                .setAuthenticity(
                                        com.carvetrace.verify.spec.VerificationStatus.VERIFIED)
                                .setCompleteness(
                                        com.carvetrace.verify.spec.VerificationStatus.VERIFIED)
                                .build())
                .setSchemas(com.carvetrace.verify.spec.SchemaRegistry.getDefaultInstance())
                .build();
    }

    private static byte[] pemEncode(byte[] der) {
        StringBuilder sb = new StringBuilder();
        sb.append("-----BEGIN PUBLIC KEY-----\n");
        String b64 = java.util.Base64.getEncoder().encodeToString(der);
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END PUBLIC KEY-----\n");
        return sb.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static KeyPair newKeyPair() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        return g.generateKeyPair();
    }

    private static byte[] sign(KeyPair kp, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(kp.getPrivate());
        s.update(data);
        return s.sign();
    }

    private static void writePkcs8Pem(KeyPair kp, Path target) throws Exception {
        byte[] der = kp.getPrivate().getEncoded(); // PKCS#8 by default
        StringBuilder sb = new StringBuilder();
        sb.append("-----BEGIN PRIVATE KEY-----\n");
        String b64 = java.util.Base64.getEncoder().encodeToString(der);
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END PRIVATE KEY-----\n");
        Files.writeString(target, sb.toString(), StandardCharsets.US_ASCII);
    }
}
