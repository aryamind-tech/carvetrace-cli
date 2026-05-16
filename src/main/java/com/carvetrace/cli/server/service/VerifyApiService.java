/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.server.dto.VerifyResultDto;
import com.carvetrace.verify.CtpFileReader;
import com.carvetrace.verify.report.AttestationVerifier;
import com.carvetrace.verify.report.render.RenderedReport;
import com.carvetrace.verify.report.render.RenderedReportParser;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * Server-side verify operation. Three cascading attempts:
 *
 * <ol>
 *   <li>Parse as a rendered report (PDF/HTML/MD/JSON) — if a public key was bound at startup
 *       ({@link ProducerKeyService#isLoaded()}), run the real {@link AttestationVerifier}.
 *   <li>Parse as raw .ctp bytes — structural-only (signature SKIP).
 *   <li>Both fail → ERROR with the file_format check failed.
 * </ol>
 */
@Service
public class VerifyApiService {

    private final ProducerKeyService keyService;

    public VerifyApiService(ProducerKeyService keyService) {
        this.keyService = keyService;
    }

    public VerifyResultDto verify(String filename, byte[] bytes) {
        String sha = sha256Hex(bytes);
        String format = detectFormat(filename, bytes);

        // 1. Try as a rendered report (PDF / HTML / MD / JSON).
        try {
            RenderedReport report = RenderedReportParser.parse(bytes);
            return verifyRenderedReport(filename, sha, format, report);
        } catch (Exception ignored) {
            // Fall through to .ctp parsing.
        }

        // 2. Try as a .ctp file (raw witness proof).
        try {
            CtpFileReader.parse(bytes);
            Map<String, String> checks = new LinkedHashMap<>();
            checks.put("file_format", "PASS");
            checks.put("magic_bytes", "PASS");
            checks.put("header_parse", "PASS");
            checks.put("payload_hash", "PASS");
            checks.put("signature", "SKIP");
            return new VerifyResultDto(
                    filename,
                    sha,
                    format,
                    "VERIFIED_WITH_WARNINGS",
                    checks,
                    null,
                    Map.of(),
                    List.of(
                            "v0.2.2: full signature verification of raw .ctp witness "
                                    + "proofs over the web UI is not yet wired ; use "
                                    + "`carvetrace verify --public-key` for the full check."));
        } catch (Exception e) {
            // 3. Both parsers failed — unambiguous error.
            return new VerifyResultDto(
                    filename,
                    sha,
                    format,
                    "ERROR",
                    Map.of("file_format", "FAIL"),
                    new VerifyResultDto.FailureDto(
                            "file_format", "Unrecognised file format: " + e.getMessage(), "file"),
                    Map.of(),
                    List.of());
        }
    }

    private VerifyResultDto verifyRenderedReport(
            String filename, String sha, String format, RenderedReport report) {
        Map<String, String> checks = new LinkedHashMap<>();
        checks.put("file_format", "PASS");
        checks.put("attestation_present", report.attestation() != null ? "PASS" : "FAIL");
        checks.put("canonical_report_present", report.report() != null ? "PASS" : "FAIL");

        // If we have no public key, we can't run AttestationVerifier — surface
        // a structural-only verdict and explain how to upgrade to full.
        if (!keyService.isLoaded()) {
            checks.put("signature", "SKIP");
            checks.put("canonical_hash", "SKIP");
            checks.put("fingerprint", "SKIP");
            return new VerifyResultDto(
                    filename,
                    sha,
                    format,
                    "VERIFIED_WITH_WARNINGS",
                    checks,
                    null,
                    Map.of(),
                    List.of(
                            "server was started without --public-key ; cryptographic "
                                    + "verification is skipped. Restart with `carvetrace serve "
                                    + "--public-key <pem>` to enable signature + canonical hash checks."));
        }

        // Full verify with the bound key.
        PublicKey key = keyService.publicKey();
        AttestationVerifier.Result result =
                AttestationVerifier.verify(report.report(), report.attestation(), key);

        // Map AttestationVerifier.Reason → axis-level check pass/fail.
        return mapVerifierResult(filename, sha, format, checks, result);
    }

    private static VerifyResultDto mapVerifierResult(
            String filename,
            String sha,
            String format,
            Map<String, String> checks,
            AttestationVerifier.Result result) {
        // Default the three crypto axes to PASS ; we will downgrade based on Reason.
        checks.put("schema_version", "PASS");
        checks.put("fingerprint", "PASS");
        checks.put("canonical_hash", "PASS");
        checks.put("signature", "PASS");

        if (result.ok()) {
            return new VerifyResultDto(
                    filename, sha, format, "VERIFIED", checks, null, Map.of(), List.of());
        }

        String failedCheck;
        String attribution;
        switch (result.reason()) {
            case SCHEMA_VERSION_UNKNOWN -> {
                checks.put("schema_version", "FAIL");
                failedCheck = "schema_version";
                attribution = "report";
            }
            case FINGERPRINT_MISMATCH -> {
                checks.put("fingerprint", "FAIL");
                failedCheck = "fingerprint";
                attribution = "key";
            }
            case CANONICAL_HASH_MISMATCH -> {
                checks.put("canonical_hash", "FAIL");
                failedCheck = "canonical_hash";
                attribution = "report";
            }
            case SIGNATURE_INVALID, SIGNATURE_FAILURE -> {
                checks.put("signature", "FAIL");
                failedCheck = "signature";
                attribution = "attestation";
            }
            default -> {
                checks.put("signature", "FAIL");
                failedCheck = "signature";
                attribution = "attestation";
            }
        }
        return new VerifyResultDto(
                filename,
                sha,
                format,
                "FAILED",
                checks,
                new VerifyResultDto.FailureDto(failedCheck, result.detail(), attribution),
                Map.of(),
                List.of());
    }

    private static String detectFormat(String filename, byte[] bytes) {
        if (filename != null) {
            String lc = filename.toLowerCase();
            if (lc.endsWith(".pdf")) return "pdf";
            if (lc.endsWith(".html") || lc.endsWith(".htm")) return "html";
            if (lc.endsWith(".md") || lc.endsWith(".markdown")) return "md";
            if (lc.endsWith(".json")) return "json";
            if (lc.endsWith(".ctp")) return "ctp";
        }
        // Magic-byte sniff: PDF starts with %PDF-, .ctp starts with CTP1.
        if (bytes.length >= 4) {
            if (bytes[0] == '%' && bytes[1] == 'P' && bytes[2] == 'D' && bytes[3] == 'F') {
                return "pdf";
            }
            if (bytes[0] == 'C' && bytes[1] == 'T' && bytes[2] == 'P' && bytes[3] == '1') {
                return "ctp";
            }
        }
        return "unknown";
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }
}
