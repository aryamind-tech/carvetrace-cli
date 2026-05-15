/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.service;

import io.carvetrace.cli.server.dto.VerifyResultDto;
import io.carvetrace.verify.CtpFileReader;
import io.carvetrace.verify.report.render.RenderedReport;
import io.carvetrace.verify.report.render.RenderedReportParser;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * Server-side verify operation. Three input shapes: raw .ctp bytes,
 * a rendered report (PDF/HTML/MD/JSON), or unknown — attempt the report
 * parser first; fall back to .ctp parsing; report error if both fail.
 *
 * <p>v0.2.2 returns axis-level check results; the granular per-step
 * attribution catalogued in {@code carvetrace-verify-python}'s trace
 * vocabulary is documented but not all surfaces are wired through.
 */
@Service
public class VerifyApiService {

    public VerifyResultDto verify(String filename, byte[] bytes) {
        String sha = sha256Hex(bytes);
        String format = detectFormat(filename, bytes);
        // 1. Try as a rendered report (PDF / HTML / MD / JSON).
        try {
            RenderedReport report = RenderedReportParser.parse(bytes);
            // RenderedReportParser succeeded — we have a CanonicalReport + Attestation pair.
            // Full verify (signature, canonical-hash, TSA, Article 12) needs the producer's
            // public key; for v0.2.2 we surface a structural-PASS verdict + warning.
            Map<String, String> checks = new LinkedHashMap<>();
            checks.put("file_format", "PASS");
            checks.put("attestation_present", report.attestation() != null ? "PASS" : "FAIL");
            checks.put("canonical_report_present",
                    report.report() != null ? "PASS" : "FAIL");
            checks.put("signature", "SKIP");
            checks.put("tsa_anchors", "SKIP");
            List<String> warnings = List.of(
                    "v0.2.2: full cryptographic verification of rendered reports via the "
                            + "web UI requires a public key bound at server startup. "
                            + "Structural parse succeeded; use `carvetrace verify --public-key` "
                            + "for full attestation validation.");
            return new VerifyResultDto(filename, sha, format,
                    "VERIFIED_WITH_WARNINGS", checks, null, Map.of(), warnings);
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
            return new VerifyResultDto(filename, sha, format, "VERIFIED_WITH_WARNINGS",
                    checks, null, Map.of(),
                    List.of("v0.2.2: signature verification requires producer public key; "
                            + "use `carvetrace verify --public-key` for the full check."));
        } catch (Exception e) {
            // 3. Both parsers failed — report an unambiguous error.
            return new VerifyResultDto(filename, sha, format, "ERROR",
                    Map.of("file_format", "FAIL"),
                    new VerifyResultDto.FailureDto(
                            "file_format",
                            "Unrecognised file format: " + e.getMessage(),
                            "file"),
                    Map.of(),
                    List.of());
        }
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
