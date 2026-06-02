/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.auth.AuthContext;
import com.carvetrace.cli.server.dto.AiEvidenceAuditRequestDto;
import com.carvetrace.cli.server.dto.AiEvidenceAuditResultDto;
import com.carvetrace.cli.server.service.AiEvidenceAuditService;
import com.carvetrace.cli.server.service.AiEvidenceAuditService.DownloadPayload;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * CARVETRACE.UI.PROD_GRADE_ESSENTIAL F3 + CARVETRACE.V04.REBRAND Phase 3 — AI evidence audit
 * on-demand REST surface.
 *
 * <p>v0.4 generic routes (PRIMARY) :
 *
 * <ul>
 *   <li>POST {@code /api/v1/audits/ai-evidence} — run the audit, return verdict + download URL.
 *   <li>GET {@code /api/v1/audits/ai-evidence/{canonicalHash}/download} — download the signed
 *       proto-binary.
 * </ul>
 *
 * <p>v0.3 backward-compat routes (ACTIVE — NOT 302 redirects) per operator decision : routes {@code
 * /api/v1/audits/article-12} + download stay live and produce identical responses. Responses
 * include {@code Deprecation: true} + {@code Sunset: 2027-01-01} headers so compliant HTTP clients
 * (per RFC 8594 + draft-ietf-httpapi-deprecation-header) detect the lifecycle status. Active-alias
 * avoids breaking customer integrations mid-flight ; 302 would force them to handle redirects.
 */
@RestController
@RequestMapping("/api/v1/audits")
public class AuditsController {

    /** RFC 8594 sunset date for v0.3 alias routes. Aligned with v0.5 hard-removal target. */
    private static final String SUNSET_DATE = "Wed, 01 Jan 2027 00:00:00 GMT";

    private final AiEvidenceAuditService service;
    private final AuditLogger audit;

    public AuditsController(AiEvidenceAuditService service, AuditLogger audit) {
        this.service = service;
        this.audit = audit;
    }

    // ---- v0.4 PRIMARY routes ----

    @PostMapping("/ai-evidence")
    @PreAuthorize("hasRole('OPERATOR')")
    public AiEvidenceAuditResultDto runAiEvidence(@RequestBody AiEvidenceAuditRequestDto req)
            throws Exception {
        return runInternal(req);
    }

    @GetMapping("/ai-evidence/{canonicalHash}/download")
    @PreAuthorize("hasRole('VIEWER')")
    public ResponseEntity<byte[]> downloadAiEvidence(
            @PathVariable String canonicalHash,
            @RequestParam(name = "format", required = false) String format) {
        return downloadInternal(canonicalHash, format, /* withDeprecationHeaders */ false);
    }

    // ---- v0.3 ALIAS routes (deprecated, active, NOT 302) ----

    @PostMapping("/article-12")
    @PreAuthorize("hasRole('OPERATOR')")
    public ResponseEntity<AiEvidenceAuditResultDto> runArticle12(
            @RequestBody AiEvidenceAuditRequestDto req) throws Exception {
        AiEvidenceAuditResultDto result = runInternal(req);
        return ResponseEntity.ok()
                .header("Deprecation", "true")
                .header("Sunset", SUNSET_DATE)
                .header(
                        "Link",
                        "</api/v1/audits/ai-evidence>; rel=\"successor-version\","
                                + " </docs/migration-v0.3-to-v0.4.md>; rel=\"deprecation\"")
                .body(result);
    }

    @GetMapping("/article-12/{canonicalHash}/download")
    @PreAuthorize("hasRole('VIEWER')")
    public ResponseEntity<byte[]> downloadArticle12(
            @PathVariable String canonicalHash,
            @RequestParam(name = "format", required = false) String format) {
        return downloadInternal(canonicalHash, format, /* withDeprecationHeaders */ true);
    }

    // ---- Shared internals ----

    private AiEvidenceAuditResultDto runInternal(AiEvidenceAuditRequestDto req) throws Exception {
        try {
            AiEvidenceAuditResultDto result = service.run(req);
            audit.logOperation(
                    AuthContext.currentUser(),
                    AuthContext.currentRole(),
                    "AI_EVIDENCE_AUDIT_RUN",
                    result.canonicalHash(),
                    "SUCCESS");
            return result;
        } catch (RuntimeException e) {
            audit.logOperation(
                    AuthContext.currentUser(),
                    AuthContext.currentRole(),
                    "AI_EVIDENCE_AUDIT_RUN",
                    "request",
                    "FAILED:" + e.getMessage());
            throw e;
        }
    }

    private ResponseEntity<byte[]> downloadInternal(
            String canonicalHash, String format, boolean withDeprecationHeaders) {
        DownloadPayload payload = service.download(canonicalHash, format);
        // Keep the v0.3 filename convention on BOTH routes so a v0.3 client downloading via the
        // new route still gets a recognizable filename. Phase 5 docs cover the migration path.
        String filename =
                "carvetrace-ai-evidence-coverage-"
                        + canonicalHash.substring(0, 16)
                        + "."
                        + payload.extension();
        ResponseEntity.BodyBuilder b =
                ResponseEntity.ok()
                        .header(
                                HttpHeaders.CONTENT_DISPOSITION,
                                "attachment; filename=\"" + filename + "\"")
                        .contentType(MediaType.parseMediaType(payload.contentType()));
        if (withDeprecationHeaders) {
            b.header("Deprecation", "true")
                    .header("Sunset", SUNSET_DATE)
                    .header(
                            "Link",
                            "</api/v1/audits/ai-evidence/"
                                    + canonicalHash
                                    + "/download>;"
                                    + " rel=\"successor-version\","
                                    + " </docs/migration-v0.3-to-v0.4.md>; rel=\"deprecation\"");
        }
        return b.body(payload.body());
    }
}
