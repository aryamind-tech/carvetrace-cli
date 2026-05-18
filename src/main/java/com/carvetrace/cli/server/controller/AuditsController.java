/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.auth.AuditLogger;
import com.carvetrace.cli.server.auth.AuthContext;
import com.carvetrace.cli.server.dto.Article12AuditRequestDto;
import com.carvetrace.cli.server.dto.Article12AuditResultDto;
import com.carvetrace.cli.server.service.Article12AuditService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * CARVETRACE.UI.PROD_GRADE_ESSENTIAL F3 — Article 12 audit on-demand REST surface.
 *
 * <p>POST /api/v1/audits/article-12 — run the audit, return verdict structure + download URL. GET
 * /api/v1/audits/article-12/{canonicalHash}/download — download the signed proto-binary.
 */
@RestController
@RequestMapping("/api/v1/audits")
public class AuditsController {

    private final Article12AuditService service;
    private final AuditLogger audit;

    public AuditsController(Article12AuditService service, AuditLogger audit) {
        this.service = service;
        this.audit = audit;
    }

    @PostMapping("/article-12")
    @PreAuthorize("hasRole('OPERATOR')")
    public Article12AuditResultDto runArticle12(@RequestBody Article12AuditRequestDto req)
            throws Exception {
        try {
            Article12AuditResultDto result = service.run(req);
            audit.logOperation(
                    AuthContext.currentUser(),
                    AuthContext.currentRole(),
                    "ARTICLE_12_AUDIT_RUN",
                    result.canonicalHash(),
                    "SUCCESS");
            return result;
        } catch (RuntimeException e) {
            audit.logOperation(
                    AuthContext.currentUser(),
                    AuthContext.currentRole(),
                    "ARTICLE_12_AUDIT_RUN",
                    "request",
                    "FAILED:" + e.getMessage());
            throw e;
        }
    }

    @GetMapping("/article-12/{canonicalHash}/download")
    @PreAuthorize("hasRole('VIEWER')")
    public ResponseEntity<byte[]> downloadArticle12(@PathVariable String canonicalHash) {
        byte[] body = service.download(canonicalHash);
        String filename =
                "carvetrace-article-12-coverage-" + canonicalHash.substring(0, 16) + ".pb";
        return ResponseEntity.ok()
                .header(
                        HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + filename + "\"")
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(body);
    }
}
