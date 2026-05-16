/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.auth;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Structured audit log for the embedded server (v0.2.3). Every access decision and mutating
 * operation lands in a dedicated SLF4J logger named {@code AUDIT}, emitted as a single-line JSON
 * object so a host agent (Fluent Bit, Vector, etc.) can parse and ship the records to the
 * customer's SIEM.
 *
 * <p>Records carry : timestamp, user, role, HTTP method, request URI, source IP, and an outcome
 * verb (ACCESS_GRANTED, ACCESS_DENIED, SUCCESS, FAILED).
 */
@Service
public class AuditLogger {

    private static final Logger AUDIT = LoggerFactory.getLogger("AUDIT");
    private static final ObjectMapper JSON = new ObjectMapper();

    public void logAccess(String user, Role role, HttpServletRequest request) {
        logAccess(user, role, request, "ACCESS_GRANTED");
    }

    /**
     * v0.2.3 AUDIT.FIX B.2 : overload that lets dev-mode branches emit an
     * audit entry with a marker outcome (ACCESS_GRANTED_RBAC_DISABLED,
     * ACCESS_GRANTED_LOCAL_BYPASS) so log analysis can filter dev access
     * out — or audit it — without parsing principal labels.
     */
    public void logAccess(String user, Role role, HttpServletRequest request, String outcome) {
        emit(
                entry(
                        user,
                        role,
                        request,
                        request.getMethod(),
                        request.getRequestURI(),
                        outcome));
    }

    public void logDenial(String user, Role role, HttpServletRequest request, Role requiredRole) {
        Map<String, Object> e =
                entry(
                        user,
                        role,
                        request,
                        request.getMethod(),
                        request.getRequestURI(),
                        requiredRole == null ? "ACCESS_DENIED" : "ACCESS_DENIED:" + requiredRole);
        AUDIT.warn("{}", toJson(e));
    }

    public void logOperation(
            String user, Role role, String operation, String resource, String result) {
        Map<String, Object> e = baseEntry(user, role);
        e.put("method", "OPERATION");
        e.put("uri", operation + ":" + resource);
        e.put("outcome", result);
        emit(e);
    }

    // ---- internals ----

    private static void emit(Map<String, Object> e) {
        AUDIT.info("{}", toJson(e));
    }

    private static Map<String, Object> entry(
            String user,
            Role role,
            HttpServletRequest request,
            String method,
            String uri,
            String outcome) {
        Map<String, Object> e = baseEntry(user, role);
        e.put("method", method);
        e.put("uri", uri);
        e.put("ip", clientIp(request));
        e.put("outcome", outcome);
        return e;
    }

    private static Map<String, Object> baseEntry(String user, Role role) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("ts", Instant.now().toString());
        e.put("user", user == null ? "" : user);
        e.put("role", role == null ? "" : role.name());
        return e;
    }

    private static String clientIp(HttpServletRequest request) {
        // Reverse-proxy-aware : prefer the leftmost X-Forwarded-For hop, fall
        // back to the direct socket address.
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            int comma = xff.indexOf(',');
            return (comma < 0 ? xff : xff.substring(0, comma)).trim();
        }
        return request.getRemoteAddr();
    }

    private static String toJson(Map<String, Object> entry) {
        try {
            return JSON.writeValueAsString(entry);
        } catch (JsonProcessingException e) {
            return entry.toString();
        }
    }
}
