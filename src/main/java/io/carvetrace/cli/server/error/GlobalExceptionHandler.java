/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.error;

import io.carvetrace.cli.server.auth.AuthHeaderFilter.AuthenticatedPrincipal;
import io.carvetrace.cli.server.auth.Role;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import java.io.IOException;
import java.net.URI;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * RFC 7807 Problem Details for all REST controllers.
 *
 * <ul>
 *   <li>400 — validation / bad request
 *   <li>401 — unauthenticated (Spring's {@link AuthenticationException})
 *   <li>403 — insufficient role ({@link AccessDeniedException} from {@code @PreAuthorize}). Detail
 *       message names the required role and the user's current role so the operator sees actionable
 *       info.
 *   <li>404 — {@link NotFoundException}
 *   <li>500 — IO + generic
 * </ul>
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger LOG = LoggerFactory.getLogger(GlobalExceptionHandler.class);
    private static final String TYPE_PREFIX = "https://carvetrace.com/errors/";

    @ExceptionHandler(NotFoundException.class)
    public ProblemDetail notFound(NotFoundException e) {
        ProblemDetail p = ProblemDetail.forStatusAndDetail(HttpStatus.NOT_FOUND, e.getMessage());
        p.setType(URI.create(TYPE_PREFIX + "not-found"));
        p.setTitle("Resource not found");
        return p;
    }

    @ExceptionHandler({
        IllegalArgumentException.class,
        ConstraintViolationException.class,
        MethodArgumentNotValidException.class
    })
    public ProblemDetail badRequest(Exception e) {
        ProblemDetail p = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, e.getMessage());
        p.setType(URI.create(TYPE_PREFIX + "bad-request"));
        p.setTitle("Bad request");
        return p;
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ProblemDetail accessDenied(AccessDeniedException e, HttpServletRequest request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        Role userRole = extractRole(auth);
        Role requiredRole = inferRequiredRole(request);

        String detail =
                requiredRole == null
                        ? "Your current role is " + userRole + " — this operation is not permitted."
                        : String.format(
                                "This operation requires the %s role. Your assigned role is %s.",
                                requiredRole, userRole);
        ProblemDetail p = ProblemDetail.forStatusAndDetail(HttpStatus.FORBIDDEN, detail);
        p.setType(URI.create(TYPE_PREFIX + "forbidden"));
        p.setTitle("Insufficient permissions");
        p.setInstance(URI.create(request.getRequestURI()));
        if (requiredRole != null) p.setProperty("requiredRole", requiredRole.name());
        p.setProperty("currentRole", userRole.name());
        return p;
    }

    @ExceptionHandler(AuthenticationException.class)
    public ProblemDetail unauthenticated(AuthenticationException e, HttpServletRequest request) {
        ProblemDetail p =
                ProblemDetail.forStatusAndDetail(
                        HttpStatus.UNAUTHORIZED,
                        "Authentication required. Configure a reverse proxy with SSO + role group "
                                + "claims, or run with --bind 127.0.0.1 for local-only access.");
        p.setType(URI.create(TYPE_PREFIX + "unauthorized"));
        p.setTitle("Authentication required");
        p.setInstance(URI.create(request.getRequestURI()));
        return p;
    }

    @ExceptionHandler(IOException.class)
    public ProblemDetail io(IOException e) {
        LOG.warn("IO error", e);
        ProblemDetail p =
                ProblemDetail.forStatusAndDetail(
                        HttpStatus.INTERNAL_SERVER_ERROR,
                        "I/O error reading from the chain store: " + e.getMessage());
        p.setType(URI.create(TYPE_PREFIX + "io"));
        p.setTitle("I/O error");
        return p;
    }

    @ExceptionHandler(Exception.class)
    public ProblemDetail generic(Exception e) {
        LOG.error("Unhandled error", e);
        ProblemDetail p =
                ProblemDetail.forStatusAndDetail(
                        HttpStatus.INTERNAL_SERVER_ERROR,
                        "Server error: " + e.getClass().getSimpleName());
        p.setType(URI.create(TYPE_PREFIX + "internal"));
        p.setTitle("Internal server error");
        return p;
    }

    // ---- helpers ----

    private static Role extractRole(Authentication auth) {
        if (auth == null) return Role.NONE;
        if (auth.getDetails() instanceof AuthenticatedPrincipal p) return p.role();
        for (GrantedAuthority a : auth.getAuthorities()) {
            String n = a.getAuthority();
            if (n == null) continue;
            for (Role r : new Role[] {Role.ADMIN, Role.OPERATOR, Role.VIEWER}) {
                if (n.equals(r.springAuthority())) return r;
            }
        }
        return Role.NONE;
    }

    /**
     * Best-effort : map the request URI + method to the role the {@code @PreAuthorize} annotation
     * expects. We can't easily reach the annotation metadata from here, so we replicate the mapping
     * in one place. Kept in sync with the controller annotations by the test matrix in Phase 5.
     */
    private static Role inferRequiredRole(HttpServletRequest request) {
        String uri = request.getRequestURI();
        String method = request.getMethod();
        if (uri == null) return null;

        // ADMIN endpoints
        if ("POST".equalsIgnoreCase(method) && uri.startsWith("/api/v1/anchors/manual")) {
            return Role.ADMIN;
        }
        if (uri.startsWith("/actuator/") && !uri.startsWith("/actuator/health")) {
            return Role.ADMIN;
        }

        // OPERATOR endpoints — POST verbs on the mutation paths
        if ("POST".equalsIgnoreCase(method)) {
            if (uri.startsWith("/api/v1/reconcile") && !uri.matches("/api/v1/reconcile/[^/]+/?.*"))
                return Role.OPERATOR;
            if (uri.startsWith("/api/v1/reports") && !uri.matches("/api/v1/reports/[^/]+/?.*"))
                return Role.OPERATOR;
            if (uri.equals("/api/v1/prove-event")) return Role.OPERATOR;
        }

        // Default : VIEWER (read endpoints + verify uploads).
        return Role.VIEWER;
    }
}
