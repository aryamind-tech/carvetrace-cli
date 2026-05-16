/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import com.carvetrace.cli.server.auth.AuthHeaderFilter.AuthenticatedPrincipal;
import com.carvetrace.cli.server.auth.AuthProperties;
import com.carvetrace.cli.server.auth.Role;
import com.carvetrace.cli.server.dto.CurrentUserDto;
import java.util.ArrayList;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Authentication introspection — the SPA polls {@code /api/v1/auth/me} on mount to learn which
 * buttons to render + which URL to redirect to on 401. Always returns 200 when the request reached
 * the controller (the filter chain ensures we have an authenticated principal here).
 */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthProperties authProps;

    public AuthController(AuthProperties authProps) {
        this.authProps = authProps;
    }

    @GetMapping("/me")
    public CurrentUserDto me() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        Role role = extractRole(auth);
        List<String> groups = extractGroups(auth);
        return new CurrentUserDto(
                auth == null ? "" : auth.getName(),
                role.name(),
                groups,
                permittedOperations(role),
                authProps.getSignInUrl());
    }

    static Role extractRole(Authentication auth) {
        if (auth == null) return Role.NONE;
        if (auth.getDetails() instanceof AuthenticatedPrincipal p) return p.role();
        // Fall back to scanning authorities — covers tests that hydrate the
        // context with a plain SimpleGrantedAuthority list.
        for (GrantedAuthority a : auth.getAuthorities()) {
            String name = a.getAuthority();
            if (name == null) continue;
            for (Role r : new Role[] {Role.ADMIN, Role.OPERATOR, Role.VIEWER}) {
                if (name.equals(r.springAuthority())) return r;
            }
        }
        return Role.NONE;
    }

    private static List<String> extractGroups(Authentication auth) {
        if (auth == null) return List.of();
        if (auth.getDetails() instanceof AuthenticatedPrincipal p) return p.groups();
        return List.of();
    }

    /**
     * Operation names mirror the ones the frontend's {@code useCanPerform} hook queries. Kept
     * stable across versions so customer dashboards can pin to specific operation strings if they
     * ever query the endpoint directly.
     */
    static List<String> permittedOperations(Role role) {
        List<String> ops = new ArrayList<>();
        if (role.canExercise(Role.VIEWER)) {
            ops.add("view_events");
            ops.add("view_reports");
            ops.add("view_anchors");
            ops.add("view_settings");
            ops.add("view_integrity");
            ops.add("verify_file");
        }
        if (role.canExercise(Role.OPERATOR)) {
            ops.add("run_reconcile");
            ops.add("generate_report");
            ops.add("generate_spotlight");
            ops.add("run_integrity_check");
        }
        if (role.canExercise(Role.ADMIN)) {
            ops.add("trigger_manual_anchor");
            ops.add("view_actuator");
        }
        return ops;
    }
}
