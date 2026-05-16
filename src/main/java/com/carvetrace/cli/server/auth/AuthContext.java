/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.auth;

import com.carvetrace.cli.server.auth.AuthHeaderFilter.AuthenticatedPrincipal;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * Static lookups against the current SecurityContext. Lets controllers pull the resolved {@link
 * Role} + username for audit logging without dragging the full Authentication API into every
 * method.
 */
public final class AuthContext {

    private AuthContext() {}

    public static Role currentRole() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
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

    public static String currentUser() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth == null ? "" : auth.getName();
    }
}
