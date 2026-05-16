/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.auth;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.access.AccessDeniedHandlerImpl;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Wires Spring Security with the reverse-proxy header filter. Stateless (no session), CSRF disabled
 * (the API is read by the SPA which is served same-origin and never holds session cookies),
 * method-level {@code @PreAuthorize} enabled.
 *
 * <p>Authorization matrix lives on each controller method ; the chain configured here only declares
 * the coarse public/authenticated split : static SPA assets + actuator health are public,
 * everything under {@code /api/v1/**} requires an authenticated principal (which the filter
 * populates from headers).
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
@EnableConfigurationProperties({RbacProperties.class, AuthProperties.class})
public class AuthHeaderConfiguration {

    @Bean
    public AuthHeaderFilter authHeaderFilter(RbacProperties rbac, AuditLogger audit) {
        return new AuthHeaderFilter(rbac, audit);
    }

    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http, AuthHeaderFilter authHeaderFilter) throws Exception {
        http.csrf(csrf -> csrf.disable())
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(
                        authz ->
                                authz
                                        // Liveness probe is always public — Kubernetes / Docker
                                        // need it.
                                        .requestMatchers("/actuator/health", "/actuator/health/**")
                                        .permitAll()
                                        // SPA static assets — anyone can pull index.html ; the auth
                                        // check
                                        // happens when the SPA fires its first /api/v1/auth/me
                                        // request.
                                        .requestMatchers(
                                                "/",
                                                "/index.html",
                                                "/favicon.ico",
                                                "/assets/**",
                                                "/static/**")
                                        .permitAll()
                                        // Auth introspection — needs authentication so the SPA can
                                        // render
                                        // the right buttons ; the filter will have populated the
                                        // principal.
                                        .requestMatchers("/api/v1/auth/me")
                                        .authenticated()
                                        // All other actuator endpoints require ADMIN.
                                        .requestMatchers("/actuator/**")
                                        .hasRole(Role.ADMIN.name())
                                        // Domain APIs : authentication required, fine-grained role
                                        // check
                                        // lives on each controller method via @PreAuthorize.
                                        .requestMatchers("/api/**")
                                        .authenticated()
                                        // Everything else (SPA client-side routes that haven't
                                        // matched yet)
                                        // is served by the SPA fallback — let it through, the
                                        // resource
                                        // resolver returns index.html.
                                        .anyRequest()
                                        .permitAll())
                .addFilterBefore(authHeaderFilter, UsernamePasswordAuthenticationFilter.class)
                .exceptionHandling(
                        eh ->
                                eh.authenticationEntryPoint(
                                                new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED))
                                        .accessDeniedHandler(accessDeniedHandler()));
        return http.build();
    }

    /**
     * Default Spring impl is fine — it sets the 403 status. The detailed RFC 7807 body is produced
     * by {@link com.carvetrace.cli.server.error.GlobalExceptionHandler} which catches {@code
     * AccessDeniedException} thrown by {@code @PreAuthorize}.
     */
    private static AccessDeniedHandler accessDeniedHandler() {
        AccessDeniedHandlerImpl impl = new AccessDeniedHandlerImpl();
        return impl;
    }
}
