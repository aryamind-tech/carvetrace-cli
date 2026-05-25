/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.auth.AuthProperties;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = AuthController.class)
@AutoConfigureMockMvc(addFilters = false)
@org.springframework.context.annotation.Import(
        com.carvetrace.cli.server.auth.TestMethodSecurityConfig.class)
class AuthControllerTest {

    @Autowired MockMvc mvc;
    @MockBean AuthProperties authProps;

    @Test
    @WithMockUser(username = "alice", roles = "ADMIN")
    void GET_auth_me_returns_admin_permitted_operations() throws Exception {
        org.mockito.Mockito.when(authProps.getSignInUrl()).thenReturn("/oauth2/sign_in");
        mvc.perform(get("/api/v1/auth/me"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice"))
                .andExpect(jsonPath("$.role").value("ADMIN"))
                .andExpect(
                        jsonPath(
                                "$.permittedOperations",
                                org.hamcrest.Matchers.hasItems(
                                        "view_events",
                                        "verify_file",
                                        "generate_report",
                                        "generate_spotlight",
                                        "trigger_manual_anchor",
                                        "view_actuator")));
    }

    @Test
    @WithMockUser(username = "bob", roles = "VIEWER")
    void GET_auth_me_for_VIEWER_only_returns_read_permissions() throws Exception {
        org.mockito.Mockito.when(authProps.getSignInUrl()).thenReturn("/oauth2/sign_in");
        mvc.perform(get("/api/v1/auth/me"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("VIEWER"))
                .andExpect(
                        jsonPath(
                                "$.permittedOperations",
                                org.hamcrest.Matchers.hasItem("view_events")))
                .andExpect(
                        jsonPath(
                                "$.permittedOperations",
                                org.hamcrest.Matchers.not(
                                        org.hamcrest.Matchers.hasItem("generate_report"))))
                .andExpect(
                        jsonPath(
                                "$.permittedOperations",
                                org.hamcrest.Matchers.not(
                                        org.hamcrest.Matchers.hasItem("trigger_manual_anchor"))));
    }

    @Test
    @WithMockUser(username = "carol", roles = "OPERATOR")
    void GET_auth_me_for_OPERATOR_includes_generation_but_not_admin_ops() throws Exception {
        org.mockito.Mockito.when(authProps.getSignInUrl()).thenReturn("/oauth2/sign_in");
        mvc.perform(get("/api/v1/auth/me"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("OPERATOR"))
                .andExpect(
                        jsonPath(
                                "$.permittedOperations",
                                org.hamcrest.Matchers.hasItem("generate_report")))
                .andExpect(
                        jsonPath(
                                "$.permittedOperations",
                                org.hamcrest.Matchers.not(
                                        org.hamcrest.Matchers.hasItem("trigger_manual_anchor"))));
    }

    /**
     * Phase B regression guard : the reconcile feature was removed in v0.4. The {@code
     * run_reconcile} permission must never reappear in any role tier — assert against ADMIN (the
     * highest tier ; if absent there, absent everywhere).
     */
    @Test
    @WithMockUser(username = "alice", roles = "ADMIN")
    void GET_auth_me_must_not_expose_run_reconcile_permission() throws Exception {
        org.mockito.Mockito.when(authProps.getSignInUrl()).thenReturn("/oauth2/sign_in");
        mvc.perform(get("/api/v1/auth/me"))
                .andExpect(status().isOk())
                .andExpect(
                        jsonPath(
                                "$.permittedOperations",
                                org.hamcrest.Matchers.not(
                                        org.hamcrest.Matchers.hasItem("run_reconcile"))));
    }

    /** AUDIT.FIX G.2 : signInUrl default ships as /oauth2/sign_in for backward-compat. */
    @Test
    @WithMockUser(username = "alice", roles = "ADMIN")
    void me_returns_default_sign_in_url() throws Exception {
        org.mockito.Mockito.when(authProps.getSignInUrl()).thenReturn("/oauth2/sign_in");
        mvc.perform(get("/api/v1/auth/me"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.signInUrl").value("/oauth2/sign_in"));
    }

    /** AUDIT.FIX G.2 : operator can override signInUrl via carvetrace.auth.sign-in-url. */
    @Test
    @WithMockUser(username = "alice", roles = "ADMIN")
    void me_returns_configured_sign_in_url() throws Exception {
        org.mockito.Mockito.when(authProps.getSignInUrl()).thenReturn("/authelia/");
        mvc.perform(get("/api/v1/auth/me"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.signInUrl").value("/authelia/"));
    }
}
