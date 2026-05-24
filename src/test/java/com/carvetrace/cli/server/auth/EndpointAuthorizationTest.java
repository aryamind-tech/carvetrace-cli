/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.auth;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.controller.AnchorController;
import com.carvetrace.cli.server.controller.ChainController;
import com.carvetrace.cli.server.controller.EventsController;
import com.carvetrace.cli.server.controller.ProveEventController;
import com.carvetrace.cli.server.controller.ReconcileController;
import com.carvetrace.cli.server.controller.ReportController;
import com.carvetrace.cli.server.controller.SettingsController;
import com.carvetrace.cli.server.controller.VerifyController;
import com.carvetrace.cli.server.dto.ChainStatusDto;
import com.carvetrace.cli.server.dto.EventSummaryDto;
import com.carvetrace.cli.server.dto.PageResultDto;
import com.carvetrace.cli.server.dto.ReconcileJobDto;
import com.carvetrace.cli.server.dto.ReportJobDto;
import com.carvetrace.cli.server.dto.SpotlightProofDto;
import com.carvetrace.cli.server.dto.VerifyResultDto;
import com.carvetrace.cli.server.error.GlobalExceptionHandler;
import com.carvetrace.cli.server.service.AnchorQueryService;
import com.carvetrace.cli.server.service.ChainStatusService;
import com.carvetrace.cli.server.service.EventQueryService;
import com.carvetrace.cli.server.service.ProducerKeyService;
import com.carvetrace.cli.server.service.ReconcileJobService;
import com.carvetrace.cli.server.service.ReportJobService;
import com.carvetrace.cli.server.service.SpotlightService;
import com.carvetrace.cli.server.service.VerifyApiService;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.test.context.support.WithAnonymousUser;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Endpoint-level authorization matrix. Each test exercises a single controller method under a
 * {@link WithMockUser} role and asserts the status code the {@code @PreAuthorize} contract should
 * yield.
 *
 * <p>{@code @WithMockUser} populates {@code TestSecurityContextHolder} which the method-security
 * advisor reads regardless of {@code addFilters} value ; the live filter chain is exercised
 * separately by {@link AuthHeaderFilterTest}.
 */
@WebMvcTest(
        controllers = {
            EventsController.class,
            ChainController.class,
            VerifyController.class,
            ReconcileController.class,
            ReportController.class,
            ProveEventController.class,
            AnchorController.class,
            SettingsController.class
        })
@Import({GlobalExceptionHandler.class, TestMethodSecurityConfig.class})
@AutoConfigureMockMvc(addFilters = false)
class EndpointAuthorizationTest {

    @Autowired MockMvc mvc;

    @MockBean EventQueryService eventQuery;
    @MockBean ChainStatusService chainStatus;
    @MockBean VerifyApiService verifyApi;
    @MockBean ReconcileJobService reconcileService;
    @MockBean ReportJobService reportService;
    @MockBean SpotlightService spotlightService;
    @MockBean AnchorQueryService anchorQuery;
    @MockBean ProducerKeyService producerKey;
    @MockBean CarveTraceProperties props;
    @MockBean AuditLogger audit;

    // ---- /api/v1/events (VIEWER) ----

    @Test
    @WithMockUser(roles = "VIEWER")
    void events_list_VIEWER_200() throws Exception {
        Mockito.when(
                        eventQuery.page(
                                Mockito.any(),
                                Mockito.anyInt(),
                                Mockito.any(),
                                Mockito.any(),
                                Mockito.any()))
                .thenReturn(new PageResultDto<EventSummaryDto>(List.of(), null, false));
        mvc.perform(get("/api/v1/events")).andExpect(status().isOk());
    }

    @Test
    @WithAnonymousUser
    void events_list_anonymous_403() throws Exception {
        mvc.perform(get("/api/v1/events")).andExpect(status().isForbidden());
    }

    /**
     * End-to-end coverage for Bug 1 (Phase 7 fix) : an ADMIN user must be able to hit a VIEWER
     * endpoint. The role tuple mirrors what {@link AuthHeaderFilter#setAuthentication} grants in
     * production for an ADMIN user — ROLE_VIEWER + ROLE_OPERATOR + ROLE_ADMIN.
     */
    @Test
    @WithMockUser(roles = {"VIEWER", "OPERATOR", "ADMIN"})
    void events_list_ADMIN_200() throws Exception {
        Mockito.when(
                        eventQuery.page(
                                Mockito.any(),
                                Mockito.anyInt(),
                                Mockito.any(),
                                Mockito.any(),
                                Mockito.any()))
                .thenReturn(new PageResultDto<EventSummaryDto>(List.of(), null, false));
        mvc.perform(get("/api/v1/events")).andExpect(status().isOk());
    }

    /** End-to-end : OPERATOR can also reach VIEWER endpoints. */
    @Test
    @WithMockUser(roles = {"VIEWER", "OPERATOR"})
    void events_list_OPERATOR_200() throws Exception {
        Mockito.when(
                        eventQuery.page(
                                Mockito.any(),
                                Mockito.anyInt(),
                                Mockito.any(),
                                Mockito.any(),
                                Mockito.any()))
                .thenReturn(new PageResultDto<EventSummaryDto>(List.of(), null, false));
        mvc.perform(get("/api/v1/events")).andExpect(status().isOk());
    }

    /**
     * End-to-end coverage for Bug 3 (Phase 7 fix) : an authenticated user whose groups didn't map
     * to any role has Role.NONE and zero {@code ROLE_*} authorities.
     * {@code @PreAuthorize("hasRole('VIEWER')")} must reject with 403, not 401.
     */
    @Test
    @WithNoneRole
    void events_list_NONE_role_403() throws Exception {
        mvc.perform(get("/api/v1/events")).andExpect(status().isForbidden());
    }

    // ---- /api/v1/chain/status (VIEWER) ----

    @Test
    @WithMockUser(roles = "VIEWER")
    void chain_status_VIEWER_200() throws Exception {
        Mockito.when(chainStatus.status())
                .thenReturn(new ChainStatusDto("p", 0, "h", 0L, 0L, "fp", 0L));
        mvc.perform(get("/api/v1/chain/status")).andExpect(status().isOk());
    }

    // ---- /api/v1/verify (VIEWER for the POST) ----

    @Test
    @WithMockUser(roles = "VIEWER")
    void verify_VIEWER_200() throws Exception {
        Mockito.when(verifyApi.verify(Mockito.anyString(), Mockito.any(byte[].class)))
                .thenReturn(
                        new VerifyResultDto(
                                "f",
                                "sha",
                                "pdf",
                                "VERIFIED",
                                Map.of(),
                                null,
                                Map.of(),
                                List.of()));
        MockMultipartFile f =
                new MockMultipartFile("file", "x.pdf", "application/pdf", "%PDF-1.4".getBytes());
        mvc.perform(multipart("/api/v1/verify").file(f)).andExpect(status().isOk());
    }

    // ---- /api/v1/reconcile POST (OPERATOR) ----

    @Test
    @WithMockUser(roles = "OPERATOR")
    void reconcile_submit_OPERATOR_202() throws Exception {
        Mockito.when(reconcileService.submit(Mockito.any()))
                .thenReturn(new ReconcileJobDto("j", "QUEUED", "ok", 0L, null, null, 0, null));
        mvc.perform(
                        post("/api/v1/reconcile")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        "{\"sourceType\":\"csv\",\"sourceUrl\":\"/tmp/x.csv\","
                                                + "\"txIdColumn\":\"tx_id\",\"compareColumns\":[],"
                                                + "\"piiColumns\":[]}"))
                .andExpect(status().isAccepted());
    }

    @Test
    @WithMockUser(roles = "VIEWER")
    void reconcile_submit_VIEWER_403() throws Exception {
        mvc.perform(
                        post("/api/v1/reconcile")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(
                                        "{\"sourceType\":\"csv\",\"sourceUrl\":\"/tmp/x.csv\","
                                                + "\"txIdColumn\":\"tx_id\",\"compareColumns\":[],"
                                                + "\"piiColumns\":[]}"))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(roles = "VIEWER")
    void reconcile_history_VIEWER_200() throws Exception {
        Mockito.when(reconcileService.history()).thenReturn(List.of());
        mvc.perform(get("/api/v1/reconcile/history")).andExpect(status().isOk());
    }

    // ---- /api/v1/reports POST (OPERATOR) ----

    @Test
    @WithMockUser(roles = "OPERATOR")
    void report_submit_OPERATOR_202() throws Exception {
        Mockito.when(reportService.submit(Mockito.any()))
                .thenReturn(new ReportJobDto("j", "QUEUED", "json", null, null, 0L, null, "q"));
        mvc.perform(
                        post("/api/v1/reports")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"format\":\"json\"}"))
                .andExpect(status().isAccepted());
    }

    @Test
    @WithMockUser(roles = "VIEWER")
    void report_submit_VIEWER_403() throws Exception {
        mvc.perform(
                        post("/api/v1/reports")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"format\":\"json\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(roles = "VIEWER")
    void report_history_VIEWER_200() throws Exception {
        Mockito.when(reportService.history()).thenReturn(List.of());
        mvc.perform(get("/api/v1/reports/history")).andExpect(status().isOk());
    }

    // ---- /api/v1/prove-event POST (OPERATOR) ----

    @Test
    @WithMockUser(roles = "OPERATOR")
    void prove_event_submit_OPERATOR_202() throws Exception {
        Mockito.when(spotlightService.submit(Mockito.anyString(), Mockito.anyString()))
                .thenReturn(
                        new SpotlightProofDto(
                                "j",
                                "COMPLETED",
                                "h",
                                "t",
                                "md",
                                1L,
                                "/api/v1/prove-event/j/download",
                                null));
        mvc.perform(
                        post("/api/v1/prove-event")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"txId\":\"t-1\",\"format\":\"md\"}"))
                .andExpect(status().isAccepted());
    }

    @Test
    @WithMockUser(roles = "VIEWER")
    void prove_event_submit_VIEWER_403() throws Exception {
        mvc.perform(
                        post("/api/v1/prove-event")
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"txId\":\"t-1\",\"format\":\"md\"}"))
                .andExpect(status().isForbidden());
    }

    // ---- /api/v1/anchors (VIEWER) — ANCHOR_SIMPLIFICATION removed the manual POST endpoint ----

    @Test
    @WithMockUser(roles = "VIEWER")
    void anchors_list_VIEWER_200() throws Exception {
        Mockito.when(anchorQuery.list()).thenReturn(List.of());
        mvc.perform(get("/api/v1/anchors")).andExpect(status().isOk());
    }

    @Test
    @WithMockUser(roles = "ADMIN")
    void anchors_manual_endpoint_removed() throws Exception {
        // The /manual POST was deleted ; any non-2xx outcome is acceptable.
        int status =
                mvc.perform(post("/api/v1/anchors/manual")).andReturn().getResponse().getStatus();
        org.junit.jupiter.api.Assertions.assertTrue(
                status >= 400 && status < 600,
                "expected non-2xx for removed endpoint, got " + status);
    }

    // ---- /api/v1/settings (VIEWER) ----

    @Test
    @WithMockUser(roles = "VIEWER")
    void settings_VIEWER_200() throws Exception {
        mvc.perform(get("/api/v1/settings")).andExpect(status().isOk());
    }

    @Test
    @WithAnonymousUser
    void settings_anonymous_403() throws Exception {
        mvc.perform(get("/api/v1/settings")).andExpect(status().isForbidden());
    }
}
