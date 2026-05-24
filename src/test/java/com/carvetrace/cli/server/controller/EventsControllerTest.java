/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.controller;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.carvetrace.cli.server.dto.EventDetailDto;
import com.carvetrace.cli.server.dto.EventSummaryDto;
import com.carvetrace.cli.server.dto.PageResultDto;
import com.carvetrace.cli.server.service.EventQueryService;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = EventsController.class)
@org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc(addFilters = false)
class EventsControllerTest {

    @Autowired MockMvc mvc;
    @MockBean EventQueryService service;

    @Test
    void GET_events_returns_page() throws Exception {
        EventSummaryDto s =
                new EventSummaryDto("h", "p", 0L, 1L, "tx_created", "schema-h", "{...}");
        when(service.page(any(), anyInt(), any(), any(), any()))
                .thenReturn(new PageResultDto<>(List.of(s), null, false));

        mvc.perform(get("/api/v1/events?limit=10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].hash").value("h"))
                .andExpect(jsonPath("$.hasMore").value(false));
    }

    @Test
    void GET_events_by_hash_returns_detail() throws Exception {
        when(service.byHash("abc"))
                .thenReturn(
                        new EventDetailDto(
                                "abc",
                                "p",
                                0L,
                                1L,
                                "tx_created",
                                "schema-h",
                                "fp",
                                "sig",
                                "payload",
                                "{...}",
                                java.util.List.of(),
                                null,
                                null,
                                null,
                                null,
                                null,
                                null,
                                true));

        mvc.perform(get("/api/v1/events/abc"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hash").value("abc"))
                .andExpect(jsonPath("$.producerKeyFingerprint").value("fp"));
    }
}
