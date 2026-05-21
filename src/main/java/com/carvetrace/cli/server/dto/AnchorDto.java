/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.dto;

public record AnchorDto(
        long anchorTimeHlc,
        String chainHeadAtAnchor,
        String tsaProvider,
        long ageSeconds,
        String status,
        // v0.3 CARVETRACE.OTS.COMPLETE_ROUNDTRIP — populated only for OpenTimestamps
        // anchors whose partial proof has been upgraded into a Bitcoin block. Zero /
        // empty for RFC 3161 anchors and for OTS anchors still in PENDING state.
        long btcBlockHeight,
        String btcBlockHash,
        long btcBlockTimeUnix,
        String otsUpgradeStatus,
        // SERVICE_MODE TSA-hardening O1 — ETSI policy OID extracted from the TSA
        // signing cert at anchor time. Empty for FreeTSA / generic commercial TSAs.
        // Populated with the OID for eIDAS-qualified anchors (e.g. "0.4.0.194112.1.1"
        // for QTST) or other policy schemes. Auditor visibility into qualification
        // status WITHOUT having to re-parse the rfc3161_token DER each time.
        //
        // is_eidas_qualified is derivable :
        //   !qualificationOid.isEmpty() && qualificationOid.startsWith("0.4.0.194112.")
        String qualificationOid) {}
