/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.AnchorDto;
import com.carvetrace.cli.server.error.NotFoundException;
import com.carvetrace.cli.server.persistence.TsaAnchorFileReader;
import com.carvetrace.protocol.report.proto.TsaAnchor;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import org.springframework.stereotype.Service;

/**
 * Read-only enumeration of TSA anchors persisted under {@code dataDir/anchors/}. Uses {@link
 * TsaAnchorFileReader} — no synthetic {@code TsaClient} construction (the v0.2.2 pattern that built
 * a {@code noop @ localhost:0} provider just to call {@code readAll} is gone).
 */
@Service
public class AnchorQueryService {

    private static final HexFormat HEX = HexFormat.of();

    private final CarveTraceProperties props;

    public AnchorQueryService(CarveTraceProperties props) {
        this.props = props;
    }

    public List<AnchorDto> list() throws IOException {
        Path anchorsDir = Path.of(props.getDataPath()).resolve("anchors");
        List<TsaAnchor> raw = TsaAnchorFileReader.readAll(anchorsDir);
        List<AnchorDto> out = new ArrayList<>(raw.size());
        long now = System.currentTimeMillis();
        for (TsaAnchor a : raw) {
            // v0.3 — Bitcoin-upgrade fields are populated only for OpenTimestamps anchors
            // whose partial proof has been upgraded. Zero / empty for everything else.
            String btcHash =
                    a.getBtcBlockHash().isEmpty()
                            ? ""
                            : HEX.formatHex(a.getBtcBlockHash().toByteArray());
            out.add(
                    new AnchorDto(
                            a.getAnchorTimeHlc(),
                            HEX.formatHex(a.getChainHeadAtAnchor().toByteArray()),
                            a.getTsaProvider(),
                            Math.max(0L, (now - a.getAnchorTimeHlc()) / 1000),
                            "UNVERIFIED",
                            a.getBtcBlockHeight(),
                            btcHash,
                            a.getBtcBlockTimeUnix(),
                            a.getOtsUpgradeAttempts() == null ? "" : a.getOtsUpgradeAttempts(),
                            a.getQualificationOid() == null ? "" : a.getQualificationOid()));
        }
        out.sort(Comparator.comparingLong(AnchorDto::anchorTimeHlc).reversed());
        return out;
    }

    public AnchorDto latest() throws IOException {
        List<AnchorDto> all = list();
        if (all.isEmpty()) throw new NotFoundException("no anchors yet");
        return all.get(0);
    }
}
