/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.service;

import com.carvetrace.cli.crypto.PemKeyLoader;
import com.carvetrace.cli.server.config.CarveTraceProperties;
import com.carvetrace.cli.server.dto.IntegrityResultDto;
import com.carvetrace.cli.server.persistence.EnvelopeLogReader;
import com.carvetrace.protocol.event.CarveEvent;
import com.carvetrace.protocol.event.EventHash;
import com.carvetrace.verify.chain.ChainVerificationResult;
import com.carvetrace.verify.chain.ChainVerifier;
import java.io.IOException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;

/**
 * Server-side counterpart to the starter's {@code ChainIntegrityChecker}. Opens the envelope log
 * via {@link EnvelopeLogReader}, walks it via {@link ChainVerifier}, and caches the last result in
 * memory.
 *
 * <p>The CLI server does not depend on the {@code carvetrace-sdk-spring-boot-starter}, so this
 * service is a parallel — not shared — implementation. They both depend on the same {@link
 * ChainVerifier} from {@code carvetrace-verify}.
 */
@Service
public class IntegrityService {

    private static final Logger LOG = LoggerFactory.getLogger(IntegrityService.class);

    private final CarveTraceProperties props;
    private final AtomicReference<IntegrityResultDto> last =
            new AtomicReference<>(IntegrityResultDto.pending());

    public IntegrityService(CarveTraceProperties props) {
        this.props = props;
    }

    /**
     * Eagerly verify the chain on startup, fire-and-forget. Without this, the cached {@link #last}
     * stays at {@code IntegrityResultDto.pending()} until an OPERATOR/ADMIN visits the dashboard
     * and triggers a manual check — a VIEWER landing first sees a "PENDING" badge even on a
     * known-good chain. The check runs on a non-Tomcat thread so it doesn't delay readiness ; on a
     * 1M-event chain the walk completes in seconds, and only the first /integrity read during that
     * window may still see PENDING (acceptable).
     *
     * <p>Listens to {@link ApplicationReadyEvent} (not {@code @PostConstruct}) so the data path is
     * in its final state when the check runs.
     */
    @EventListener(ApplicationReadyEvent.class)
    public void onStartup() {
        CompletableFuture.runAsync(
                () -> {
                    try {
                        IntegrityResultDto r = runCheck();
                        LOG.info(
                                "Startup integrity check : status={} events={} elapsedMs={}",
                                r.status(),
                                r.eventsChecked(),
                                r.durationMillis());
                    } catch (RuntimeException e) {
                        LOG.warn(
                                "Startup integrity check failed (cached as ERROR) : {}",
                                e.toString());
                    }
                });
    }

    public IntegrityResultDto last() {
        return last.get();
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public IntegrityResultDto runCheck() {
        Instant startedAt = Instant.now();
        long start = System.nanoTime();
        try (EnvelopeLogReader reader = new EnvelopeLogReader(Path.of(props.getDataPath()))) {
            Iterator<CarveEvent> it = reader.iterator();
            // CARVETRACE.FORGEABILITY Phase A — route through verifyAuthenticated when the
            // operator wired a public-key path in CarveTraceProperties. The "PASS" status is
            // suffixed (AUTHENTICATED) vs (HASH-ONLY) so the dashboard never displays a bare
            // PASS that doesn't include per-event producer-signature validation.
            String publicKeyPath = props.getPublicKeyPath();
            boolean authenticated = publicKeyPath != null && !publicKeyPath.isBlank();
            ChainVerificationResult vr;
            if (authenticated) {
                PublicKey pk = PemKeyLoader.loadPublic(Path.of(publicKeyPath));
                byte[] producerFp = sha256(pk.getEncoded());
                Function<byte[], PublicKey> resolver =
                        fp -> java.util.Arrays.equals(fp, producerFp) ? pk : null;
                vr = ChainVerifier.verifyAuthenticated(it, EventHash.GENESIS, resolver);
            } else {
                vr = ChainVerifier.verify(it, EventHash.GENESIS);
            }
            Duration d = Duration.ofNanos(System.nanoTime() - start);
            if (vr instanceof ChainVerificationResult.Verified v) {
                String status = authenticated ? "PASS (AUTHENTICATED)" : "PASS (HASH-ONLY)";
                IntegrityResultDto r =
                        new IntegrityResultDto(
                                status, startedAt, v.eventCount(), d.toMillis(), -1, null);
                last.set(r);
                return r;
            }
            ChainVerificationResult.Failed f = (ChainVerificationResult.Failed) vr;
            IntegrityResultDto r =
                    new IntegrityResultDto(
                            "FAIL",
                            startedAt,
                            f.eventIndex(),
                            d.toMillis(),
                            f.eventIndex(),
                            f.reason());
            last.set(r);
            return r;
        } catch (IOException | RuntimeException e) {
            Duration d = Duration.ofNanos(System.nanoTime() - start);
            IntegrityResultDto r =
                    new IntegrityResultDto(
                            "ERROR",
                            startedAt,
                            0,
                            d.toMillis(),
                            -1,
                            e.getClass().getSimpleName() + ": " + e.getMessage());
            last.set(r);
            return r;
        }
    }
}
