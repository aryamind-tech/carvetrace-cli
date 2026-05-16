/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.server.cmd;

import com.carvetrace.cli.server.ServerApplication;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * {@code carvetrace serve} — start the embedded web UI server on a local port. Operator
 * distribution: ship {@code carvetrace-cli.jar} unchanged, customers run {@code java -jar
 * carvetrace-cli.jar serve --carve-data /var/lib/carvetrace}.
 *
 * <p>Binds to {@code 127.0.0.1} by default — local-only access, no network exposure. Pass {@code
 * --bind 0.0.0.0} for LAN access (deliberate operator choice).
 */
@Command(
        name = "serve",
        description = "Start the CarveTrace web UI on a local port.",
        mixinStandardHelpOptions = true)
public final class ServeCommand implements Callable<Integer> {

    @Option(names = "--port", description = "TCP port to bind (default: 8080).")
    int port = 8080;

    @Option(names = "--bind", description = "Bind address (default: 127.0.0.1 — local only).")
    String bindAddress = "127.0.0.1";

    @Option(
            names = "--carve-data",
            required = true,
            description = "Path to the producer's RocksDB data directory.")
    Path carveDataPath;

    @Option(names = "--producer-id", description = "Producer identifier (default: default).")
    String producerId = "default";

    @Option(names = "--shard-id", description = "Shard identifier (default: 0).")
    int shardId = 0;

    @Option(
            names = "--public-key",
            description = "Optional path to the producer PEM public key (for verify endpoint).")
    Path publicKeyPath;

    @Option(
            names = "--signing-key",
            description =
                    "Optional path to the producer PEM private key (PKCS#8). "
                            + "Required for the reports endpoint to emit signed canonical reports.")
    Path signingKeyPath;

    @Option(
            names = "--tsa-provider",
            arity = "0..*",
            description =
                    "TSA provider in 'name=url' form (repeatable). Required for the manual "
                            + "anchor trigger; without it /anchors/manual returns FAILED.")
    java.util.List<String> tsaProviders = new java.util.ArrayList<>();

    @Option(
            names = "--rbac-enabled",
            negatable = true,
            description =
                    "Enable role-based access control via reverse-proxy auth headers "
                            + "(default: true). When false, every request is treated as ADMIN — only "
                            + "use behind a loopback bind for local development.")
    Boolean rbacEnabled;

    @Option(
            names = "--rbac-header-source",
            description =
                    "Source of authentication headers: 'oauth2-proxy' (default), 'traefik', "
                            + "or 'custom'.")
    String rbacHeaderSource;

    @Option(
            names = "--i-accept-no-auth",
            description =
                    "DANGEROUS — allow a non-loopback bind with RBAC disabled. "
                            + "For short-lived testing only ; every request will be treated as ADMIN.")
    boolean acceptNoAuth = false;

    @Override
    public Integer call() throws Exception {
        Map<String, Object> props = new HashMap<>();
        props.put("server.port", port);
        props.put("server.address", bindAddress);
        props.put("carvetrace.data-path", carveDataPath.toAbsolutePath().toString());
        props.put("carvetrace.producer-id", producerId);
        props.put("carvetrace.shard-id", shardId);
        if (publicKeyPath != null) {
            props.put("carvetrace.public-key-path", publicKeyPath.toAbsolutePath().toString());
        }
        if (signingKeyPath != null) {
            props.put("carvetrace.signing-key-path", signingKeyPath.toAbsolutePath().toString());
        }
        if (tsaProviders != null && !tsaProviders.isEmpty()) {
            // Spring binds carvetrace.tsa-providers[0..N] from a List property
            // on CarveTraceProperties.
            for (int i = 0; i < tsaProviders.size(); i++) {
                props.put("carvetrace.tsa-providers[" + i + "]", tsaProviders.get(i));
            }
        }
        // v0.2.3 — RBAC config + the StartupSecurityCheck inputs.
        props.put("carvetrace.server-bind", bindAddress);
        props.put("carvetrace.accept-no-auth", acceptNoAuth);
        if (rbacEnabled != null) {
            props.put("carvetrace.rbac.enabled", rbacEnabled);
        }
        if (rbacHeaderSource != null && !rbacHeaderSource.isBlank()) {
            props.put("carvetrace.rbac.header-source", rbacHeaderSource);
        }
        // Quiet Spring Boot's banner; the CLI is the user surface.
        props.put("spring.main.banner-mode", "off");
        // Allow bean overriding so tests can swap fixtures.
        props.put("spring.main.allow-bean-definition-overriding", "true");
        // Static-resource caching off in dev; the cache layer is the SPA service worker
        // when one is added later (v0.3).
        props.put("spring.web.resources.cache.cachecontrol.no-cache", "true");
        // Expose the actuator endpoints the dashboard polls.
        props.put("management.endpoints.web.exposure.include", "health,info,prometheus,carvetrace");
        props.put("management.endpoint.health.access", "read-only");
        // v0.2.2 — make the prometheus endpoint explicit (enabled by default when
        // micrometer-registry-prometheus is on the classpath, but pinning the access
        // level makes the contract obvious).
        props.put("management.endpoint.prometheus.access", "read-only");

        SpringApplication app = new SpringApplication(ServerApplication.class);
        app.setDefaultProperties(props);
        ConfigurableApplicationContext ctx = app.run();

        System.out.println();
        System.out.println("  CarveTrace web UI ready.");
        System.out.printf("  → http://%s:%d/%n", bindAddress, port);
        System.out.println("  Ctrl+C to stop.");
        System.out.println();

        // Block the picocli call() so CarveTraceCli.main doesn't fall through to
        // System.exit(0), which would tear down Tomcat. The shutdown hook lets
        // SIGINT / SIGTERM close the context cleanly and release the latch.
        CountDownLatch latch = new CountDownLatch(1);
        Runtime.getRuntime()
                .addShutdownHook(
                        new Thread(
                                () -> {
                                    try {
                                        ctx.close();
                                    } catch (Exception ignored) {
                                    }
                                    latch.countDown();
                                },
                                "carvetrace-shutdown"));
        latch.await();
        return 0;
    }
}
