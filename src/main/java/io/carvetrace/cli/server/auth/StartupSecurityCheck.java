/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.auth;

import io.carvetrace.cli.server.config.CarveTraceProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.event.ApplicationStartedEvent;
import org.springframework.context.ApplicationListener;
import org.springframework.stereotype.Component;

/**
 * Refuses to keep the server running when it is bound to a non-loopback address with RBAC disabled
 * and no explicit operator opt-out. The default failure path is loud + exits with code 1 so the
 * misconfiguration is obvious to the deployer.
 *
 * <p>This is the {@code SHIP} hard rule : "Bind to 0.0.0.0 without proxy auth detected must refuse
 * to start."
 */
@Component
public class StartupSecurityCheck implements ApplicationListener<ApplicationStartedEvent> {

    private static final Logger LOG = LoggerFactory.getLogger(StartupSecurityCheck.class);

    private final CarveTraceProperties props;
    private final RbacProperties rbac;

    /** Hook overridden in tests so we don't actually tear the JVM down. */
    java.util.function.IntConsumer exitHandler = code -> System.exit(code);

    public StartupSecurityCheck(CarveTraceProperties props, RbacProperties rbac) {
        this.props = props;
        this.rbac = rbac;
    }

    @Override
    public void onApplicationEvent(ApplicationStartedEvent event) {
        // v0.2.3 — surface the parsed RBAC mapping at startup so operators can
        // sanity-check the YAML/JSON binding without having to scrape audit
        // logs. Empty here means "you set up role-mappings but it didn't
        // bind" — usually a typo in the property path.
        LOG.info(
                "StartupSecurityCheck : rbac.enabled={} header-source={} role-mappings={}",
                rbac.isEnabled(),
                rbac.getHeaderSource(),
                rbac.getRoleMappings() == null ? "(null)" : rbac.getRoleMappings());
        String bind = props.getServerBind();
        boolean loopback =
                bind == null
                        || bind.equals("127.0.0.1")
                        || bind.equals("localhost")
                        || bind.equals("::1")
                        || bind.equals("0:0:0:0:0:0:0:1");

        if (loopback) {
            LOG.info(
                    "StartupSecurityCheck : loopback bind ({}), RBAC enabled={}",
                    bind,
                    rbac.isEnabled());
            return;
        }
        if (rbac.isEnabled()) {
            LOG.info(
                    "StartupSecurityCheck : public bind ({}), RBAC enabled — proxy "
                            + "expected to inject {} authentication headers.",
                    bind,
                    rbac.getHeaderSource());
            return;
        }
        if (props.isAcceptNoAuth()) {
            LOG.warn(
                    "StartupSecurityCheck : public bind ({}) with RBAC disabled and "
                            + "--i-accept-no-auth set. DANGEROUS — every request will be "
                            + "treated as ADMIN. Use ONLY for short-lived testing.",
                    bind);
            return;
        }

        LOG.error("====================================================================");
        LOG.error("REFUSING TO START : Server bound to {} with RBAC disabled.", bind);
        LOG.error("");
        LOG.error("For production deployment, use one of these patterns :");
        LOG.error("  1. Bind to 127.0.0.1 — local access only.");
        LOG.error("  2. Enable RBAC + run behind an auth proxy. See");
        LOG.error(
                "     docs/auth-deployment-guide.md for oauth2-proxy / Traefik / nginx examples.");
        LOG.error("  3. Explicitly opt out with --i-accept-no-auth (DANGEROUS, dev only).");
        LOG.error("====================================================================");

        int code = SpringApplication.exit(event.getApplicationContext(), () -> 1);
        exitHandler.accept(code == 0 ? 1 : code);
    }
}
