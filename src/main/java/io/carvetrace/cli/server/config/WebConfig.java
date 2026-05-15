/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.config;

import java.io.IOException;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.resource.PathResourceResolver;

/**
 * Serves the embedded React SPA from {@code classpath:/static/} (bundled into
 * the fat JAR by {@code frontend-maven-plugin} at build time).
 *
 * <p>The {@link SpaPathResourceResolver} falls back to {@code index.html} for
 * any path that doesn't resolve to a real static asset so client-side React
 * Router routing works: {@code /events/abc123} loads {@code index.html},
 * React Router takes over.
 */
@Configuration
public class WebConfig implements WebMvcConfigurer {

    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        registry.addResourceHandler("/**")
                .addResourceLocations("classpath:/static/")
                .resourceChain(true)
                .addResolver(new SpaPathResourceResolver());
    }

    private static final class SpaPathResourceResolver extends PathResourceResolver {
        private final Resource index = new ClassPathResource("/static/index.html");

        @Override
        protected Resource getResource(String resourcePath, Resource location)
                throws IOException {
            // Never SPA-route server endpoints. Without this guard the
            // WelcomePageHandlerMapping returns index.html for /actuator/**.
            if (resourcePath.startsWith("api/")
                    || resourcePath.startsWith("actuator/")
                    || resourcePath.startsWith("ws/")) {
                return null;
            }
            Resource requested = location.createRelative(resourcePath);
            if (requested.exists() && requested.isReadable()) {
                return requested;
            }
            // SPA fallback: any other non-asset path returns index.html so
            // React Router can take over.
            return index.exists() ? index : null;
        }
    }
}
