/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;

/**
 * USER.REPORT.UPGRADE.V2 D6 — mock RFC 3161 TSA server used to exercise the {@code
 * --tsa-anchor-now} success path of {@code carvetrace report} in tests, without depending on
 * external services like DigiCert / Sectigo.
 *
 * <p>Self-contained — builds its own RSA cert with the {@code id-kp-timeStamping} EKU, runs a tiny
 * JDK {@link HttpServer} on an ephemeral port, and signs every incoming TimeStampRequest with a
 * fixed gen-time. Close the returned instance to free the port.
 */
public final class MockTsaHttpServer implements AutoCloseable {

    private final HttpServer server;
    private final int port;

    private MockTsaHttpServer(HttpServer server, int port) {
        this.server = server;
        this.port = port;
    }

    public int port() {
        return port;
    }

    public String url() {
        return "http://127.0.0.1:" + port + "/tsa";
    }

    public static MockTsaHttpServer start() throws Exception {
        // Build the cert + token generator first so any failure surfaces before binding the port.
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        X500Name subject = new X500Name("CN=carvetrace-mock-tsa, O=CarveTrace Test");
        Instant now = Instant.parse("2026-05-17T00:00:00Z");
        Instant notBefore = now.minus(Duration.ofDays(1));
        Instant notAfter = now.plus(Duration.ofDays(365));
        X509v3CertificateBuilder cb =
                new JcaX509v3CertificateBuilder(
                        subject,
                        BigInteger.valueOf(System.nanoTime()),
                        Date.from(notBefore),
                        Date.from(notAfter),
                        subject,
                        kp.getPublic());
        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        cb.addExtension(
                Extension.subjectKeyIdentifier,
                false,
                ext.createSubjectKeyIdentifier(kp.getPublic()));
        cb.addExtension(
                Extension.extendedKeyUsage,
                true,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        X509CertificateHolder holder =
                cb.build(new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate()));
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(holder);

        DigestCalculatorProvider dcp = new JcaDigestCalculatorProviderBuilder().build();
        TimeStampTokenGenerator tokenGen =
                new TimeStampTokenGenerator(
                        new JcaSimpleSignerInfoGeneratorBuilder()
                                .build("SHA256withRSA", kp.getPrivate(), cert),
                        dcp.get(new AlgorithmIdentifier(TSPAlgorithms.SHA256)),
                        new ASN1ObjectIdentifier("1.2.3.4.5"));
        tokenGen.addCertificates(
                new org.bouncycastle.util.CollectionStore<>(java.util.List.of(holder)));

        HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        http.createContext(
                "/tsa",
                exchange -> {
                    try {
                        byte[] reqBytes = exchange.getRequestBody().readAllBytes();
                        TimeStampRequest req = new TimeStampRequest(reqBytes);
                        TimeStampResponseGenerator respGen =
                                new TimeStampResponseGenerator(tokenGen, TSPAlgorithms.ALLOWED);
                        byte[] respBytes =
                                respGen.generate(
                                                req,
                                                BigInteger.valueOf(System.nanoTime()),
                                                Date.from(now))
                                        .getEncoded();
                        exchange.getResponseHeaders()
                                .add("Content-Type", "application/timestamp-reply");
                        exchange.sendResponseHeaders(200, respBytes.length);
                        try (OutputStream os = exchange.getResponseBody()) {
                            os.write(respBytes);
                        }
                    } catch (Exception e) {
                        exchange.sendResponseHeaders(500, 0);
                        try (OutputStream os = exchange.getResponseBody()) {
                            os.write(e.getMessage().getBytes());
                        }
                    } finally {
                        exchange.close();
                    }
                });
        http.start();
        return new MockTsaHttpServer(http, http.getAddress().getPort());
    }

    @Override
    public void close() {
        server.stop(0);
    }

    // Keep imports referenced even if not all are touched in helpers.
    @SuppressWarnings("unused")
    private static AttributeTable unused() {
        return null;
    }
}
