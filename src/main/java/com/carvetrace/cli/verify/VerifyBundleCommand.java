/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.verify;

import com.carvetrace.verify.bundle.BundleVerificationResult;
import com.carvetrace.verify.bundle.BundleVerifier;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — {@code carvetrace verify-bundle &lt;zip&gt;} CLI verb.
 *
 * <p>Independent verifier for v0.4 evidence bundles. Delegates to {@link
 * com.carvetrace.verify.bundle.BundleVerifier} (in {@code carvetrace-verify}, which preserves the
 * chain-free invariant — see Q4 dependency check).
 *
 * <p>Exit codes : 0 = VERIFIED, 2 = FAILED (signature, file hash, or manifest mismatch), 3 = file
 * error (ZIP unreadable, public key absent, etc.).
 */
@Command(
        name = "verify-bundle",
        description =
                "Verify a v0.4 evidence bundle ZIP. Validates the manifest signature against the"
                        + " producer's public key + every declared file's SHA-256. Exit 0 ="
                        + " VERIFIED, 2 = FAILED, 3 = file error.",
        mixinStandardHelpOptions = true)
public final class VerifyBundleCommand implements Callable<Integer> {

    @Spec CommandLine.Model.CommandSpec spec;

    @Parameters(index = "0", description = "Path to the bundle ZIP.")
    Path bundleZip;

    @Option(
            names = "--public-key",
            required = true,
            description =
                    "Producer's X.509 SubjectPublicKeyInfo PEM. Typically read from the bundle's"
                            + " own verification/public-key.pem after extracting.")
    Path publicKey;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();
        try {
            String pem = Files.readString(publicKey);
            PublicKey pk = BundleVerifier.loadPublicKeyPem(pem);
            BundleVerificationResult result = BundleVerifier.verify(bundleZip, pk);
            out.println("=== CarveTrace Bundle Verification — " + bundleZip + " ===");
            out.println();
            out.print(result.renderSummary());
            return result.overallVerified() ? 0 : 2;
        } catch (java.io.IOException ioe) {
            err.println("I/O error : " + ioe.getMessage());
            return 3;
        } catch (Exception e) {
            err.println("unexpected error : " + e.getMessage());
            return 3;
        }
    }
}
