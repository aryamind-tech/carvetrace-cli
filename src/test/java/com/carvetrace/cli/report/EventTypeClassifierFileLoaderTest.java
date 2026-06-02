/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.cli.report;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.carvetrace.verify.article12.classifier.EventTypeClassifier;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EventTypeClassifierFileLoaderTest {

    @Test
    void load_registry_from_json_file(@TempDir Path tmp) throws Exception {
        Path registry = tmp.resolve("registry.json");
        Files.writeString(
                registry,
                "{\n"
                        + "  \"0100000000000000000000000000000000000000000000000000000000000000\":"
                        + " \"foo.v1\",\n"
                        + "  \"0200000000000000000000000000000000000000000000000000000000000000\":"
                        + " \"bar.v2\"\n"
                        + "}");
        EventTypeClassifier c = EventTypeClassifierFileLoader.loadRegistry(registry);
        byte[] h1 = new byte[32];
        h1[0] = 1;
        byte[] h2 = new byte[32];
        h2[0] = 2;
        assertEquals("foo.v1", c.classify(h1, new byte[0]));
        assertEquals("bar.v2", c.classify(h2, new byte[0]));
    }

    @Test
    void load_registry_missing_file_returns_default() throws Exception {
        EventTypeClassifier c =
                EventTypeClassifierFileLoader.loadRegistry(Path.of("/no/such/file.json"));
        assertEquals(EventTypeClassifier.DEFAULT, c);
    }
}
