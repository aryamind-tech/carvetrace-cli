/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.cli.server.error;

import jakarta.validation.ConstraintViolationException;
import java.io.IOException;
import java.net.URI;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * RFC 7807 Problem Details for all REST controllers. Bad request →
 * 400, not found → 404, unexpected → 500 with a sanitized message
 * (full stack trace goes to logs only).
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger LOG = LoggerFactory.getLogger(GlobalExceptionHandler.class);
    private static final String TYPE_PREFIX = "https://carvetrace.com/errors/";

    @ExceptionHandler(NotFoundException.class)
    public ProblemDetail notFound(NotFoundException e) {
        ProblemDetail p = ProblemDetail.forStatusAndDetail(HttpStatus.NOT_FOUND, e.getMessage());
        p.setType(URI.create(TYPE_PREFIX + "not-found"));
        p.setTitle("Resource not found");
        return p;
    }

    @ExceptionHandler({IllegalArgumentException.class, ConstraintViolationException.class,
            MethodArgumentNotValidException.class})
    public ProblemDetail badRequest(Exception e) {
        ProblemDetail p = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, e.getMessage());
        p.setType(URI.create(TYPE_PREFIX + "bad-request"));
        p.setTitle("Bad request");
        return p;
    }

    @ExceptionHandler(IOException.class)
    public ProblemDetail io(IOException e) {
        LOG.warn("IO error", e);
        ProblemDetail p = ProblemDetail.forStatusAndDetail(
                HttpStatus.INTERNAL_SERVER_ERROR,
                "I/O error reading from the chain store: " + e.getMessage());
        p.setType(URI.create(TYPE_PREFIX + "io"));
        p.setTitle("I/O error");
        return p;
    }

    @ExceptionHandler(Exception.class)
    public ProblemDetail generic(Exception e) {
        LOG.error("Unhandled error", e);
        ProblemDetail p = ProblemDetail.forStatusAndDetail(
                HttpStatus.INTERNAL_SERVER_ERROR,
                "Server error: " + e.getClass().getSimpleName());
        p.setType(URI.create(TYPE_PREFIX + "internal"));
        p.setTitle("Internal server error");
        return p;
    }
}
