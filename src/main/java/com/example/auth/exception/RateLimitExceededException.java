package com.example.auth.exception;

import java.time.Duration;

public class RateLimitExceededException extends RuntimeException {

    private final Duration remainingBlockTime;

    public RateLimitExceededException(Duration remainingBlockTime) {
        super("Too many failed login attempts. Try again in " + remainingBlockTime.toSeconds() + " seconds.");
        this.remainingBlockTime = remainingBlockTime;
    }

    public Duration getRemainingBlockTime() {
        return remainingBlockTime;
    }
}
