package com.example.auth.service;

import com.example.auth.exception.RateLimitExceededException;
import net.jqwik.api.*;
import org.assertj.core.api.Assertions;

import java.util.Optional;
import java.time.Duration;

/**
 * Property-based tests for RateLimiter.
 *
 * **Validates: Requirements 3.3**
 */
class RateLimiterPropertyTest {

    // Feature: user-authentication, Property 10: Tras 5 intentos fallidos, la cuenta queda bloqueada con tiempo de espera
    @Property(tries = 100)
    void afterFiveFailedAttemptsAdditionalAttemptIsBlocked(@ForAll("accountIds") String accountId) {
        RateLimiter rateLimiter = new RateLimiterImpl();

        // First 5 attempts must not throw
        for (int i = 0; i < 5; i++) {
            final int attempt = i;
            Assertions.assertThatCode(() -> rateLimiter.recordFailedAttempt(accountId))
                    .as("Attempt %d should not throw", attempt + 1)
                    .doesNotThrowAnyException();
        }

        // 6th attempt must throw RateLimitExceededException with positive remaining block time
        Assertions.assertThatThrownBy(() -> rateLimiter.recordFailedAttempt(accountId))
                .isInstanceOf(RateLimitExceededException.class)
                .satisfies(ex -> {
                    Duration remaining = ((RateLimitExceededException) ex).getRemainingBlockTime();
                    Assertions.assertThat(remaining).isNotNull();
                    Assertions.assertThat(remaining.isNegative()).isFalse();
                    Assertions.assertThat(remaining.isZero()).isFalse();
                });
    }

    @Property(tries = 100)
    void afterFiveFailedAttemptsGetRemainingBlockTimeIsPresent(@ForAll("accountIds") String accountId) {
        RateLimiter rateLimiter = new RateLimiterImpl();

        // Record exactly 5 failed attempts
        for (int i = 0; i < 5; i++) {
            try {
                rateLimiter.recordFailedAttempt(accountId);
            } catch (RateLimitExceededException e) {
                // Should not happen on first 5 attempts
                Assertions.fail("Unexpected RateLimitExceededException on attempt " + (i + 1));
            }
        }

        // getRemainingBlockTime must return a non-empty Optional with positive duration
        Optional<Duration> blockTime = rateLimiter.getRemainingBlockTime(accountId);
        Assertions.assertThat(blockTime).isPresent();
        Assertions.assertThat(blockTime.get().isNegative()).isFalse();
        Assertions.assertThat(blockTime.get().isZero()).isFalse();
    }

    @Provide
    Arbitrary<String> accountIds() {
        // Generate non-empty alphanumeric account IDs
        return Arbitraries.strings()
                .withCharRange('a', 'z')
                .withCharRange('A', 'Z')
                .withCharRange('0', '9')
                .ofMinLength(1)
                .ofMaxLength(36);
    }
}
