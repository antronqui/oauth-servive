package com.example.auth.service;

import com.example.auth.exception.RateLimitExceededException;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class RateLimiterImpl implements RateLimiter {

    static final int MAX_ATTEMPTS = 5;
    static final Duration WINDOW = Duration.ofMinutes(15);

    private final ConcurrentHashMap<String, List<Instant>> attempts = new ConcurrentHashMap<>();

    @Override
    public void recordFailedAttempt(String accountId) {
        Instant now = Instant.now();
        attempts.compute(accountId, (id, timestamps) -> {
            if (timestamps == null) {
                timestamps = new ArrayList<>();
            }
            // Remove entries outside the 15-minute window
            Instant cutoff = now.minus(WINDOW);
            timestamps.removeIf(t -> t.isBefore(cutoff));
            timestamps.add(now);
            return timestamps;
        });

        List<Instant> current = attempts.get(accountId);
        if (current != null && current.size() > MAX_ATTEMPTS) {
            // Block time is 15 min from the first attempt in the window
            Instant firstAttempt = current.get(0);
            Instant unblockAt = firstAttempt.plus(WINDOW);
            Duration remaining = Duration.between(now, unblockAt);
            if (!remaining.isNegative() && !remaining.isZero()) {
                throw new RateLimitExceededException(remaining);
            }
        }
    }

    @Override
    public void resetAttempts(String accountId) {
        attempts.remove(accountId);
    }

    @Override
    public Optional<Duration> getRemainingBlockTime(String accountId) {
        List<Instant> timestamps = attempts.get(accountId);
        if (timestamps == null || timestamps.size() < MAX_ATTEMPTS) {
            return Optional.empty();
        }

        Instant now = Instant.now();
        Instant cutoff = now.minus(WINDOW);

        // Filter to only timestamps within the window
        List<Instant> active = timestamps.stream()
                .filter(t -> !t.isBefore(cutoff))
                .toList();

        if (active.size() < MAX_ATTEMPTS) {
            return Optional.empty();
        }

        Instant firstAttempt = active.get(0);
        Instant unblockAt = firstAttempt.plus(WINDOW);
        Duration remaining = Duration.between(now, unblockAt);

        if (remaining.isNegative() || remaining.isZero()) {
            return Optional.empty();
        }

        return Optional.of(remaining);
    }
}
