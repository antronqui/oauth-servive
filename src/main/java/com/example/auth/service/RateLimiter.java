package com.example.auth.service;

import java.time.Duration;
import java.util.Optional;

public interface RateLimiter {

    /**
     * Registra un intento fallido para la cuenta dada.
     * Lanza RateLimitExceededException si se supera el límite de 5 intentos en 15 minutos.
     */
    void recordFailedAttempt(String accountId);

    /**
     * Resetea todos los intentos fallidos para la cuenta dada (tras login exitoso).
     */
    void resetAttempts(String accountId);

    /**
     * Retorna el tiempo de bloqueo restante si la cuenta está bloqueada, o empty si no lo está.
     */
    Optional<Duration> getRemainingBlockTime(String accountId);
}
