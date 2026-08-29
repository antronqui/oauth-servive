package com.example.auth.validation;

import com.example.auth.exception.PasswordValidationException;
import net.jqwik.api.*;
import net.jqwik.api.constraints.CharRange;
import net.jqwik.api.constraints.StringLength;
import org.assertj.core.api.Assertions;

/**
 * Property-based tests for PasswordValidator.
 *
 * **Validates: Requirements 1.3**
 */
class PasswordValidatorPropertyTest {

    private final PasswordValidator validator = new PasswordValidatorImpl();

    // Feature: user-authentication, Property 1: Toda contraseña que cumpla las reglas debe ser aceptada
    @Property(tries = 100)
    void validPasswordsAreAccepted(@ForAll("validPasswords") String password) {
        // A password meeting all rules must not throw any exception
        Assertions.assertThatCode(() -> validator.validate(password))
                .doesNotThrowAnyException();
    }

    @Property(tries = 100)
    void invalidPasswordsTooShortAreRejected(@ForAll("tooShortPasswords") String password) {
        Assertions.assertThatThrownBy(() -> validator.validate(password))
                .isInstanceOf(PasswordValidationException.class);
    }

    @Property(tries = 100)
    void invalidPasswordsNoUppercaseAreRejected(@ForAll("noUppercasePasswords") String password) {
        Assertions.assertThatThrownBy(() -> validator.validate(password))
                .isInstanceOf(PasswordValidationException.class);
    }

    @Property(tries = 100)
    void invalidPasswordsNoLowercaseAreRejected(@ForAll("noLowercasePasswords") String password) {
        Assertions.assertThatThrownBy(() -> validator.validate(password))
                .isInstanceOf(PasswordValidationException.class);
    }

    @Property(tries = 100)
    void invalidPasswordsNoDigitAreRejected(@ForAll("noDigitPasswords") String password) {
        Assertions.assertThatThrownBy(() -> validator.validate(password))
                .isInstanceOf(PasswordValidationException.class);
    }

    // --- Arbitraries ---

    @Provide
    Arbitrary<String> validPasswords() {
        // Build a password guaranteed to have: >=8 chars, >=1 uppercase, >=1 lowercase, >=1 digit
        // Fixed parts: 1 uppercase + 1 lowercase + 1 digit + 5 extra = exactly 8 chars minimum
        Arbitrary<Character> upperChar = Arbitraries.chars().range('A', 'Z');
        Arbitrary<Character> lowerChar = Arbitraries.chars().range('a', 'z');
        Arbitrary<Character> digitChar = Arbitraries.chars().range('0', '9');
        // Extra padding: 5 alphanumeric chars to reach minimum 8
        Arbitrary<String> extra = Arbitraries.strings()
                .withCharRange('a', 'z')
                .withCharRange('A', 'Z')
                .withCharRange('0', '9')
                .ofMinLength(5).ofMaxLength(12);

        return Combinators.combine(upperChar, lowerChar, digitChar, extra)
                .as((u, l, d, e) -> shuffle("" + u + l + d + e));
    }

    @Provide
    Arbitrary<String> tooShortPasswords() {
        // Passwords with length 0-7 (may or may not have other required chars — length alone disqualifies)
        return Arbitraries.strings()
                .withCharRange('a', 'z')
                .withCharRange('A', 'Z')
                .withCharRange('0', '9')
                .ofMinLength(0).ofMaxLength(7);
    }

    @Provide
    Arbitrary<String> noUppercasePasswords() {
        // >=8 chars, has lowercase and digit, but NO uppercase
        Arbitrary<String> lower = Arbitraries.strings().withCharRange('a', 'z').ofMinLength(1).ofMaxLength(4);
        Arbitrary<String> digit = Arbitraries.strings().withCharRange('0', '9').ofMinLength(1).ofMaxLength(4);
        Arbitrary<String> extra = Arbitraries.strings()
                .withCharRange('a', 'z')
                .withCharRange('0', '9')
                .ofMinLength(2).ofMaxLength(4);

        return Combinators.combine(lower, digit, extra)
                .as((l, d, e) -> {
                    String combined = l + d + e;
                    // Ensure length >= 8
                    while (combined.length() < 8) combined += "a";
                    return combined;
                });
    }

    @Provide
    Arbitrary<String> noLowercasePasswords() {
        // >=8 chars, has uppercase and digit, but NO lowercase
        Arbitrary<String> upper = Arbitraries.strings().withCharRange('A', 'Z').ofMinLength(1).ofMaxLength(4);
        Arbitrary<String> digit = Arbitraries.strings().withCharRange('0', '9').ofMinLength(1).ofMaxLength(4);
        Arbitrary<String> extra = Arbitraries.strings()
                .withCharRange('A', 'Z')
                .withCharRange('0', '9')
                .ofMinLength(2).ofMaxLength(4);

        return Combinators.combine(upper, digit, extra)
                .as((u, d, e) -> {
                    String combined = u + d + e;
                    while (combined.length() < 8) combined += "A";
                    return combined;
                });
    }

    @Provide
    Arbitrary<String> noDigitPasswords() {
        // >=8 chars, has uppercase and lowercase, but NO digit
        Arbitrary<String> upper = Arbitraries.strings().withCharRange('A', 'Z').ofMinLength(1).ofMaxLength(4);
        Arbitrary<String> lower = Arbitraries.strings().withCharRange('a', 'z').ofMinLength(1).ofMaxLength(4);
        Arbitrary<String> extra = Arbitraries.strings()
                .withCharRange('a', 'z')
                .withCharRange('A', 'Z')
                .ofMinLength(2).ofMaxLength(4);

        return Combinators.combine(upper, lower, extra)
                .as((u, l, e) -> {
                    String combined = u + l + e;
                    while (combined.length() < 8) combined += "a";
                    return combined;
                });
    }

    /** Deterministically shuffles a string using its own characters (no randomness needed here). */
    private String shuffle(String input) {
        char[] chars = input.toCharArray();
        // Simple deterministic interleave so the password doesn't start with a predictable pattern
        char[] result = new char[chars.length];
        int half = chars.length / 2;
        for (int i = 0; i < half; i++) {
            result[i * 2] = chars[i];
            result[i * 2 + 1] = chars[half + i];
        }
        if (chars.length % 2 != 0) {
            result[chars.length - 1] = chars[chars.length - 1];
        }
        return new String(result);
    }
}
