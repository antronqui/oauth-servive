package com.example.auth.validation;

import com.example.auth.exception.PasswordValidationException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * Unit tests for PasswordValidatorImpl covering edge cases.
 * Requirements: 1.3
 */
class PasswordValidatorTest {

    private PasswordValidator validator;

    @BeforeEach
    void setUp() {
        validator = new PasswordValidatorImpl();
    }

    @Test
    void rejectsPasswordOfExactly7Characters() {
        // 7 chars with uppercase, lowercase, digit — still too short
        assertThatThrownBy(() -> validator.validate("Abcde1f"))
                .isInstanceOf(PasswordValidationException.class)
                .hasMessageContaining("at least 8 characters");
    }

    @Test
    void rejectsPasswordWithoutUppercase() {
        assertThatThrownBy(() -> validator.validate("abcde123"))
                .isInstanceOf(PasswordValidationException.class)
                .hasMessageContaining("uppercase");
    }

    @Test
    void rejectsPasswordWithoutLowercase() {
        assertThatThrownBy(() -> validator.validate("ABCDE123"))
                .isInstanceOf(PasswordValidationException.class)
                .hasMessageContaining("lowercase");
    }

    @Test
    void rejectsPasswordWithoutDigits() {
        assertThatThrownBy(() -> validator.validate("Abcdefgh"))
                .isInstanceOf(PasswordValidationException.class)
                .hasMessageContaining("digit");
    }

    @Test
    void acceptsValidPassword() {
        // 8+ chars, uppercase, lowercase, digit
        assertThatCode(() -> validator.validate("Secure1Pass"))
                .doesNotThrowAnyException();
    }

    @Test
    void rejectsNullPassword() {
        assertThatThrownBy(() -> validator.validate(null))
                .isInstanceOf(PasswordValidationException.class);
    }

    @Test
    void rejectsEmptyPassword() {
        assertThatThrownBy(() -> validator.validate(""))
                .isInstanceOf(PasswordValidationException.class)
                .hasMessageContaining("at least 8 characters");
    }
}
