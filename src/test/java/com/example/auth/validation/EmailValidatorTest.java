package com.example.auth.validation;

import com.example.auth.exception.InvalidEmailException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * Unit tests for EmailValidatorImpl covering edge cases.
 * Requirements: 1.5
 */
class EmailValidatorTest {

    private EmailValidator validator;

    @BeforeEach
    void setUp() {
        validator = new EmailValidatorImpl();
    }

    @Test
    void rejectsMalformedEmailWithoutAtSign() {
        assertThatThrownBy(() -> validator.validate("userdomain.com"))
                .isInstanceOf(InvalidEmailException.class);
    }

    @Test
    void rejectsMalformedEmailWithoutDomain() {
        assertThatThrownBy(() -> validator.validate("user@"))
                .isInstanceOf(InvalidEmailException.class);
    }

    @Test
    void rejectsMalformedEmailWithoutLocalPart() {
        assertThatThrownBy(() -> validator.validate("@domain.com"))
                .isInstanceOf(InvalidEmailException.class);
    }

    @Test
    void acceptsValidEmail() {
        assertThatCode(() -> validator.validate("user@example.com"))
                .doesNotThrowAnyException();
    }

    @Test
    void rejectsNullEmail() {
        assertThatThrownBy(() -> validator.validate(null))
                .isInstanceOf(InvalidEmailException.class);
    }

    @Test
    void rejectsEmailWithSpaces() {
        assertThatThrownBy(() -> validator.validate("user name@example.com"))
                .isInstanceOf(InvalidEmailException.class);
    }
}
