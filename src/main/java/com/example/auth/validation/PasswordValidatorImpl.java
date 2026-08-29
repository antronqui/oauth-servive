package com.example.auth.validation;

import com.example.auth.exception.PasswordValidationException;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

@Component
public class PasswordValidatorImpl implements PasswordValidator {

    private static final int MIN_LENGTH = 8;

    @Override
    public void validate(String password) {
        List<String> violations = new ArrayList<>();

        if (password == null || password.length() < MIN_LENGTH) {
            violations.add("must be at least " + MIN_LENGTH + " characters long");
        }

        if (password == null || !password.chars().anyMatch(Character::isUpperCase)) {
            violations.add("must contain at least one uppercase letter");
        }

        if (password == null || !password.chars().anyMatch(Character::isLowerCase)) {
            violations.add("must contain at least one lowercase letter");
        }

        if (password == null || !password.chars().anyMatch(Character::isDigit)) {
            violations.add("must contain at least one digit");
        }

        if (!violations.isEmpty()) {
            throw new PasswordValidationException(violations);
        }
    }
}
