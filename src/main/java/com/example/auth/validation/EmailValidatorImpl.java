package com.example.auth.validation;

import com.example.auth.exception.InvalidEmailException;
import org.springframework.stereotype.Component;

import java.util.regex.Pattern;

@Component
public class EmailValidatorImpl implements EmailValidator {

    /**
     * RFC 5322 compliant email regex.
     * Covers standard local-part and domain formats including quoted strings.
     * The local-part alternatives are wrapped in a non-capturing group so that
     * the '@' and domain are required for both branches.
     */
    private static final Pattern RFC5322_PATTERN = Pattern.compile(
        "^(?:" +
        "[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-]+" +
        "(?:\\.[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-]+)*" +
        "|\"(?:[\\x01-\\x08\\x0b\\x0c\\x0e-\\x1f\\x21\\x23-\\x5b\\x5d-\\x7f]" +
        "|\\\\[\\x01-\\x09\\x0b\\x0c\\x0e-\\x7f])*\"" +
        ")" +
        "@" +
        "(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$"
    );

    @Override
    public void validate(String email) {
        if (email == null || !RFC5322_PATTERN.matcher(email).matches()) {
            throw new InvalidEmailException(email == null ? "null" : email);
        }
    }
}
