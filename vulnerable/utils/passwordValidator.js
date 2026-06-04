// same as safe/utils/passwordValidator.js
// the vulnerabilities are in how passwords are stored and how login queries
// are built, not in the complexity rules themselves

import { readFileSync } from 'fs';

const config = JSON.parse(
    readFileSync('./password_config.json', 'utf-8')
);

export function validatePassword(password) {

    if (password.length < config.minLength) {
        return {
            valid: false,
            message: `Password must be at least`
                + ` ${config.minLength} characters long.`
        };
    }

    if (config.requireUppercase && !/[A-Z]/.test(password)) {
        return {
            valid: false,
            message: 'Password must contain at least'
                + ' one uppercase letter.'
        };
    }

    if (config.requireLowercase && !/[a-z]/.test(password)) {
        return {
            valid: false,
            message: 'Password must contain at least'
                + ' one lowercase letter.'
        };
    }

    if (config.requireNumbers && !/[0-9]/.test(password)) {
        return {
            valid: false,
            message: 'Password must contain at least one number.'
        };
    }

    if (
        config.requireSpecialChars
        && !/[^A-Za-z0-9]/.test(password)
    ) {
        return {
            valid: false,
            message: 'Password must contain at least'
                + ' one special character.'
        };
    }

    const lowercaseDictionary = config.dictionary.map(word => word.toLowerCase());
    if (lowercaseDictionary.includes(password.toLowerCase())) {
        return {
            valid: false,
            message: 'Password is too common.'
                + ' Please choose a different one.'
        };
    }

    return { valid: true };
}

export const historyLimit = config.historyLimit;
export const maxLoginAttempts = config.maxLoginAttempts;
