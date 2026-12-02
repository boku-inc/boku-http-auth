package com.boku.auth.http.exception;

/**
 * Base exception for errors surfaced while doing authentication and authorization checks from within
 * boku-http-auth.
 * <p>
 * The message is intended for server-side logs only. It differs by failure reason, so don't include it in a response
 * to the caller.
 */
@SuppressWarnings("serial")
public abstract class AuthorizationException extends Exception {

    public AuthorizationException(String message) {
        super(message);
    }

}
