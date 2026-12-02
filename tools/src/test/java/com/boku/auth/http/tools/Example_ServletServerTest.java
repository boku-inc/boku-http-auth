package com.boku.auth.http.tools;

import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.eclipse.jetty.http.HttpStatus;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import com.boku.auth.http.exception.AuthorizationException;
import com.boku.auth.http.exception.AuthorizationFailedException;
import com.boku.auth.http.exception.InvalidAuthorizationHeaderException;
import com.boku.auth.http.server.AuthorizationContextProvider;

public class Example_ServletServerTest {

    private static final List<AuthorizationException> FAILURE_REASONS = Arrays.asList(
            new InvalidAuthorizationHeaderException("Unrecognized partner-id or key-id"),
            new AuthorizationFailedException("Invalid signature"),
            new AuthorizationFailedException("Signature expired"),
            new InvalidAuthorizationHeaderException("Invalid Authorization header: made-up reason"));

    private AuthorizationContextProvider authorizationContextProvider;
    private Example_ServletServer.AuthContextCheckingFilter filter;

    @Before
    public void setUp() {
        authorizationContextProvider = mock(AuthorizationContextProvider.class);
        filter = new Example_ServletServer.AuthContextCheckingFilter(authorizationContextProvider);
    }

    @Test
    public void doFilter_anyAuthorizationFailure_returnsIdenticalGenericResponse() throws Exception {
        for (AuthorizationException failure : FAILURE_REASONS) {
            doThrow(failure).when(authorizationContextProvider).get();
            HttpServletResponse response = mock(HttpServletResponse.class);
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            when(response.getOutputStream()).thenReturn(servletOutputStream(body));
            FilterChain chain = mock(FilterChain.class);

            filter.doFilter(mock(HttpServletRequest.class), response, chain);

            verify(response).setStatus(HttpStatus.UNAUTHORIZED_401);
            Assert.assertEquals("401 Unauthorized", body.toString(StandardCharsets.UTF_8).trim());
            verifyNoInteractions(chain);
        }
    }

    private static ServletOutputStream servletOutputStream(ByteArrayOutputStream target) {
        return new ServletOutputStream() {
            @Override
            public boolean isReady() {
                return true;
            }

            @Override
            public void setWriteListener(WriteListener writeListener) {
            }

            @Override
            public void write(int b) throws IOException {
                target.write(b);
            }
        };
    }
}
