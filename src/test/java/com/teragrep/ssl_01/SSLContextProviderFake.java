package com.teragrep.ssl_01;

import javax.net.ssl.SSLContext;
import java.security.NoSuchAlgorithmException;

public class SSLContextProviderFake implements SSLContextProvider{
    @Override
    public SSLContext get() {
        try {
            return SSLContext.getDefault();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("Failed to get default SSLContext!",e);
        }
    }

    @Override
    public boolean isStub() {
        return false;
    }
}
