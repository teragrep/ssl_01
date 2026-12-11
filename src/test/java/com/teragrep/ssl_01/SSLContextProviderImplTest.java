package com.teragrep.ssl_01;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SSLContextProviderImplTest {

    @Test
    void testGetByClassName() {
        final SSLContextProvider provider = new SSLContextProviderImpl(new ClassLoadedSSLContextProvider("com.teragrep.ssl_01.SSLContextProviderFake"));
        Assertions.assertDoesNotThrow(()->provider.get());
    }

    @Test
    void testGetFilePath() {
        final SSLContextProvider provider = new SSLContextProviderImpl(new FilePathSSLContextProvider("src/test/resources/keystore.jks", "src/test/resources/truststore.jks","changeit","changeit","TLSv1.3"));
        Assertions.assertDoesNotThrow(()->provider.get());
    }

    @Test
    void testGetStub() {
        final SSLContextProvider provider = new SSLContextProviderImpl();
        Assertions.assertThrows(RuntimeException.class,()->provider.get());
    }
}