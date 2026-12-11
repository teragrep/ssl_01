package com.teragrep.ssl_01;

import javax.net.ssl.SSLContext;

public class SSLContextProviderImpl implements SSLContextProvider {

    private final SSLContextProvider provider;

    public SSLContextProviderImpl(){
        provider = new SSLContextProviderStub();
    }

    public SSLContextProviderImpl(FilePathSSLContextProvider fileProvider){
        provider = fileProvider;
    }
    public SSLContextProviderImpl(ClassLoadedSSLContextProvider classLoadedProvider){
        provider = classLoadedProvider;
    }

    @Override
    public SSLContext get() {
        return provider.get();
    }

    @Override
    public boolean isStub() {
        return false;
    }
}
