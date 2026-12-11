package com.teragrep.ssl_01;

import javax.net.ssl.SSLContext;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;

public class ClassLoadedSSLContextProvider implements SSLContextProvider{

    private final String classname;

    public ClassLoadedSSLContextProvider(String classname){
        this.classname = classname;
    }

    @Override
    public SSLContext get() {
        try{
            final Constructor<?> constructor = Class.forName(classname).getDeclaredConstructor();
            final SSLContextProvider provider = (SSLContextProvider) constructor.newInstance(); // need to cast here
            return provider.get();
        } catch (ClassNotFoundException | InstantiationException | InvocationTargetException | IllegalAccessException |
                 NoSuchMethodException e){
            // logger
            throw new RuntimeException("Failed to Initialize SSLContext from class "+classname+" !",e);
        }
    }

    @Override
    public boolean isStub() {
        return false;
    }
}
