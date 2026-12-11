/*
 * Plugin interface of SSLContextProvider for Java
 * Copyright (C) 2021-2024 Suomen Kanuuna Oy
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 *
 * Additional permission under GNU Affero General Public License version 3
 * section 7
 *
 * If you modify this Program, or any covered work, by linking or combining it
 * with other code, such other code is not for that reason alone subject to any
 * of the requirements of the GNU Affero GPL version 3 as long as this Program
 * is the same Program as licensed from Suomen Kanuuna Oy without any additional
 * modifications.
 *
 * Supplemented terms under GNU Affero General Public License version 3
 * section 7
 *
 * Origin of the software must be attributed to Suomen Kanuuna Oy. Any modified
 * versions must be marked as "Modified version of" The Program.
 *
 * Names of the licensors and authors may not be used for publicity purposes.
 *
 * No rights are granted for use of trade names, trademarks, or service marks
 * which are in The Program if any.
 *
 * Licensee must indemnify licensors and authors for any liability that these
 * contractual assumptions impose on licensors and authors.
 *
 * To the extent this program is licensed as part of the Commercial versions of
 * Teragrep, the applicable Commercial License may apply to this file if you as
 * a licensee so wish it.
 */
package com.teragrep.ssl_01;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.*;
import java.security.cert.CertificateException;

public class FilePathSSLContextProvider implements SSLContextProvider {

    private final String keystorePath;
    private final String truststorePath;
    private final String keystorePassword;
    private final String truststorePassword;
    private final String protocol;

    public FilePathSSLContextProvider(
            final String keystorePath,
            final String truststorePath,
            final String keystorePassword,
            final String truststorePassword,
            final String protocol
    ) {
        this.keystorePath = keystorePath;
        this.truststorePath = truststorePath;
        this.keystorePassword = keystorePassword;
        this.truststorePassword = truststorePassword;
        this.protocol = protocol;
    }

    @Override
    public SSLContext get() {
        // KeyStore.load(), TrustStore.load, SSLContext.init etc...
        final SSLContext sslContext;
        try {
            sslContext = SSLContext.getInstance(protocol);
            final KeyStore ks = KeyStore.getInstance("JKS"); // TODO: make configurable
            final KeyStore ts = KeyStore.getInstance("JKS"); // TODO: make configurable

            final File ksFile = new File(keystorePath);
            final File tsFile = new File(truststorePath);

            try (final FileInputStream ksFileIS = new FileInputStream(ksFile)) {
                try (final FileInputStream tsFileIS = new FileInputStream(tsFile)) {
                    ts.load(tsFileIS, truststorePassword.toCharArray());
                    final TrustManagerFactory tmf = TrustManagerFactory
                            .getInstance(TrustManagerFactory.getDefaultAlgorithm());
                    tmf.init(ts);

                    ks.load(ksFileIS, keystorePassword.toCharArray());
                    final KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                    kmf.init(ks, keystorePassword.toCharArray());
                    sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
                }
            }
        }
        catch (
                final UnrecoverableKeyException | NoSuchAlgorithmException | CertificateException | KeyStoreException
                      | IOException | KeyManagementException e
        ) {
            throw new RuntimeException(e);
        }
        return sslContext;
    }

    @Override
    public boolean isStub() {
        return false;
    }
}
