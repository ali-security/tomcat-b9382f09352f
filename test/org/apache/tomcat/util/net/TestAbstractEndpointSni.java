/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import org.junit.Assert;
import org.junit.Test;

/**
 * Unit tests for {@link AbstractEndpoint#checkSni(String, String)}. These tests run without a TLS handshake.
 */
public class TestAbstractEndpointSni {

    private static AbstractEndpoint<?,?> createEndpoint() {
        NioEndpoint endpoint = new NioEndpoint();
        endpoint.setSSLEnabled(true);
        addSslHostConfig(endpoint, SSLHostConfig.DEFAULT_SSL_HOST_NAME);
        addSslHostConfig(endpoint, "localhost");
        addSslHostConfig(endpoint, "foobar");
        return endpoint;
    }


    private static void addSslHostConfig(AbstractEndpoint<?,?> endpoint, String hostName) {
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        sslHostConfig.setHostName(hostName);
        endpoint.addSslHostConfig(sslHostConfig);
    }


    @Test
    public void testSniMatchesHost() {
        AbstractEndpoint<?,?> endpoint = createEndpoint();

        Assert.assertTrue(endpoint.checkSni("localhost", "localhost"));
        Assert.assertTrue(endpoint.checkSni("localhost", "LocalHost"));
        Assert.assertTrue(endpoint.checkSni("foobar", "FOOBAR"));
    }


    @Test
    public void testSniDoesNotMatchHost() {
        AbstractEndpoint<?,?> endpoint = createEndpoint();

        Assert.assertFalse(endpoint.checkSni("localhost", "foobar"));
        Assert.assertFalse(endpoint.checkSni("localhost", "FOOBAR"));
        Assert.assertFalse(endpoint.checkSni(null, "foobar"));
    }


    /*
     * CVE-2026-32990. The protocol host name differs only in case from the name of an SSLHostConfig other than the one
     * used for the TLS handshake. Host names are case insensitive so the request is for that other host and must be
     * rejected.
     */
    @Test
    public void testHostCaseDifferenceIsRejected() {
        AbstractEndpoint<?,?> endpoint = createEndpoint();

        // No SNI so the TLS handshake used the default SSLHostConfig
        Assert.assertFalse(endpoint.checkSni(null, "FOOBAR"));
        Assert.assertFalse(endpoint.checkSni(null, "FooBar"));
        // SNI for a host name without an SSLHostConfig so the TLS handshake used the default SSLHostConfig
        Assert.assertFalse(endpoint.checkSni("unknown", "FOOBAR"));

        // SNI for the SSLHostConfig that is also the default
        endpoint.setDefaultSSLHostConfigName("localhost");
        Assert.assertFalse(endpoint.checkSni("localhost", "FOOBAR"));
        Assert.assertFalse(endpoint.checkSni("something", "fooBAR"));
        // Host names without an SSLHostConfig use the default
        Assert.assertTrue(endpoint.checkSni("localhost", "SOMETHING"));
    }


    /*
     * CVE-2026-94232. An absolute protocol host name (one with a trailing period) names the same host as the name
     * without it, so it must be checked against the SSLHostConfig of that host.
     */
    @Test
    public void testAbsoluteHostName() {
        AbstractEndpoint<?,?> endpoint = createEndpoint();

        Assert.assertTrue(endpoint.checkSni("localhost", "localhost."));
        Assert.assertTrue(endpoint.checkSni("foobar", "FOOBAR."));
        Assert.assertFalse(endpoint.checkSni("localhost", "foobar."));
        // No SNI so the TLS handshake used the default SSLHostConfig
        Assert.assertFalse(endpoint.checkSni(null, "foobar."));
    }


    @Test
    public void testStrictSniDisabled() {
        AbstractEndpoint<?,?> endpoint = createEndpoint();
        endpoint.setStrictSni(false);

        Assert.assertTrue(endpoint.checkSni("localhost", "foobar"));
        Assert.assertTrue(endpoint.checkSni(null, "FOOBAR"));
    }
}
