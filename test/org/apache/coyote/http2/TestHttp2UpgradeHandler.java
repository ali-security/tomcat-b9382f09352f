/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;

public class TestHttp2UpgradeHandler extends Http2TestBase {

    // https://bz.apache.org/bugzilla/show_bug.cgi?id=60970
    @Test
    public void testLargeHeader() throws Exception {
        enableHttp2();

        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");
        Tomcat.addServlet(ctxt, "large", new LargeHeaderServlet());
        ctxt.addServletMappingDecoded("/large", "large");

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        buildGetRequest(frameHeader, headersPayload, null, 3, "/large");
        writeFrame(frameHeader, headersPayload);

        // Headers
        parser.readFrame(true);
        parser.readFrame(true);
        // Body
        parser.readFrame(true);

        Assert.assertEquals(
                "3-HeadersStart\n" +
                "3-Header-[:status]-[200]\n" +
                "3-Header-[x-ignore]-[...]\n" +
                "3-Header-[content-type]-[text/plain;charset=UTF-8]\n" +
                "3-Header-[content-length]-[2]\n" +
                "3-Header-[date]-[Wed, 11 Nov 2015 19:18:42 GMT]\n" +
                "3-HeadersEnd\n" +
                "3-Body-2\n" +
                "3-EndOfStream\n", output.getTrace());
    }

    @Test
    public void testActiveConnectionCountAndClientTimeout() throws Exception {

        enableHttp2(2, false, 10000, 10000, 4000, 2000, 2000);

        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse(2);

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);

        byte[] dataFrameHeader = new byte[9];
        ByteBuffer dataFramePayload = ByteBuffer.allocate(128);

        // Should be able to make more than 2 requests even if they timeout
        // since they should be removed from active connections once they
        // timeout
        for (int stream = 3; stream < 8; stream += 2) {
            // Don't write the body. Allow the read to timeout.
            buildPostRequest(frameHeader, headersPayload, false, dataFrameHeader, dataFramePayload, null, stream);
            writeFrame(frameHeader, headersPayload);

            // Error response (triggered by IOException trying to read body
            // that never arrived).
            // The reference test for this fix expects a 400 here. That status
            // depends on the BadRequestException refactoring introduced in
            // 9.0.83, which reparented ClientAbortException onto the new
            // org.apache.coyote.BadRequestException and added a matching
            // catch block to StandardWrapperValve that maps it to
            // SC_BAD_REQUEST. In this version ClientAbortException is still a
            // plain IOException, so StandardWrapperValve's IOException branch
            // maps the aborted read to SC_INTERNAL_SERVER_ERROR. The status
            // code is incidental to this fix; the security properties asserted
            // below (a per-stream ENHANCE_YOUR_CALM reset rather than a
            // REFUSED_STREAM reset or a connection-level GOAWAY, for more
            // streams than maxConcurrentStreams) are unchanged.
            parser.readFrame(true);
            Assert.assertTrue(output.getTrace(), output.getTrace().startsWith(
                    stream + "-HeadersStart\n" +
                    stream + "-Header-[:status]-[500]\n"));
            output.clearTrace();

            // reset frame
            parser.readFrame(true);
            Assert.assertEquals(stream + "-RST-[11]\n", output.getTrace());
            output.clearTrace();

            // Prepare buffers for re-use
            headersPayload.clear();
            dataFramePayload.clear();
        }
    }


    /*
     * CVE-2025-48989 ("MadeYouReset").
     *
     * A stream reset *sent* by the server is just as cheap for a client to
     * induce - and just as expensive for the server to service - as a
     * RST_STREAM the client sends itself. A client that repeatedly sends
     * requests that force a server side stream error therefore gets an
     * unlimited supply of stream create/reset cycles for free unless the
     * server-sent reset also increases the connection's overhead count.
     *
     * This test drives exactly that attack: every request breaches
     * maxHeaderCount, so the server resets the stream itself (the client never
     * sends a RST_STREAM). Before the fix the overhead count was untouched by
     * those server-sent resets, so the loop below ran forever. After the fix
     * each server-sent reset increases the overhead count by
     * overheadResetFactor and the connection is closed with
     * ENHANCE_YOUR_CALM.
     */
    @Test
    public void testServerSentResetIncreasesOverheadCount() throws Exception {
        enableHttp2();

        // Make every request trigger a server side stream error (and hence a
        // server sent RST_STREAM) without the client having to send anything
        // abusive at the frame level.
        http2Protocol.setMaxHeaderCount(1);

        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        // The overhead count starts at -10 * overheadCountFactor and each
        // server sent reset adds overheadResetFactor, so with the default
        // settings only a handful of resets are needed. Allow plenty of
        // headroom so that the test is not sensitive to the exact defaults,
        // but bail out rather than loop forever if the fix is not present.
        boolean connectionClosed = false;

        for (int streamId = 3; streamId < 203; streamId += 2) {
            List<Header> headers = new ArrayList<>(6);
            headers.add(new Header(":method", "GET"));
            headers.add(new Header(":scheme", "http"));
            headers.add(new Header(":path", "/simple"));
            headers.add(new Header(":authority", "localhost:" + getPort()));
            headers.add(new Header("x-test-one", "one"));
            headers.add(new Header("x-test-two", "two"));

            byte[] headersFrameHeader = new byte[9];
            ByteBuffer headersPayload = ByteBuffer.allocate(256);
            buildGetRequest(headersFrameHeader, headersPayload, null, headers, streamId);

            try {
                writeFrame(headersFrameHeader, headersPayload);
                parser.readFrame(true);
            } catch (IOException ioe) {
                // The server closed the connection before the client had a
                // chance to read (or finish writing) the last frame. That is
                // still the connection being torn down for too much overhead.
                connectionClosed = true;
                break;
            }

            String trace = output.getTrace();
            output.clearTrace();

            if (trace.startsWith("0-Goaway-")) {
                // Connection closed for too much overhead. That is the
                // behaviour this fix introduces.
                Assert.assertTrue(trace,
                        trace.contains("-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]-["));
                connectionClosed = true;
                break;
            }

            // Otherwise the server must have reset just this stream. The reset
            // is triggered by the header count limit so it uses
            // ENHANCE_YOUR_CALM as well.
            Assert.assertEquals(
                    streamId + "-RST-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]\n", trace);
        }

        Assert.assertTrue("Connection was not closed despite the server sending a large number of"
                + " stream resets", connectionClosed);
    }
}
