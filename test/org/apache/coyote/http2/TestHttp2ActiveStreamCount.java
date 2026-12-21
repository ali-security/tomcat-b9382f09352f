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
import java.util.Collections;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;

/*
 * CVE-2024-34750: every stream must enter the count of active streams once when
 * the client opens it, and leave it once whichever frame ends it.
 */
public class TestHttp2ActiveStreamCount extends Http2TestBase {

    /*
     * A response that ends with a HEADERS frame (here, trailer fields) must also
     * remove its stream from the count of active streams. With a limit of two
     * concurrent streams, a leak on each of the first two streams would refuse
     * every later stream.
     */
    @Test
    public void testActiveStreamCountAfterResponsesWithTrailers() throws Exception {

        enableHttp2(2, false);

        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");
        Tomcat.addServlet(ctxt, "trailer", new TrailerServlet());
        ctxt.addServletMappingDecoded("/trailer", "trailer");

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse(2);

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);

        for (int stream = 3; stream < 12; stream += 2) {
            buildGetRequest(frameHeader, headersPayload, null, stream, "/trailer");
            writeFrame(frameHeader, headersPayload);

            while (!output.getTrace().contains(stream + "-EndOfStream") &&
                    !output.getTrace().contains(stream + "-RST")) {
                parser.readFrame(true);
            }
            StringBuilder streamTrace = new StringBuilder();
            for (String line : output.getTrace().split("\n")) {
                if (line.startsWith(stream + "-")) {
                    streamTrace.append(line).append('\n');
                }
            }
            String trace = streamTrace.toString();
            Assert.assertTrue(trace, trace.startsWith(
                    stream + "-HeadersStart\n" +
                    stream + "-Header-[:status]-[200]\n"));
            Assert.assertTrue(trace, trace.contains(stream + "-Header-[x-trailer]-[test]\n"));
            Assert.assertTrue(trace, trace.endsWith(stream + "-EndOfStream\n"));
            output.clearTrace();

            headersPayload.clear();
        }
    }


    /*
     * A PRIORITY frame may create a stream before the client opens it with a
     * HEADERS frame. Such a stream must still be counted as active once the
     * client opens it, else the maximum concurrent streams limit can be
     * bypassed and the active stream count driven below the real number of
     * active streams.
     */
    @Test
    public void testActiveConnectionCountWithStreamsCreatedByPriority() throws Exception {

        enableHttp2(2, false);

        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse(2);

        // Create the streams with PRIORITY frames before opening them
        sendPriority(3, 0, 16);
        sendPriority(5, 0, 16);
        sendPriority(7, 0, 16);

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);

        byte[] dataFrameHeader = new byte[9];
        ByteBuffer dataFramePayload = ByteBuffer.allocate(128);

        // Open the streams but don't write the bodies so the streams that are
        // accepted remain active
        for (int stream = 3; stream < 8; stream += 2) {
            buildPostRequest(frameHeader, headersPayload, false, dataFrameHeader, dataFramePayload, null, stream);
            writeFrame(frameHeader, headersPayload);

            // Prepare buffers for re-use
            headersPayload.clear();
            dataFramePayload.clear();
        }

        // The third stream exceeds the limit of 2 concurrent streams
        parser.readFrame(true);
        Assert.assertEquals("7-RST-[7]\n", output.getTrace());
    }


    private static class TrailerServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            resp.setTrailerFields(() -> Collections.singletonMap("x-trailer", "test"));
        }
    }
}
