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
package org.apache.catalina.connector;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Collection;

import javax.servlet.MultipartConfigElement;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.Part;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;

/**
 * Tests that the total number of parts in a multipart request is limited by
 * {@code maxParameterCount}.
 * <p>
 * Prior to the fix for CVE-2023-24998 only those parts that were simple form
 * fields were counted towards {@code maxParameterCount}. Parts that provided a
 * file name (i.e. uploads) were never counted so a request could contain an
 * unlimited number of them, each of which was fully parsed and buffered before
 * the application saw the request.
 */
public class TestRequestPartCountLimit extends TomcatBaseTest {

    private static final String CRLF = "\r\n";
    private static final String BOUNDARY = "----TestRequestPartCountLimit";
    private static final String URI = "/parts";

    private static final String FILE_COUNT_LIMIT_EXCEEDED =
            "org.apache.tomcat.util.http.fileupload.impl.FileCountLimitExceededException";


    /*
     * Requests that stay within the limit must still work.
     */
    @Test
    public void testPartCountWithinLimit() throws Exception {
        PartCountClient client = doTest(5, 5, null, false);

        Assert.assertTrue(client.getResponseLine(), client.isResponse200());
        Assert.assertEquals("parts=5|published=5", client.getResponseBody().trim());
    }


    /*
     * One more part than the limit allows must be rejected.
     */
    @Test
    public void testPartCountExceedsLimit() throws Exception {
        PartCountClient client = doTest(5, 6, null, false);

        Assert.assertTrue(client.getResponseLine(), client.isResponse200());
        String body = client.getResponseBody().trim();
        Assert.assertTrue(body, body.startsWith("exception="));
        Assert.assertTrue(body, body.contains(FILE_COUNT_LIMIT_EXCEEDED));
        // No parts may be published to the application
        Assert.assertTrue(body, body.endsWith("|published=0"));
    }


    /*
     * The exploit for CVE-2023-24998. Every part provides a file name so, prior
     * to the fix, none of them counted towards maxParameterCount and all of
     * them were parsed and buffered.
     */
    @Test
    public void testManyFileParts() throws Exception {
        PartCountClient client = doTest(10, 200, null, false);

        Assert.assertTrue(client.getResponseLine(), client.isResponse200());
        String body = client.getResponseBody().trim();
        Assert.assertTrue(body, body.startsWith("exception="));
        Assert.assertTrue(body, body.contains(FILE_COUNT_LIMIT_EXCEEDED));
        Assert.assertTrue(body, body.endsWith("|published=0"));
    }


    /*
     * Query string parameters and parts share the same limit. Three query
     * string parameters plus three parts exceeds a limit of five.
     */
    @Test
    public void testQueryStringParametersCountTowardsLimit() throws Exception {
        PartCountClient client = doTest(5, 3, "a=1&b=2&c=3", true);

        Assert.assertTrue(client.getResponseLine(), client.isResponse200());
        String body = client.getResponseBody().trim();
        Assert.assertTrue(body, body.startsWith("exception="));
        Assert.assertTrue(body, body.contains(FILE_COUNT_LIMIT_EXCEEDED));
        Assert.assertTrue(body, body.endsWith("|published=0"));
    }


    /*
     * As above but the combined total is within the limit.
     */
    @Test
    public void testQueryStringParametersWithinLimit() throws Exception {
        PartCountClient client = doTest(5, 2, "a=1&b=2&c=3", true);

        Assert.assertTrue(client.getResponseLine(), client.isResponse200());
        Assert.assertEquals("parts=2|published=2", client.getResponseBody().trim());
    }


    /*
     * The query string alone uses up the whole limit. No parts may be accepted.
     */
    @Test
    public void testQueryStringParametersAtLimit() throws Exception {
        PartCountClient client = doTest(5, 200, "a=1&b=2&c=3&d=4&e=5", true);

        Assert.assertTrue(client.getResponseLine(), client.isResponse200());
        String body = client.getResponseBody().trim();
        Assert.assertTrue(body, body.startsWith("exception="));
        Assert.assertTrue(body, body.contains(FILE_COUNT_LIMIT_EXCEEDED));
        Assert.assertTrue(body, body.endsWith("|published=0"));
    }


    /*
     * The exploit for CVE-2023-28709. The query string contains more parameters
     * than the limit. Parsing the query string stops at the limit but, prior to
     * the fix, the parameter count was incremented before the limit check so
     * the count ended up one above the limit. The remaining part allowance was
     * then calculated as -1 (no limit) and an unlimited number of parts was
     * accepted.
     */
    @Test
    public void testQueryStringParametersExceedLimit() throws Exception {
        PartCountClient client = doTest(5, 200, "a=1&b=2&c=3&d=4&e=5&f=6", true);

        Assert.assertTrue(client.getResponseLine(), client.isResponse200());
        String body = client.getResponseBody().trim();
        Assert.assertTrue(body, body.startsWith("exception="));
        Assert.assertTrue(body, body.contains(FILE_COUNT_LIMIT_EXCEEDED));
        Assert.assertTrue(body, body.endsWith("|published=0"));
    }


    /*
     * CVE-2025-48988: maxPartCount bounds the total number of parts
     * independently of maxParameterCount, so a connector with an unbounded
     * parameter count is still protected against a request with an
     * excessive number of parts.
     */
    @Test
    public void testPartCountExceedsMaxPartCount() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxt = tomcat.addContext("", TEMP_DIR);

        Wrapper w = Tomcat.addServlet(ctxt, "parts", new PartsServlet(false));
        // Tomcat.addServlet() does not process annotations so the multipart
        // configuration has to be set explicitly. Use a large file size
        // threshold so the parts are held in memory rather than on disk.
        w.setMultipartConfigElement(new MultipartConfigElement(TEMP_DIR, -1, -1, 1024 * 1024));
        ctxt.addServletMappingDecoded(URI, "parts");

        tomcat.getConnector().setMaxParameterCount(-1);
        tomcat.getConnector().setMaxPartCount(5);

        tomcat.start();

        PartCountClient client = new PartCountClient();
        client.setPort(getPort());
        client.setRequest(buildRequest(6, null));

        client.connect();
        client.processRequest();
        client.disconnect();

        Assert.assertTrue(client.getResponseLine(), client.isResponse200());
        String body = client.getResponseBody().trim();
        Assert.assertTrue(body, body.startsWith("exception="));
        Assert.assertTrue(body, body.contains(FILE_COUNT_LIMIT_EXCEEDED));
        Assert.assertTrue(body, body.endsWith("|published=0"));
    }


    private PartCountClient doTest(int maxParameterCount, int partCount, String queryString,
            boolean parseParametersFirst) throws Exception {

        Tomcat tomcat = getTomcatInstance();
        Context ctxt = tomcat.addContext("", TEMP_DIR);

        Wrapper w = Tomcat.addServlet(ctxt, "parts", new PartsServlet(parseParametersFirst));
        // Tomcat.addServlet() does not process annotations so the multipart
        // configuration has to be set explicitly. Use a large file size
        // threshold so the parts are held in memory rather than on disk.
        w.setMultipartConfigElement(new MultipartConfigElement(TEMP_DIR, -1, -1, 1024 * 1024));
        ctxt.addServletMappingDecoded(URI, "parts");

        tomcat.getConnector().setMaxParameterCount(maxParameterCount);

        tomcat.start();

        PartCountClient client = new PartCountClient();
        client.setPort(getPort());
        client.setRequest(buildRequest(partCount, queryString));

        client.connect();
        client.processRequest();
        client.disconnect();

        return client;
    }


    private String[] buildRequest(int partCount, String queryString) {
        StringBuilder body = new StringBuilder();
        for (int i = 0; i < partCount; i++) {
            body.append("--").append(BOUNDARY).append(CRLF);
            // Note the file name. Parts with a file name were not counted
            // towards maxParameterCount before the fix for CVE-2023-24998.
            body.append("Content-Disposition: form-data; name=\"part").append(i)
                    .append("\"; filename=\"file").append(i).append(".txt\"").append(CRLF);
            body.append("Content-Type: application/octet-stream").append(CRLF);
            body.append(CRLF);
            body.append("data").append(i).append(CRLF);
        }
        body.append("--").append(BOUNDARY).append("--").append(CRLF);

        // Re-encode the body so that bytes == characters
        String content = new String(body.toString().getBytes(StandardCharsets.UTF_8),
                StandardCharsets.ISO_8859_1);

        StringBuilder request = new StringBuilder();
        request.append("POST ").append(URI);
        if (queryString != null) {
            request.append('?').append(queryString);
        }
        request.append(" HTTP/1.1").append(CRLF);
        request.append("Host: localhost:").append(getPort()).append(CRLF);
        request.append("Connection: close").append(CRLF);
        request.append("Content-Type: multipart/form-data; boundary=").append(BOUNDARY).append(CRLF);
        request.append("Content-Length: ").append(content.length()).append(CRLF);
        request.append(CRLF);
        request.append(content);

        return new String[] { request.toString() };
    }


    private static class PartsServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final boolean parseParametersFirst;

        PartsServlet(boolean parseParametersFirst) {
            this.parseParametersFirst = parseParametersFirst;
        }

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {

            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");

            String result;
            try {
                if (parseParametersFirst) {
                    req.getParameterNames();
                }
                Collection<Part> parts = req.getParts();
                result = "parts=" + (parts == null ? "null" : Integer.toString(parts.size()));
            } catch (Throwable t) {
                Throwable root = t;
                while (root.getCause() != null) {
                    root = root.getCause();
                }
                result = "exception=" + root.getClass().getName();
            }

            // Check the parts that have been published on the internal request
            // object. Rejected requests must not publish any parts.
            Collection<Part> published = ((RequestFacade) req).request.parts;
            result += "|published=" + (published == null ? "null" : Integer.toString(published.size()));

            // Set an explicit content length so the response is not chunked and
            // the test can compare the body exactly.
            resp.setContentLength(result.length());
            PrintWriter out = resp.getWriter();
            out.print(result);
            resp.flushBuffer();
        }
    }


    private static class PartCountClient extends SimpleHttpClient {

        @Override
        public boolean isResponseBodyOK() {
            return true;
        }
    }
}
