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
package org.apache.catalina.servlets;

import java.io.File;
import java.nio.file.Files;

import javax.servlet.ServletContext;

import org.junit.Assert;
import org.junit.Test;

import static org.apache.catalina.startup.SimpleHttpClient.CRLF;
import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.ExpandWar;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests that the temporary files used by partial PUT are not created at a
 * location that is derived from the (attacker controlled) request path and that
 * they are always cleaned up.
 *
 * Historically, the temporary file name was built by replacing every '/' in the
 * resource path with '.'. That made the name predictable, allowed different
 * resource paths to collide on a single temporary file (path equivalence) and
 * allowed an attacker to place arbitrary content at a known name inside the
 * web application work directory - the vector exploited by CVE-2025-24813.
 */
public class TestDefaultServletPartialPut extends TomcatBaseTest {

    private File tempDocBase;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        tempDocBase = Files.createTempDirectory(getTemporaryDirectory().toPath(), "put").toFile();
    }


    @Override
    public void tearDown() throws Exception {
        try {
            super.tearDown();
        } finally {
            ExpandWar.deleteDir(tempDocBase, false);
        }
    }


    private Context startTomcatWithWritableDefaultServlet() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxt = tomcat.addContext("", tempDocBase.getAbsolutePath());

        Wrapper w = Tomcat.addServlet(ctxt, "default", DefaultServlet.class.getName());
        w.addInitParameter("readonly", "false");
        ctxt.addServletMappingDecoded("/", "default");

        tomcat.start();

        // Disable caching so the tests always see the current state on disk
        ctxt.getResources().setCachingAllowed(false);

        return ctxt;
    }


    private static File getTempDir(Context ctxt) {
        File tempDir = (File) ctxt.getServletContext().getAttribute(ServletContext.TEMPDIR);
        Assert.assertNotNull("No ServletContext temporary directory", tempDir);
        return tempDir;
    }


    /*
     * The RCE vector. A partial PUT of /1.session must not create a file called
     * '.1.session' in the web application work (temporary) directory. Such a
     * file, with fully attacker controlled content, is what allowed remote code
     * execution via a file based session manager.
     */
    @Test
    public void testPartialPutDoesNotCreatePredictableTempFile() throws Exception {
        Context ctxt = startTomcatWithWritableDefaultServlet();
        File tempDir = getTempDir(ctxt);

        String body = "malicious-serialized-payload";

        PutClient putClient = new PutClient(getPort());
        putClient.setRequest(new String[] {
                "PUT /1.session HTTP/1.1" + CRLF +
                "Host: localhost:" + getPort() + CRLF +
                "Content-Range: bytes=0-" + (body.length() - 1) + "/" + body.length() + CRLF +
                "Content-Length: " + body.length() + CRLF +
                CRLF +
                body
        });
        putClient.connect();
        putClient.processRequest(false);
        putClient.disconnect();

        // The path derived temporary file must never be created
        File predictable = new File(tempDir, ".1.session");
        Assert.assertFalse("Partial PUT created the predictable temporary file [" +
                predictable.getAbsolutePath() + "]", predictable.exists());

        // Nor may any other temporary file be left behind
        assertNoTempFilesLeftBehind(tempDir);
    }


    /*
     * The path equivalence / information disclosure vector. Two different
     * resource paths ('/pub/secret/x.txt' and '/pub/secret.x.txt') used to map
     * onto the same temporary file ('.pub.secret.x.txt'), so content written for
     * one path could leak into the resource written for the other path.
     */
    @Test
    public void testPartialPutTempFilesDoNotCollide() throws Exception {
        Context ctxt = startTomcatWithWritableDefaultServlet();
        File tempDir = getTempDir(ctxt);

        // '/pub' exists so that the second PUT can be written, '/pub/secret'
        // does not so that the first PUT cannot be written.
        File pubDir = new File(tempDocBase, "pub");
        Assert.assertTrue(pubDir.mkdirs());

        String secret = "SECRET!!";

        // Partial PUT that cannot be written to the web application. With the
        // vulnerable code this still leaves the body in '.pub.secret.x.txt'.
        PutClient putClient = new PutClient(getPort());
        putClient.setRequest(new String[] {
                "PUT /pub/secret/x.txt HTTP/1.1" + CRLF +
                "Host: localhost:" + getPort() + CRLF +
                "Content-Range: bytes=0-" + (secret.length() - 1) + "/" + secret.length() + CRLF +
                "Content-Length: " + secret.length() + CRLF +
                CRLF +
                secret
        });
        putClient.connect();
        putClient.processRequest(false);
        putClient.disconnect();

        // Partial PUT to the path equivalent resource. Only a single byte, at
        // offset 8, is provided by this request.
        int length = secret.length() + 1;
        putClient = new PutClient(getPort());
        putClient.setRequest(new String[] {
                "PUT /pub/secret.x.txt HTTP/1.1" + CRLF +
                "Host: localhost:" + getPort() + CRLF +
                "Content-Range: bytes=" + secret.length() + "-" + secret.length() + "/" + length + CRLF +
                "Content-Length: 1" + CRLF +
                CRLF +
                "X"
        });
        putClient.connect();
        putClient.processRequest(false);
        putClient.disconnect();

        // The content of the first PUT must not be observable via the second
        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/pub/secret.x.txt", responseBody, null);
        Assert.assertEquals(200, rc);
        Assert.assertFalse("Content of the partial PUT to [/pub/secret/x.txt] leaked into " +
                "[/pub/secret.x.txt]", responseBody.toString().contains(secret));

        Assert.assertFalse("Partial PUT created the predictable temporary file",
                new File(tempDir, ".pub.secret.x.txt").exists());

        assertNoTempFilesLeftBehind(tempDir);
    }


    /*
     * If reading the request body fails part way through, the temporary file
     * must still be removed.
     */
    @Test
    public void testPartialPutTempFileRemovedAfterFailedBodyRead() throws Exception {
        Context ctxt = startTomcatWithWritableDefaultServlet();
        File tempDir = getTempDir(ctxt);

        // A valid chunk followed by an invalid chunk size. The read of the
        // request body therefore throws part way through executePartialPut().
        PutClient putClient = new PutClient(getPort());
        putClient.setRequest(new String[] {
                "PUT /test.txt HTTP/1.1" + CRLF +
                "Host: localhost:" + getPort() + CRLF +
                "Content-Range: bytes=0-7/8" + CRLF +
                "Transfer-Encoding: chunked" + CRLF +
                "Connection: close" + CRLF +
                CRLF +
                "4" + CRLF +
                "ABCD" + CRLF +
                "Z" + CRLF
        });
        putClient.connect();
        try {
            putClient.processRequest(false);
        } catch (Exception e) {
            // The connection may be dropped before a response is read. Either
            // way, the temporary file must have been cleaned up.
        }
        putClient.disconnect();

        assertNoTempFilesLeftBehind(tempDir);
    }


    private static void assertNoTempFilesLeftBehind(File tempDir) {
        File[] files = tempDir.listFiles();
        if (files == null) {
            return;
        }
        for (File file : files) {
            // The temporary files created by the fixed code
            Assert.assertFalse("Partial PUT left the temporary file [" +
                    file.getAbsolutePath() + "] behind", file.getName().startsWith("put-part-"));
            // The temporary files created by the vulnerable code
            Assert.assertFalse("Partial PUT left the temporary file [" +
                    file.getAbsolutePath() + "] behind",
                    file.getName().startsWith(".") && file.getName().endsWith(".txt"));
        }
    }


    private static class PutClient extends SimpleHttpClient {

        PutClient(int port) {
            setPort(port);
        }


        @Override
        public boolean isResponseBodyOK() {
            return false;
        }
    }
}
