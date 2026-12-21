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
import java.io.InputStream;
import java.util.Collection;
import java.util.Collections;

import javax.servlet.http.Cookie;
import javax.servlet.http.Part;

import org.junit.Assert;
import org.junit.Test;

public class TestRequestRecycle {

    /**
     * An error while deleting the temporary file associated with an uploaded
     * part must not prevent the remainder of the recycling process from
     * running else state leaks from the current request to the next one.
     */
    @Test
    public void testRecycleWithFailingPart() {
        Request request = new Request(null);
        request.setCoyoteRequest(new org.apache.coyote.Request());

        request.setAttribute("test-attribute", "test-value");
        request.setNote("test-note", "test-note-value");
        request.cookies = new Cookie[] { new Cookie("test-cookie", "test-cookie-value") };
        request.parts = Collections.<Part>singletonList(new FailingPart());

        // Must not propagate the failure reported by Part.delete()
        request.recycle();

        Assert.assertNull("Attribute leaked to the next request",
                request.getAttribute("test-attribute"));
        Assert.assertNull("Note leaked to the next request",
                request.getNote("test-note"));
        Assert.assertNull("Cookies leaked to the next request", request.cookies);
        Assert.assertNull("Parts leaked to the next request", request.parts);
    }


    /**
     * A Part that fails, with an unchecked exception, when the temporary file
     * that backs it is deleted.
     */
    private static class FailingPart implements Part {

        @Override
        public InputStream getInputStream() throws IOException {
            return null;
        }

        @Override
        public String getContentType() {
            return null;
        }

        @Override
        public String getName() {
            return "test-part";
        }

        @Override
        public String getSubmittedFileName() {
            return null;
        }

        @Override
        public long getSize() {
            return 0;
        }

        @Override
        public void write(String fileName) throws IOException {
            // NO-OP
        }

        @Override
        public void delete() throws IOException {
            throw new IllegalStateException("Simulated failure deleting the temporary file");
        }

        @Override
        public String getHeader(String name) {
            return null;
        }

        @Override
        public Collection<String> getHeaders(String name) {
            return Collections.emptyList();
        }

        @Override
        public Collection<String> getHeaderNames() {
            return Collections.emptyList();
        }
    }
}
