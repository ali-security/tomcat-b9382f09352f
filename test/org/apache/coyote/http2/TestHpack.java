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

import java.nio.ByteBuffer;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.http.MimeHeaders;
import org.apache.tomcat.util.http.parser.HttpParser;

public class TestHpack {

    @Test
    public void testEncode() throws Exception {
        MimeHeaders headers = new MimeHeaders();
        headers.setValue("header1").setString("value1");
        headers.setValue(":status").setString("200");
        headers.setValue("header2").setString("value2");
        ByteBuffer output = ByteBuffer.allocate(512);
        HpackEncoder encoder = new HpackEncoder();
        encoder.encode(headers, output);
        output.flip();
        // Size is supposed to be 33 without huffman, or 27 with it
        // TODO: use the HpackHeaderFunction to enable huffman predictably
        Assert.assertEquals(27, output.remaining());
        output.clear();
        encoder.encode(headers, output);
        output.flip();
        // Size is now 3 after using the table
        Assert.assertEquals(3, output.remaining());
    }

    @Test
    public void testDecode() throws Exception {
        MimeHeaders headers = new MimeHeaders();
        headers.setValue("header1").setString("value1");
        headers.setValue(":status").setString("200");
        headers.setValue("header2").setString("value2");
        ByteBuffer output = ByteBuffer.allocate(512);
        HpackEncoder encoder = new HpackEncoder();
        encoder.encode(headers, output);
        output.flip();
        MimeHeaders headers2 = new MimeHeaders();
        HpackDecoder decoder = new HpackDecoder();
        decoder.setHeaderEmitter(new HeadersListener(headers2));
        decoder.decode(output);
        // Redo (table is supposed to be updated)
        output.clear();
        encoder.encode(headers, output);
        output.flip();
        headers2.recycle();
        Assert.assertEquals(3, output.remaining());
        // Check that the decoder is using the table right
        decoder.decode(output);
        Assert.assertEquals("value2", headers2.getHeader("header2"));
    }

    private static class HeadersListener implements HpackDecoder.HeaderEmitter {
        private final MimeHeaders headers;
        public HeadersListener(MimeHeaders headers) {
            this.headers = headers;
        }
        @Override
        public void emitHeader(String name, String value) {
            headers.setValue(name).setString(value);
        }
        @Override
        public void setHeaderException(StreamException streamException) {
            // NO-OP
        }
        @Override
        public void validateHeaders() throws StreamException {
            // NO-OP
        }
    }

    @Test
    public void testHeaderValueBug60451() throws HpackException {
        doTestHeaderValueBug60451("fooébar");
    }

    @Test
    public void testHeaderValueFullRange() {
        for (int i = 0; i < 256; i++) {
            // Skip the control characters except VTAB
            if (i == 9 || i > 31 && i < 127 || i > 127) {
                try {
                    doTestHeaderValueBug60451("foo" + Character.toString((char) i)  + "bar");
                } catch (Exception e) {
                    e.printStackTrace();
                    Assert.fail(e.getMessage() + "[" + i + "]");
                }
            }
        }
    }

    @Test(expected=HpackException.class)
    public void testExcessiveStringLiteralPadding() throws Exception {
        MimeHeaders headers = new MimeHeaders();
        headers.setValue("X-test").setString("foobar");
        ByteBuffer output = ByteBuffer.allocate(512);
        HpackEncoder encoder = new HpackEncoder();
        encoder.encode(headers, output);
        // Hack the output buffer to extend the EOS marker for the header value
        // by another byte
        output.array()[7] = (byte) -122;
        output.put((byte) -1);
        output.flip();
        MimeHeaders headers2 = new MimeHeaders();
        HpackDecoder decoder = new HpackDecoder();
        decoder.setHeaderEmitter(new HeadersListener(headers2));
        decoder.decode(output);
    }


    /*
     * HTTP/2 field names must be tokens and must be lower case. Check every
     * character in every position of a field name that is not Huffman encoded.
     */
    @Test
    public void testLiteralFieldNameAllCharacters() throws Exception {
        for (int i = 0; i < 256; i++) {
            char c = (char) i;
            boolean valid = HttpParser.isToken(c) && !Character.isUpperCase(c);
            doTestLiteralHeaderField(c + "x-t", "x-v", valid);
            doTestLiteralHeaderField("x-" + c + "t", "x-v", valid);
            doTestLiteralHeaderField("x-t" + c, "x-v", valid);
        }
    }


    /*
     * HTTP/2 field values have the same criteria as HTTP/1.1. The first and the
     * last character must be a field-vchar. Any character in between must be
     * field-content (field-vchar plus SP and HTAB).
     */
    @Test
    public void testLiteralFieldValueAllCharacters() throws Exception {
        for (int i = 0; i < 256; i++) {
            char c = (char) i;
            doTestLiteralHeaderField("x-test", c + "x-v", HttpParser.isFieldVChar(c));
            doTestLiteralHeaderField("x-test", "x-" + c + "v", HttpParser.isFieldContent(c));
            doTestLiteralHeaderField("x-test", "x-v" + c, HttpParser.isFieldVChar(c));
            doTestLiteralHeaderField("x-test", "" + c, HttpParser.isFieldVChar(c));
        }
    }


    /*
     * Explicit regression tests for the characters that make HTTP request
     * smuggling / response splitting possible if they are allowed through the
     * HPACK decoder.
     */
    @Test
    public void testLiteralSmugglingCharacters() throws Exception {
        // CR, LF, NUL and SP injected into a field name or a field value must
        // all be rejected
        int[] illegal = new int[] { 0x00, 0x0A, 0x0D, 0x20 };
        for (int c : illegal) {
            doTestLiteralHeaderField("x-" + (char) c + "t", "x-v", false);
            doTestLiteralHeaderField("x-t", "x-" + (char) c + "v" , c == 0x20);
            doTestLiteralHeaderField("x-t", (char) c + "x-v", false);
            doTestLiteralHeaderField("x-t", "x-v" + (char) c, false);
        }
        // An upper case field name is not permitted for HTTP/2
        doTestLiteralHeaderField("X-test", "x-value", false);
        doTestLiteralHeaderField("x-Test", "x-value", false);
    }


    private void doTestLiteralHeaderField(String name, String value, boolean valid)
            throws Exception {
        ByteBuffer buffer = ByteBuffer.allocate(64 + name.length() + value.length());
        // Literal header field without indexing - new name
        buffer.put((byte) 0x00);
        // Name (not Huffman encoded)
        buffer.put((byte) name.length());
        for (int i = 0; i < name.length(); i++) {
            buffer.put((byte) name.charAt(i));
        }
        // Value (not Huffman encoded)
        buffer.put((byte) value.length());
        for (int i = 0; i < value.length(); i++) {
            buffer.put((byte) value.charAt(i));
        }
        buffer.flip();

        HpackDecoder decoder = new HpackDecoder();
        HeaderCollector collector = new HeaderCollector();
        decoder.setHeaderEmitter(collector);

        try {
            decoder.decode(buffer);
            if (!valid) {
                Assert.fail("Invalid header [" + name + "]/[" + value + "] was accepted");
            }
            Assert.assertEquals(name, collector.name);
            Assert.assertEquals(value, collector.value);
        } catch (IllegalArgumentException iae) {
            if (valid) {
                Assert.fail("Valid header [" + name + "]/[" + value + "] was rejected with [" +
                        iae.getMessage() + "]");
            }
        }
    }


    private static class HeaderCollector implements HpackDecoder.HeaderEmitter {
        private String name;
        private String value;

        @Override
        public void emitHeader(String name, String value) {
            this.name = name;
            this.value = value;
        }

        @Override
        public void setHeaderException(StreamException streamException) {
            // NO-OP
        }

        @Override
        public void validateHeaders() throws StreamException {
            // NO-OP
        }
    }


    private void doTestHeaderValueBug60451(String filename) throws HpackException {
        String headerName = "Content-Disposition";
        String headerValue = "attachment;filename=\"" + filename + "\"";
        MimeHeaders headers = new MimeHeaders();
        headers.setValue(headerName).setString(headerValue);
        ByteBuffer output = ByteBuffer.allocate(512);
        HpackEncoder encoder = new HpackEncoder();
        encoder.encode(headers, output);
        output.flip();
        MimeHeaders headers2 = new MimeHeaders();
        HpackDecoder decoder = new HpackDecoder();
        decoder.setHeaderEmitter(new HeadersListener(headers2));
        decoder.decode(output);
        Assert.assertEquals(headerValue, headers2.getHeader(headerName));
    }
}
