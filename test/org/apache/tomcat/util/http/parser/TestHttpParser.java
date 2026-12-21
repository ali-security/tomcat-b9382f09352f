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
package org.apache.tomcat.util.http.parser;

import org.junit.Assert;
import org.junit.Test;

public class TestHttpParser {

    @Test
    public void testTokenDel() {
        Assert.assertFalse("DEL is not a token", HttpParser.isToken(127));
    }


    /*
     * The lookup tables are sized to cover the obs-text range (0x80 to 0xFF) so
     * the token table has to explicitly exclude everything above 0x7F.
     */
    @Test
    public void testTokenObsText() {
        for (int i = 128; i < 256; i++) {
            Assert.assertFalse("obs-text [" + i + "] is not a token", HttpParser.isToken(i));
        }
        Assert.assertFalse(HttpParser.isToken(256));
        Assert.assertFalse(HttpParser.isToken(-1));
        Assert.assertFalse(HttpParser.isToken(Integer.MAX_VALUE));
    }


    /*
     * field-vchar = VCHAR / obs-text
     * VCHAR       = %x21-7E
     * obs-text    = %x80-FF
     */
    @Test
    public void testIsFieldVChar() {
        for (int i = 0; i < 256; i++) {
            boolean expected = i >= 0x21 && i <= 0x7E || i >= 0x80 && i <= 0xFF;
            Assert.assertEquals("isFieldVChar(" + i + ")", Boolean.valueOf(expected),
                    Boolean.valueOf(HttpParser.isFieldVChar(i)));
        }
        Assert.assertFalse(HttpParser.isFieldVChar(256));
        Assert.assertFalse(HttpParser.isFieldVChar(-1));
        Assert.assertFalse(HttpParser.isFieldVChar(Integer.MAX_VALUE));
    }


    /*
     * field-content = field-vchar [ 1*( SP / HTAB / field-vchar ) field-vchar ]
     * so the characters permitted within a field value are the field-vchars
     * plus SP and HTAB.
     */
    @Test
    public void testIsFieldContent() {
        for (int i = 0; i < 256; i++) {
            boolean expected =
                    i >= 0x21 && i <= 0x7E || i >= 0x80 && i <= 0xFF || i == 0x20 || i == 0x09;
            Assert.assertEquals("isFieldContent(" + i + ")", Boolean.valueOf(expected),
                    Boolean.valueOf(HttpParser.isFieldContent(i)));
        }
        Assert.assertFalse(HttpParser.isFieldContent(256));
        Assert.assertFalse(HttpParser.isFieldContent(-1));
        Assert.assertFalse(HttpParser.isFieldContent(Integer.MAX_VALUE));
    }


    /*
     * The characters that enable request smuggling and response splitting must
     * never be accepted in a header field name or value.
     */
    @Test
    public void testFieldCharsUsedForSmuggling() {
        int[] neverValid = new int[] { 0x00, 0x0A, 0x0D, 0x7F };
        for (int c : neverValid) {
            Assert.assertFalse("isFieldVChar(" + c + ")", HttpParser.isFieldVChar(c));
            Assert.assertFalse("isFieldContent(" + c + ")", HttpParser.isFieldContent(c));
            Assert.assertFalse("isToken(" + c + ")", HttpParser.isToken(c));
        }
        // SP and HTAB may appear within a field value but not at either end and
        // never within a field name
        int[] innerOnly = new int[] { 0x09, 0x20 };
        for (int c : innerOnly) {
            Assert.assertFalse("isFieldVChar(" + c + ")", HttpParser.isFieldVChar(c));
            Assert.assertTrue("isFieldContent(" + c + ")", HttpParser.isFieldContent(c));
            Assert.assertFalse("isToken(" + c + ")", HttpParser.isToken(c));
        }
    }


    @Test
    public void testAbsolutePathRelaxedLargeInvalid() {
        HttpParser httpParser = new HttpParser(null, null);
        Assert.assertFalse(httpParser.isAbsolutePathRelaxed(Integer.MAX_VALUE));
    }


    @Test
    public void testAbsolutePathRelaxed01() {
        HttpParser httpParser = new HttpParser(null, null);
        Assert.assertFalse(httpParser.isAbsolutePathRelaxed('{'));
    }


    @Test
    public void testAbsolutePathRelaxed02() {
        HttpParser httpParser = new HttpParser("{", null);
        Assert.assertTrue(httpParser.isAbsolutePathRelaxed('{'));
    }


    @Test
    public void testAbsolutePathRelaxed03() {
        HttpParser httpParser = new HttpParser(null, "{");
        Assert.assertFalse(httpParser.isAbsolutePathRelaxed('{'));
    }


    @Test
    public void testAbsolutePathRelaxed04() {
        HttpParser httpParser = new HttpParser("\u1000", null);
        Assert.assertFalse(httpParser.isAbsolutePathRelaxed('{'));
    }


    @Test
    public void testAbsolutePathRelaxed05() {
        HttpParser httpParser = new HttpParser("", null);
        Assert.assertFalse(httpParser.isAbsolutePathRelaxed('{'));
    }


    @Test
    public void testQueryRelaxedLargeInvalid() {
        HttpParser httpParser = new HttpParser(null, null);
        Assert.assertFalse(httpParser.isQueryRelaxed(Integer.MAX_VALUE));
    }


    @Test
    public void testRequestTargetLargeInvalid() {
        Assert.assertTrue(HttpParser.isNotRequestTarget(Integer.MAX_VALUE));
    }


    @Test
    public void testHttpProtocolLargeInvalid() {
        Assert.assertFalse(HttpParser.isHttpProtocol(Integer.MAX_VALUE));
    }


    @Test
    public void testUserInfoLargeInvalid() {
        Assert.assertFalse(HttpParser.isUserInfo(Integer.MAX_VALUE));
    }


    @Test
    public void testAbsolutePathLargeInvalid() {
        Assert.assertFalse(HttpParser.isAbsolutePath(Integer.MAX_VALUE));
    }


    @Test
    public void testQueryLargeInvalid() {
        Assert.assertFalse(HttpParser.isQuery(Integer.MAX_VALUE));
    }


    @Test
    public void testUnquoteNull() {
        Assert.assertNull(HttpParser.unquote(null));
    }


    @Test
    public void testUnquoteShort() {
        String shortText = "a";
        Assert.assertEquals(shortText, HttpParser.unquote(shortText));
    }


    @Test
    public void testUnquoteUnquoted() {
        String shortText = "abcde";
        Assert.assertEquals(shortText, HttpParser.unquote(shortText));
    }


    @Test
    public void testUnquoteEscaped() {
        // Note: Test string is also Java escaped
        String shortText = "\"ab\\\"ab\"";
        String result = "ab\"ab";
        Assert.assertEquals(result, HttpParser.unquote(shortText));
    }


    @Test
    public void testUnquoteUnquotedEscaped() {
        // Note: Test string is also Java escaped
        String shortText = "ab\\\"ab";
        String result = "ab\"ab";
        Assert.assertEquals(result, HttpParser.unquote(shortText));
    }
}
