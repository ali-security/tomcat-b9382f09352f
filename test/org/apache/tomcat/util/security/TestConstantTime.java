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
package org.apache.tomcat.util.security;

import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.ByteChunk;

public class TestConstantTime {

    // --------------------------------------- equals(String, String, boolean)

    @Test
    public void testStringEqual() {
        Assert.assertTrue(ConstantTime.equals(new String("SECRET"), "SECRET", false));
        Assert.assertTrue(ConstantTime.equals(new String("SECRET"), "SECRET", true));
    }


    @Test
    public void testStringNotEqualSameLength() {
        Assert.assertFalse(ConstantTime.equals("SECRET", "SECREX", false));
        Assert.assertFalse(ConstantTime.equals("SECRET", "XECRET", false));
        Assert.assertFalse(ConstantTime.equals("SECRET", "SXCRET", false));
    }


    @Test
    public void testStringNotEqualDifferentLength() {
        // Shorter second argument
        Assert.assertFalse(ConstantTime.equals("SECRET", "SECRE", false));
        // Longer second argument
        Assert.assertFalse(ConstantTime.equals("SECRET", "SECRETS", false));
        // Repeated content must not fool the index2 wrap
        Assert.assertFalse(ConstantTime.equals("SECRETSECRET", "SECRET", false));
        Assert.assertFalse(ConstantTime.equals("SECRET", "SECRETSECRET", false));
    }


    @Test
    public void testStringIgnoreCase() {
        Assert.assertTrue(ConstantTime.equals("secret", "SECRET", true));
        Assert.assertTrue(ConstantTime.equals("SeCrEt", "sEcReT", true));
        Assert.assertFalse(ConstantTime.equals("secret", "SECRET", false));
        Assert.assertFalse(ConstantTime.equals("SeCrEt", "sEcReT", false));
        // Case insensitivity must not make different values equal
        Assert.assertFalse(ConstantTime.equals("secret", "SECREX", true));
    }


    @Test
    public void testStringNull() {
        Assert.assertTrue(ConstantTime.equals(null, null, false));
        Assert.assertTrue(ConstantTime.equals(null, null, true));
        Assert.assertFalse(ConstantTime.equals("SECRET", null, false));
        Assert.assertFalse(ConstantTime.equals(null, "SECRET", false));
    }


    @Test
    public void testStringEmpty() {
        Assert.assertTrue(ConstantTime.equals(new String(""), "", false));
        Assert.assertFalse(ConstantTime.equals("", "SECRET", false));
        Assert.assertFalse(ConstantTime.equals("SECRET", "", false));
    }


    @Test
    public void testStringSameInstance() {
        String s = "SECRET";
        Assert.assertTrue(ConstantTime.equals(s, s, false));
    }


    /**
     * The hex encoded digest comparison in
     * {@code DigestCredentialHandlerBase#matchesSaltIterationsEncoded(String, String)} used to use
     * {@link String#equalsIgnoreCase(String)}. Confirm the constant time replacement agrees with it for hex encoded
     * input.
     */
    @Test
    public void testStringHexEncodedIgnoreCase() {
        String lower = "0123456789abcdef";
        String upper = "0123456789ABCDEF";
        Assert.assertEquals(lower.equalsIgnoreCase(upper), ConstantTime.equals(lower, upper, true));
        Assert.assertTrue(ConstantTime.equals(lower, upper, true));
        Assert.assertFalse(ConstantTime.equals(lower, "0123456789ABCDEE", true));
        Assert.assertFalse(ConstantTime.equals(lower, "0123456789ABCDE", true));
    }


    // --------------------------------------- equals(ByteChunk, String)

    @Test
    public void testByteChunkEqual() {
        Assert.assertTrue(ConstantTime.equals(newByteChunk("SECRET"), "SECRET"));
    }


    @Test
    public void testByteChunkNotEqualSameLength() {
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECRET"), "SECREX"));
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECRET"), "XECRET"));
    }


    @Test
    public void testByteChunkNotEqualDifferentLength() {
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECRET"), "SECRE"));
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECRET"), "SECRETS"));
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECRETSECRET"), "SECRET"));
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECRET"), "SECRETSECRET"));
    }


    @Test
    public void testByteChunkNull() {
        Assert.assertTrue(ConstantTime.equals((ByteChunk) null, null));
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECRET"), null));
        Assert.assertFalse(ConstantTime.equals((ByteChunk) null, "SECRET"));
    }


    @Test
    public void testByteChunkEmpty() {
        Assert.assertTrue(ConstantTime.equals(newByteChunk(""), ""));
        Assert.assertFalse(ConstantTime.equals(newByteChunk(""), "SECRET"));
        Assert.assertFalse(ConstantTime.equals(newByteChunk("SECRET"), ""));
    }


    /**
     * The data of interest in a ByteChunk rarely starts at the beginning of the underlying buffer. That is the case
     * for the AJP secret which is compared from within the AJP packet buffer. The comparison must therefore start at
     * {@link ByteChunk#getStart()} rather than at index zero of the buffer.
     */
    @Test
    public void testByteChunkNonZeroOffsetMatch() {
        byte[] buffer = "XXSECRETYYY".getBytes(StandardCharsets.ISO_8859_1);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buffer, 2, 6);
        Assert.assertEquals(2, bc.getStart());
        Assert.assertEquals(6, bc.getLength());
        Assert.assertTrue(ConstantTime.equals(bc, "SECRET"));
    }


    /**
     * The mirror image of {@link #testByteChunkNonZeroOffsetMatch()}. Data that matches at the start of the buffer but
     * not within the chunk itself must not be reported as equal.
     */
    @Test
    public void testByteChunkNonZeroOffsetNoMatch() {
        byte[] buffer = "SECRETXXXXXX".getBytes(StandardCharsets.ISO_8859_1);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buffer, 6, 6);
        Assert.assertEquals(6, bc.getStart());
        Assert.assertEquals(6, bc.getLength());
        Assert.assertFalse(ConstantTime.equals(bc, "SECRET"));
        Assert.assertTrue(ConstantTime.equals(bc, "XXXXXX"));
    }


    /**
     * Bytes with the high bit set must be compared as unsigned values (ISO-8859-1 semantics) rather than as sign
     * extended (negative) ints.
     */
    @Test
    public void testByteChunkHighBytes() {
        // S, e-acute, c, r, e, t
        byte[] buffer = new byte[] { 'S', (byte) 0xE9, 'c', 'r', 'e', 't' };
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buffer, 0, buffer.length);
        Assert.assertTrue(ConstantTime.equals(bc, new String(buffer, StandardCharsets.ISO_8859_1)));
        // S, e-circumflex, c, r, e, t
        byte[] other = new byte[] { 'S', (byte) 0xEA, 'c', 'r', 'e', 't' };
        Assert.assertFalse(ConstantTime.equals(bc, new String(other, StandardCharsets.ISO_8859_1)));
    }


    // --------------------------------------- equals(byte[], byte[])

    @Test
    public void testByteArrayEqual() {
        Assert.assertTrue(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 3 }));
        Assert.assertTrue(ConstantTime.equals(new byte[0], new byte[0]));
        Assert.assertTrue(ConstantTime.equals(new byte[] { (byte) 0xFF, 0 },
                new byte[] { (byte) 0xFF, 0 }));
    }


    @Test
    public void testByteArrayNotEqual() {
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 4 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2 }, new byte[] { 1, 2, 3 }));
        Assert.assertFalse(ConstantTime.equals(new byte[0], new byte[] { 1 }));
    }


    @Test
    public void testByteArraySameInstance() {
        byte[] b = new byte[] { 1, 2, 3 };
        Assert.assertTrue(ConstantTime.equals(b, b));
    }


    private static ByteChunk newByteChunk(String s) {
        byte[] bytes = s.getBytes(StandardCharsets.ISO_8859_1);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(bytes, 0, bytes.length);
        return bc;
    }
}
