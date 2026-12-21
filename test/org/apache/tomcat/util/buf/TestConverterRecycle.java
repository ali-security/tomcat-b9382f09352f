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
package org.apache.tomcat.util.buf;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CoderResult;

import org.junit.Assert;
import org.junit.Test;

/**
 * A failure while resetting the decoder/encoder must not prevent the rest of
 * the recycling process from running else data buffered for one request can
 * leak into the next one.
 */
public class TestConverterRecycle {

    /**
     * The leftover byte retained by the converter at the end of one request
     * must not be visible to the next request even if resetting the decoder
     * fails.
     */
    @Test
    public void testB2CRecycleWithFailingDecoderReset() throws Exception {
        B2CConverter conv = new B2CConverter(new DecoderResetFailureCharset());

        // Request one. Two bytes make one character. Three bytes are supplied
        // so one complete character is decoded and the trailing byte is
        // retained in the converter's leftovers buffer.
        ByteChunk bc = new ByteChunk();
        CharChunk cc = new CharChunk();
        bc.append(new byte[] { 0x00, 0x41, 0x00 }, 0, 3);
        cc.allocate(16, -1);
        conv.convert(bc, cc, false);
        Assert.assertEquals("A", cc.toString());

        // Recycling must complete even though resetting the decoder fails.
        conv.recycle();

        // Request two. If the leftover byte from request one was not
        // discarded it is combined with the first byte of this request and
        // the caller sees a corrupt, leaked character rather than 'B'.
        ByteChunk bc2 = new ByteChunk();
        CharChunk cc2 = new CharChunk();
        bc2.append(new byte[] { 0x00, 0x42 }, 0, 2);
        cc2.allocate(16, -1);
        conv.convert(bc2, cc2, false);
        Assert.assertEquals("B", cc2.toString());
    }


    /**
     * The leftover character retained by the converter at the end of one
     * request must not be visible to the next request even if resetting the
     * encoder fails.
     */
    @Test
    public void testC2BRecycleWithFailingEncoderReset() throws Exception {
        C2BConverter conv = new C2BConverter(new EncoderResetFailureCharset());

        // Request one. Two characters make one byte. Three characters are
        // supplied so the trailing character is retained in the converter's
        // leftovers buffer.
        CharChunk cc = new CharChunk();
        ByteChunk bc = new ByteChunk();
        cc.allocate(16, -1);
        bc.allocate(16, -1);
        cc.append(new char[] { 0x0000, 'A', 0x0000 }, 0, 3);
        conv.convert(cc, bc);
        Assert.assertEquals("A", bc.toString());
        Assert.assertTrue("Test set-up failure - no leftover character",
                conv.isUndeflow());

        // Recycling must complete even though resetting the encoder fails.
        conv.recycle();

        Assert.assertFalse("Leftover character leaked from the previous request",
                conv.isUndeflow());
    }


    /**
     * A Charset that uses two bytes per character and whose decoder always
     * fails to reset. An odd number of bytes therefore always leaves a
     * leftover byte in the converter.
     */
    private static class DecoderResetFailureCharset extends Charset {

        DecoderResetFailureCharset() {
            super("X-Tomcat-Test-Decoder-Reset-Failure", null);
        }

        @Override
        public boolean contains(Charset cs) {
            return false;
        }

        @Override
        public boolean canEncode() {
            return false;
        }

        @Override
        public CharsetDecoder newDecoder() {
            return new ResetFailureDecoder(this);
        }

        @Override
        public CharsetEncoder newEncoder() {
            throw new UnsupportedOperationException();
        }
    }


    /**
     * A Charset that uses two characters per byte and whose encoder always
     * fails to reset. An odd number of characters therefore always leaves a
     * leftover character in the converter. The decoder is a plain single byte
     * decoder since it is only used to validate the encoder's replacement.
     */
    private static class EncoderResetFailureCharset extends Charset {

        EncoderResetFailureCharset() {
            super("X-Tomcat-Test-Encoder-Reset-Failure", null);
        }

        @Override
        public boolean contains(Charset cs) {
            return false;
        }

        @Override
        public CharsetDecoder newDecoder() {
            return new SingleByteDecoder(this);
        }

        @Override
        public CharsetEncoder newEncoder() {
            return new ResetFailureEncoder(this);
        }
    }


    private static class ResetFailureDecoder extends CharsetDecoder {

        ResetFailureDecoder(Charset cs) {
            super(cs, 0.5f, 1.0f);
        }

        @Override
        protected CoderResult decodeLoop(ByteBuffer in, CharBuffer out) {
            while (in.remaining() > 1) {
                if (!out.hasRemaining()) {
                    return CoderResult.OVERFLOW;
                }
                int high = in.get() & 0xFF;
                int low = in.get() & 0xFF;
                out.put((char) ((high << 8) | low));
            }
            return CoderResult.UNDERFLOW;
        }

        @Override
        protected void implReset() {
            throw new IllegalStateException("Simulated decoder reset failure");
        }
    }


    private static class SingleByteDecoder extends CharsetDecoder {

        SingleByteDecoder(Charset cs) {
            super(cs, 1.0f, 1.0f);
        }

        @Override
        protected CoderResult decodeLoop(ByteBuffer in, CharBuffer out) {
            while (in.hasRemaining()) {
                if (!out.hasRemaining()) {
                    return CoderResult.OVERFLOW;
                }
                out.put((char) (in.get() & 0xFF));
            }
            return CoderResult.UNDERFLOW;
        }
    }


    private static class ResetFailureEncoder extends CharsetEncoder {

        ResetFailureEncoder(Charset cs) {
            super(cs, 0.5f, 1.0f);
        }

        @Override
        protected CoderResult encodeLoop(CharBuffer in, ByteBuffer out) {
            while (in.remaining() > 1) {
                if (!out.hasRemaining()) {
                    return CoderResult.OVERFLOW;
                }
                in.get();
                out.put((byte) in.get());
            }
            return CoderResult.UNDERFLOW;
        }

        @Override
        protected void implReset() {
            throw new IllegalStateException("Simulated encoder reset failure");
        }
    }
}
