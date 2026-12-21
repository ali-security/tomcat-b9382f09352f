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
package org.apache.catalina.core;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.servlet.http.HttpServletRequest;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Session;

public class TestApplicationHttpRequestRecycle {

    /**
     * An error while ending access to the session must not prevent the
     * remainder of the recycling process from running else state leaks from
     * the current request to the next one.
     */
    @Test
    public void testRecycleWithFailingSession() {
        StandardContext context = new StandardContext();
        context.setName("/test");

        HttpServletRequest request = (HttpServletRequest) Proxy.newProxyInstance(
                TestApplicationHttpRequestRecycle.class.getClassLoader(),
                new Class[] { HttpServletRequest.class }, new NullHandler());

        ApplicationHttpRequest wrapped = new ApplicationHttpRequest(request, context, false);

        AtomicBoolean endAccessCalled = new AtomicBoolean(false);
        wrapped.session = (Session) Proxy.newProxyInstance(
                TestApplicationHttpRequestRecycle.class.getClassLoader(),
                new Class[] { Session.class }, new FailingEndAccessHandler(endAccessCalled));

        // Must not propagate the failure reported by Session.endAccess()
        wrapped.recycle();

        Assert.assertTrue("Test set-up failure - Session.endAccess() was not called",
                endAccessCalled.get());
    }


    private static class NullHandler implements InvocationHandler {

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) {
            return null;
        }
    }


    private static class FailingEndAccessHandler implements InvocationHandler {

        private final AtomicBoolean endAccessCalled;

        FailingEndAccessHandler(AtomicBoolean endAccessCalled) {
            this.endAccessCalled = endAccessCalled;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) {
            if ("endAccess".equals(method.getName())) {
                endAccessCalled.set(true);
                throw new IllegalStateException("Simulated failure ending access to the session");
            }
            return null;
        }
    }
}
