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
package org.apache.catalina.webresources;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.InputStream;
import java.util.Set;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.WebResource;

public abstract class AbstractTestResourceSetMount
        extends AbstractTestResourceSet {

    @Override
    public final String getMount() {
        return "/mount";
    }

    @Test
    public final void testGetResourceAbove() {
        WebResource webResource = resourceRoot.getResource("/");
        Assert.assertFalse(webResource.exists());
    }

    @Test
    public final void testListAbove() {
        String[] results = resourceRoot.list("/");

        Assert.assertNotNull(results);
        Assert.assertEquals(1, results.length);
        Assert.assertEquals(getMount().substring(1), results[0]);
    }

    @Test
    public final void testListWebAppPathsAbove() {
        Set<String> results = resourceRoot.listWebAppPaths("/");

        Assert.assertNotNull(results);
        Assert.assertEquals(1, results.size());
        Assert.assertTrue(results.contains(getMount() + "/"));
    }

    @Test
    public void testMkdirAbove() {
        Assert.assertFalse(resourceRoot.mkdir("/"));
    }

    @Test
    public void testWriteAbove() {
        InputStream is = new ByteArrayInputStream("test".getBytes());
        Assert.assertFalse(resourceRoot.write("/", is, false));
    }

    /*
     * The mount point must only match a path if the character that follows the
     * mount point is a '/'. Otherwise the resources mounted below the web
     * application root are accessible via an unexpected path that is unlikely
     * to be protected by the same security constraints as the expected path.
     */
    @Test
    public final void testListWithoutLeadingFileSeperator() {
        String[] results = resourceRoot.list(getMount() + "d1");

        Assert.assertNotNull(results);
        Assert.assertEquals(0, results.length);
    }

    @Test
    public final void testListWebAppPathsWithoutLeadingFileSeperator() {
        Set<String> results = resourceRoot.listWebAppPaths(getMount() + "d1");

        Assert.assertNull(results);
    }

    @Test
    public final void testMkdirWithoutLeadingFileSeperator() {
        String newDirName = getNewDirName();

        Assert.assertFalse(resourceRoot.mkdir(getMount() + newDirName));
        Assert.assertFalse(new File(getBaseDir(), newDirName).exists());
    }

    @Test
    public final void testWriteWithoutLeadingFileSeperator() {
        String newFileName = getNewFileName();
        InputStream is = new ByteArrayInputStream("test".getBytes());

        Assert.assertFalse(resourceRoot.write(getMount() + newFileName, is, false));
        Assert.assertFalse(new File(getBaseDir(), newFileName).exists());
    }

    @Override
    public void testNoArgConstructor() {
        // NO-OP
    }
}
