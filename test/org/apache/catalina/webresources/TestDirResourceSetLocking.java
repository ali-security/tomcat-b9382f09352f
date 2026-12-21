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
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.WebResource;
import org.apache.catalina.WebResourceLockSet.ResourceLock;
import org.apache.catalina.startup.ExpandWar;
import org.apache.catalina.startup.TomcatBaseTest;

/**
 * Tests the locking added to {@link DirResourceSet} to prevent concurrent reads
 * and writes (e.g. HTTP GET and PUT / DELETE) for the same path returning
 * resources with inconsistent metadata.
 */
public class TestDirResourceSetLocking {

    private static final String PATH = "/d1/d1-f1.txt";

    /*
     * Long enough that a genuinely non-blocking operation will have completed,
     * short enough that the test remains quick when the operation does block.
     */
    private static final long SHORT_WAIT_MS = 500;
    private static final long LONG_WAIT_S = 20;

    private static Path tempDir;
    private static File dir1;

    @BeforeClass
    public static void before() throws IOException {
        tempDir = Files.createTempDirectory("test", new FileAttribute[0]);
        dir1 = new File(tempDir.toFile(), "dir1");
        TomcatBaseTest.recursiveCopy(new File("test/webresources/dir1").toPath(), dir1.toPath());
    }

    @AfterClass
    public static void after() {
        ExpandWar.delete(tempDir.toFile());
    }


    private static DirResourceSet createDirResourceSet() {
        TesterWebResourceRoot root = new TesterWebResourceRoot();
        DirResourceSet dirResourceSet = new DirResourceSet(root, "/", dir1.getAbsolutePath(), "/");
        dirResourceSet.setReadOnly(false);
        root.setMainResources(dirResourceSet);
        return dirResourceSet;
    }


    /**
     * The ResourceLock for a given path has to be shared between all the
     * threads currently using that path. If it is not, the locking provides no
     * protection at all as each caller obtains a lock nobody else can see.
     */
    @Test
    public void testLockIsSharedForSamePath() {
        DirResourceSet dirResourceSet = createDirResourceSet();

        ResourceLock lock1 = dirResourceSet.lockForRead(PATH);
        ResourceLock lock2 = dirResourceSet.lockForRead(PATH);

        Assert.assertSame("Concurrent read locks for the same path must share a ResourceLock", lock1, lock2);
        Assert.assertEquals(2, lock1.count.get());

        dirResourceSet.unlockForRead(lock2);
        Assert.assertEquals(1, lock1.count.get());

        dirResourceSet.unlockForRead(lock1);
        Assert.assertEquals(0, lock1.count.get());

        /*
         * The lock is no longer in use so it must have been removed from the
         * internal Map. A new lock for the same path therefore has to be a new
         * instance.
         */
        ResourceLock lock3 = dirResourceSet.lockForRead(PATH);
        Assert.assertNotSame("Unused ResourceLocks must be removed once the usage count reaches zero", lock1, lock3);
        dirResourceSet.unlockForRead(lock3);
    }


    /**
     * A read lock and a write lock for the same path have to use the same
     * ResourceLock else a read can not be blocked by a concurrent write.
     */
    @Test
    public void testReadAndWriteLocksAreShared() {
        DirResourceSet dirResourceSet = createDirResourceSet();

        // A thread that holds the write lock is permitted to obtain the read lock
        ResourceLock writeLock = dirResourceSet.lockForWrite(PATH);
        ResourceLock readLock = dirResourceSet.lockForRead(PATH);

        Assert.assertSame("Read and write locks for the same path must share a ResourceLock", writeLock, readLock);
        Assert.assertEquals(2, writeLock.count.get());

        dirResourceSet.unlockForRead(readLock);
        dirResourceSet.unlockForWrite(writeLock);
        Assert.assertEquals(0, writeLock.count.get());
    }


    @Test
    public void testLockKeyIsNormalizedAndCaseInsensitive() {
        DirResourceSet dirResourceSet = createDirResourceSet();

        ResourceLock lock1 = dirResourceSet.lockForRead(PATH);
        ResourceLock lock2 = dirResourceSet.lockForRead("/d1/../d1/d1-f1.txt");
        ResourceLock lock3 = dirResourceSet.lockForRead("/D1/D1-F1.TXT");

        Assert.assertEquals(PATH, lock1.key);
        Assert.assertSame("Equivalent paths must share a ResourceLock", lock1, lock2);
        Assert.assertSame("Paths that differ only in case must share a ResourceLock", lock1, lock3);

        dirResourceSet.unlockForRead(lock3);
        dirResourceSet.unlockForRead(lock2);
        dirResourceSet.unlockForRead(lock1);
    }


    @Test
    public void testLockKeyIgnoresTrailingSlash() {
        DirResourceSet dirResourceSet = createDirResourceSet();

        // A directory locked with and without the trailing '/' must use one lock
        ResourceLock lock1 = dirResourceSet.lockForRead("/d1");
        ResourceLock lock2 = dirResourceSet.lockForRead("/d1/");

        Assert.assertEquals("/d1", lock1.key);
        Assert.assertSame("A path with and without a trailing '/' must share a ResourceLock", lock1, lock2);

        dirResourceSet.unlockForRead(lock2);
        dirResourceSet.unlockForRead(lock1);
    }


    @Test
    public void testWriteLockBlocksRead() throws Exception {
        final DirResourceSet dirResourceSet = createDirResourceSet();

        ResourceLock writeLock = dirResourceSet.lockForWrite(PATH);

        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch acquired = new CountDownLatch(1);
        Thread reader = new Thread(new Runnable() {
            @Override
            public void run() {
                started.countDown();
                ResourceLock readLock = dirResourceSet.lockForRead(PATH);
                acquired.countDown();
                dirResourceSet.unlockForRead(readLock);
            }
        });
        reader.setDaemon(true);
        reader.start();

        Assert.assertTrue(started.await(LONG_WAIT_S, TimeUnit.SECONDS));
        Assert.assertFalse("A read lock must not be obtained while a write lock is held",
                acquired.await(SHORT_WAIT_MS, TimeUnit.MILLISECONDS));

        dirResourceSet.unlockForWrite(writeLock);

        Assert.assertTrue("The read lock must be obtained once the write lock is released",
                acquired.await(LONG_WAIT_S, TimeUnit.SECONDS));
        reader.join();
    }


    @Test
    public void testWriteLockDoesNotBlockReadOfDifferentPath() throws Exception {
        final DirResourceSet dirResourceSet = createDirResourceSet();

        ResourceLock writeLock = dirResourceSet.lockForWrite(PATH);

        final CountDownLatch acquired = new CountDownLatch(1);
        Thread reader = new Thread(new Runnable() {
            @Override
            public void run() {
                ResourceLock readLock = dirResourceSet.lockForRead("/d2/d2-f1.txt");
                acquired.countDown();
                dirResourceSet.unlockForRead(readLock);
            }
        });
        reader.setDaemon(true);
        reader.start();

        Assert.assertTrue("A write lock must only block the path it was obtained for",
                acquired.await(LONG_WAIT_S, TimeUnit.SECONDS));
        reader.join();

        dirResourceSet.unlockForWrite(writeLock);
    }


    /**
     * This is the behaviour that closes the race condition. A concurrent write
     * (HTTP PUT / DELETE) must not be able to change the file system while
     * getResource() is deciding whether the resource exists and constructing
     * the WebResource that describes it.
     */
    @Test
    public void testWriteLockBlocksGetResource() throws Exception {
        final DirResourceSet dirResourceSet = createDirResourceSet();

        ResourceLock writeLock = dirResourceSet.lockForWrite(PATH);

        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch complete = new CountDownLatch(1);
        final AtomicReference<WebResource> result = new AtomicReference<>();
        Thread reader = new Thread(new Runnable() {
            @Override
            public void run() {
                started.countDown();
                result.set(dirResourceSet.getResource(PATH));
                complete.countDown();
            }
        });
        reader.setDaemon(true);
        reader.start();

        Assert.assertTrue(started.await(LONG_WAIT_S, TimeUnit.SECONDS));
        Assert.assertFalse("getResource() must not run concurrently with a write for the same path",
                complete.await(SHORT_WAIT_MS, TimeUnit.MILLISECONDS));

        dirResourceSet.unlockForWrite(writeLock);

        Assert.assertTrue("getResource() must complete once the write lock is released",
                complete.await(LONG_WAIT_S, TimeUnit.SECONDS));
        reader.join();

        Assert.assertTrue(result.get().exists());
    }


    /**
     * The mirror image of {@link #testWriteLockBlocksGetResource()}. A write
     * (HTTP PUT) must not be able to proceed while a read for the same path is
     * in progress.
     */
    @Test
    public void testReadLockBlocksWrite() throws Exception {
        final DirResourceSet dirResourceSet = createDirResourceSet();
        final String newPath = "/d1/test-locking-write.txt";

        ResourceLock readLock = dirResourceSet.lockForRead(newPath);

        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch complete = new CountDownLatch(1);
        Thread writer = new Thread(new Runnable() {
            @Override
            public void run() {
                started.countDown();
                dirResourceSet.write(newPath, new ByteArrayInputStream(new byte[] { 'x' }), true);
                complete.countDown();
            }
        });
        writer.setDaemon(true);
        writer.start();

        try {
            Assert.assertTrue(started.await(LONG_WAIT_S, TimeUnit.SECONDS));
            Assert.assertFalse("write() must not run concurrently with a read for the same path",
                    complete.await(SHORT_WAIT_MS, TimeUnit.MILLISECONDS));

            dirResourceSet.unlockForRead(readLock);

            Assert.assertTrue("write() must complete once the read lock is released",
                    complete.await(LONG_WAIT_S, TimeUnit.SECONDS));
            writer.join();
        } finally {
            File newFile = new File(dir1, "d1/test-locking-write.txt");
            if (newFile.exists()) {
                Assert.assertTrue(newFile.delete());
            }
        }
    }


    /**
     * A FileResource created by DirResourceSet has to take the write lock when
     * it is deleted so that a concurrent read observes either the file or its
     * absence, never a partially updated view.
     */
    @Test
    public void testDeleteTakesWriteLock() throws Exception {
        final DirResourceSet dirResourceSet = createDirResourceSet();
        final String newPath = "/d1/test-locking-delete.txt";
        File newFile = new File(dir1, "d1/test-locking-delete.txt");

        Assert.assertTrue(dirResourceSet.write(newPath, new ByteArrayInputStream(new byte[] { 'x' }), true));
        try {
            final WebResource resource = dirResourceSet.getResource(newPath);
            Assert.assertTrue(resource.exists());

            // Hold a read lock for the path being deleted
            ResourceLock readLock = dirResourceSet.lockForRead(newPath);

            final CountDownLatch started = new CountDownLatch(1);
            final CountDownLatch complete = new CountDownLatch(1);
            Thread deleter = new Thread(new Runnable() {
                @Override
                public void run() {
                    started.countDown();
                    resource.delete();
                    complete.countDown();
                }
            });
            deleter.setDaemon(true);
            deleter.start();

            Assert.assertTrue(started.await(LONG_WAIT_S, TimeUnit.SECONDS));
            Assert.assertFalse("delete() must not run concurrently with a read for the same path",
                    complete.await(SHORT_WAIT_MS, TimeUnit.MILLISECONDS));

            dirResourceSet.unlockForRead(readLock);

            Assert.assertTrue("delete() must complete once the read lock is released",
                    complete.await(LONG_WAIT_S, TimeUnit.SECONDS));
            deleter.join();

            Assert.assertFalse(newFile.exists());
        } finally {
            if (newFile.exists()) {
                Assert.assertTrue(newFile.delete());
            }
        }
    }
}
