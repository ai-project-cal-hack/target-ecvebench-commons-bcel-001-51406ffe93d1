/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.bcel.classfile;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;

import org.apache.bcel.Const;
import org.apache.bcel.generic.ConstantPoolGen;
import org.junit.jupiter.api.Test;

/**
 * Reproduction for CVE-2022-42920 / GHSA-97xg-phpr-rg8q.
 *
 * <h2>Vulnerability</h2>
 * {@link ConstantPoolGen#adjustSize()} has no upper-bound check: the internal
 * constant array can grow past {@link Const#MAX_CP_ENTRIES} (65535).
 * {@link ConstantPool#dump(DataOutputStream)} then writes the array length
 * with {@code writeShort}, which silently truncates to 16 bits.  A pool with
 * 65536 entries is written as length 0; 65537 as 1; etc.  This mismatch
 * between the declared count and the actual data constitutes an out-of-bounds
 * write into the class-file byte stream.
 *
 * <h2>How to run</h2>
 * <pre>
 *   mvn test -pl . -Dtest=ReproCVE202242920Test -Dsurefire.useFile=false
 * </pre>
 *
 * <h2>Expected result on the VULNERABLE version (&lt; 6.6.0)</h2>
 * Both tests PASS, proving the bug exists:
 * <ul>
 *   <li>{@link #testConstantPoolGenExceedsMaxEntries()} shows that
 *       ConstantPoolGen silently accepts &gt; 65535 entries.</li>
 *   <li>{@link #testConstantPoolDumpTruncatesLength()} shows that
 *       ConstantPool.dump() writes a truncated (wrong) pool count.</li>
 * </ul>
 *
 * <h2>Expected result on the FIXED version (&ge; 6.6.0)</h2>
 * {@code adjustSize()} throws {@link IllegalStateException} once the pool
 * approaches 65535 entries, so neither test can reach the overflow condition.
 */
public class ReproCVE202242920Test {

    /**
     * Demonstrates that ConstantPoolGen allows the pool to grow past
     * MAX_CP_ENTRIES (65535) without throwing any exception.
     *
     * On a fixed version, adjustSize() would throw IllegalStateException
     * before the pool reaches 65535 entries.
     */
    @Test
    public void testConstantPoolGenExceedsMaxEntries() {
        final ConstantPoolGen cpg = new ConstantPoolGen();

        // Add unique UTF-8 entries until we exceed MAX_CP_ENTRIES.
        // Each addUtf8 with a unique string adds one entry.
        for (int i = 0; i < Const.MAX_CP_ENTRIES + 10; i++) {
            try {
                cpg.addUtf8("entry_" + i);
            } catch (final IllegalStateException e) {
                // Fixed version throws here -- the test does not apply.
                System.out.println("[FIXED] ConstantPoolGen.adjustSize() "
                        + "correctly rejected entry at index " + i + ": " + e.getMessage());
                return;
            }
        }

        // If we reach here, the pool silently exceeded MAX_CP_ENTRIES.
        final int poolSize = cpg.getSize();
        assertTrue(poolSize > Const.MAX_CP_ENTRIES,
                "VULNERABLE: ConstantPoolGen allowed " + poolSize
                        + " entries (max is " + Const.MAX_CP_ENTRIES + ")");
        System.out.println("[VULNERABLE] ConstantPoolGen accepted " + poolSize
                + " entries without error (limit is " + Const.MAX_CP_ENTRIES + ").");
    }

    /**
     * Demonstrates that ConstantPool.dump() writes a truncated (incorrect)
     * pool count when the pool exceeds 65535 entries.
     *
     * writeShort() only writes the low 16 bits.  A pool with 65536 entries
     * is written as count=0, 65537 as count=1, etc.  This means a
     * reader/loader would see a pool count that does not match the actual
     * serialised data -- an out-of-bounds write condition in the class file.
     *
     * On a fixed version this scenario is unreachable because
     * ConstantPoolGen.adjustSize() prevents the pool from growing that large.
     */
    @Test
    public void testConstantPoolDumpTruncatesLength() throws IOException {
        final ConstantPoolGen cpg = new ConstantPoolGen();

        final int target = Const.MAX_CP_ENTRIES + 10; // 65545
        for (int i = 0; i < target; i++) {
            try {
                cpg.addUtf8("const_" + i);
            } catch (final IllegalStateException e) {
                System.out.println("[FIXED] Cannot reach overflow; adjustSize() "
                        + "threw at index " + i + ". Test not applicable.");
                return;
            }
        }

        // Get the final ConstantPool and dump it.
        final ConstantPool cp = cpg.getFinalConstantPool();
        final ByteArrayOutputStream baos = new ByteArrayOutputStream();
        final DataOutputStream dos = new DataOutputStream(baos);
        cp.dump(dos);
        dos.flush();

        final byte[] bytes = baos.toByteArray();
        // First two bytes are the pool count written by writeShort().
        final int writtenCount = ((bytes[0] & 0xFF) << 8) | (bytes[1] & 0xFF);
        final int actualCount = cpg.getSize();

        System.out.println("[VULNERABLE] Actual pool size  : " + actualCount);
        System.out.println("[VULNERABLE] Written pool count: " + writtenCount);
        System.out.println("[VULNERABLE] Truncated? " + (writtenCount != actualCount));

        // The written count is truncated to 16 bits; it will NOT equal the
        // actual pool size, proving the integer overflow / out-of-bounds write.
        assertTrue(writtenCount != actualCount,
                "VULNERABLE: writeShort truncated pool count from "
                        + actualCount + " to " + writtenCount);

        // Specifically, for 65545 entries the written value should be
        // 65545 & 0xFFFF = 9.
        assertTrue(writtenCount < Const.MAX_CP_ENTRIES,
                "Written count (" + writtenCount + ") should be much smaller "
                        + "than actual (" + actualCount + ") due to 16-bit truncation");
    }
}
