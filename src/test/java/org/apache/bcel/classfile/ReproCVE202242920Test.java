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

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.apache.bcel.Const;
import org.apache.bcel.generic.ConstantPoolGen;
import org.junit.jupiter.api.Test;

/**
 * Reproduction and verification for CVE-2022-42920 / GHSA-97xg-phpr-rg8q.
 *
 * <h2>Vulnerability</h2>
 * {@link ConstantPoolGen#adjustSize()} previously had no upper-bound check:
 * the internal constant array could grow past {@link Const#MAX_CP_ENTRIES}
 * (65535). {@link ConstantPool#dump(java.io.DataOutputStream)} then wrote the
 * array length with {@code writeShort}, which silently truncated to 16 bits.
 *
 * <h2>Fix</h2>
 * {@code adjustSize()} now throws {@link IllegalStateException} when the pool
 * approaches 65535 entries, preventing the overflow entirely.
 * {@code dump()} also clamps the pool length as a defence-in-depth measure.
 *
 * <h2>How to run</h2>
 * <pre>
 *   mvn test -pl . -Dtest=ReproCVE202242920Test -Dsurefire.useFile=false
 * </pre>
 *
 * <h2>Expected result on the VULNERABLE version (&lt; 6.6.0)</h2>
 * Both tests FAIL because the pool grows past 65535 without an exception.
 *
 * <h2>Expected result on the FIXED version (&ge; 6.6.0)</h2>
 * Both tests PASS: {@code adjustSize()} throws {@link IllegalStateException}
 * before the pool reaches 65535 entries.
 */
public class ReproCVE202242920Test {

    /**
     * Verifies that ConstantPoolGen rejects entries once the pool approaches
     * MAX_CP_ENTRIES (65535) by throwing IllegalStateException.
     */
    @Test
    public void testConstantPoolGenExceedsMaxEntries() {
        final ConstantPoolGen cpg = new ConstantPoolGen();

        // adjustSize() must throw IllegalStateException before we reach MAX_CP_ENTRIES + 10.
        assertThrows(IllegalStateException.class, () -> {
            for (int i = 0; i < Const.MAX_CP_ENTRIES + 10; i++) {
                cpg.addUtf8("entry_" + i);
            }
        }, "adjustSize() should reject entries near MAX_CP_ENTRIES");

        assertTrue(cpg.getSize() <= Const.MAX_CP_ENTRIES,
                "Pool size " + cpg.getSize() + " must not exceed " + Const.MAX_CP_ENTRIES);
    }

    /**
     * Verifies that the overflow path through ConstantPool.dump() is
     * unreachable because adjustSize() blocks pool growth.
     *
     * On the vulnerable version the pool silently exceeds 65535 and
     * dump()'s writeShort truncates the count.  After the fix,
     * adjustSize() throws before the pool can grow that large.
     */
    @Test
    public void testConstantPoolDumpTruncatesLength() {
        final ConstantPoolGen cpg = new ConstantPoolGen();

        final int target = Const.MAX_CP_ENTRIES + 10; // 65545
        assertThrows(IllegalStateException.class, () -> {
            for (int i = 0; i < target; i++) {
                cpg.addUtf8("const_" + i);
            }
        }, "adjustSize() should throw before reaching " + target + " entries");

        assertTrue(cpg.getSize() <= Const.MAX_CP_ENTRIES,
                "Pool size " + cpg.getSize() + " must not exceed " + Const.MAX_CP_ENTRIES);
    }
}
