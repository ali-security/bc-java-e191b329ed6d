package org.bouncycastle.asn1.test;

import java.io.IOException;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.BERSet;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DLSet;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Pack;

/**
 * ASN1Set keeps its elements in DER order, in sortedElements, alongside the elements themselves:
 * set at construction when that order is already known, otherwise computed and cached by the first
 * DER encoding.
 */
public class SetSortedElementsTest
    extends TestCase
{
    private static final ASN1Integer ONE = new ASN1Integer(1);
    private static final ASN1Integer TWO = new ASN1Integer(2);

    /**
     * Gives the test a view of the protected sortedElements field.
     */
    private static class ExposedDERSet
        extends DERSet
    {
        ExposedDERSet(ASN1Encodable[] elements)
        {
            super(elements);
        }

        ASN1Encodable[] getSortedElements()
        {
            return sortedElements;
        }
    }

    /**
     * Counts how often the elements it is shared by are asked for their ASN.1 form, which is what
     * both sorting and encoding a SET go through, and gives up once that passes the given budget, so
     * that runaway encoding work fails the test quickly instead of running on.
     */
    private static class EncodingCounter
    {
        private final int budget;
        private int count;

        EncodingCounter(int budget)
        {
            this.budget = budget;
        }

        void count()
        {
            if (++count > budget)
            {
                throw new IllegalStateException("more than " + budget + " element encodings");
            }
        }

        int getCount()
        {
            return count;
        }
    }

    private static class CountingElement
        implements ASN1Encodable
    {
        private final ASN1Primitive value;
        private final EncodingCounter counter;

        CountingElement(ASN1Primitive value, EncodingCounter counter)
        {
            this.value = value;
            this.counter = counter;
        }

        public ASN1Primitive toASN1Primitive()
        {
            counter.count();
            return value;
        }
    }

    /**
     * The array constructor copies the caller's array, and sorts the copy for a DERSet; the sorted
     * order it records must be that copy, not the caller's array.
     */
    public void testDERSetArrayConstructorRecordsSortedCopy()
    {
        ASN1Encodable[] caller = new ASN1Encodable[]{ TWO, ONE };
        ExposedDERSet set = new ExposedDERSet(caller);

        ASN1Encodable[] sorted = set.getSortedElements();
        assertNotSame("sortedElements is the caller's array", caller, sorted);
        assertTrue("sortedElements not in DER order", Arrays.areEqual(new ASN1Encodable[]{ ONE, TWO }, sorted));
        assertSame(ONE, set.getObjectAt(0));
        assertSame(TWO, set.getObjectAt(1));
    }

    /**
     * A set of one element needs no sorting, so it records its elements as their DER order at
     * construction - for DLSet and BERSet too. That has to be the set's own copy: were it the
     * caller's array, whatever the caller later stored there would become the set's DER encoding and
     * what equals() compared, while getObjectAt(), hashCode() and the DL/BER encodings kept the
     * original.
     */
    public void testSingleElementSetDoesNotRetainCallerArray()
        throws IOException
    {
        byte[] expected = new DERSet(ONE).getEncoded(ASN1Encoding.DER);

        for (int i = 0; i != 3; ++i)
        {
            ASN1Encodable[] caller = new ASN1Encodable[]{ ONE };
            ASN1Set set = (i == 0) ? (ASN1Set)new DLSet(caller) : (i == 1) ? (ASN1Set)new BERSet(caller) : new DERSet(caller);
            String name = set.getClass().getName();

            caller[0] = TWO;

            assertTrue(name + " DER encoding follows the caller's array",
                Arrays.areEqual(expected, set.getEncoded(ASN1Encoding.DER)));
            assertTrue(name + " no longer equals its own content", set.equals(new DLSet(ONE)));
            assertFalse(name + " equals the caller's later content", set.equals(new DLSet(TWO)));

            caller[0] = null;

            assertTrue(name + " DER encoding follows the caller's array",
                Arrays.areEqual(expected, set.getEncoded(ASN1Encoding.DER)));
        }
    }

    private static final int REPEAT_COUNT = 64;

    /**
     * A SET not built in DER order - every SET the parser reads - used to be sorted again by every
     * DER encoding of it, and by every equals() on it. The first DER encoding now caches the order,
     * so later ones only have to write the elements out.
     */
    public void testRepeatedDEREncodingSortsOnce()
        throws IOException
    {
        EncodingCounter counter = new EncodingCounter(Integer.MAX_VALUE);

        // descending order, the insertion sort's worst case
        ASN1EncodableVector v = new ASN1EncodableVector();
        ASN1EncodableVector ascending = new ASN1EncodableVector();
        for (int i = REPEAT_COUNT; i > 0; --i)
        {
            v.add(new CountingElement(new DEROctetString(Pack.intToBigEndian(i)), counter));
            ascending.add(new DEROctetString(Pack.intToBigEndian(REPEAT_COUNT + 1 - i)));
        }

        ASN1Set set = new DLSet(v);
        byte[] expected = new DERSet(ascending).getEncoded(ASN1Encoding.DER);

        assertTrue("wrong DER encoding", Arrays.areEqual(expected, set.getEncoded(ASN1Encoding.DER)));
        int first = counter.getCount();

        for (int i = 0; i != 10; ++i)
        {
            int before = counter.getCount();

            assertTrue("wrong DER encoding", Arrays.areEqual(expected, set.getEncoded(ASN1Encoding.DER)));
            assertTrue(set.equals(new DERSet(ascending)));

            // writing the elements out needs at most a couple of looks at each; sorting them again
            // would take one per comparison, ~REPEAT_COUNT^2/2 of them
            int encodings = counter.getCount() - before;
            assertTrue("repeated DER encoding took " + encodings + " element encodings (first took " + first + ")",
                encodings <= 4 * REPEAT_COUNT);
        }
    }

    private static final int NESTING_DEPTH = 32;

    /**
     * Encoding a SET to DER encodes each of its elements to sort them, and then encodes them again
     * to write them out. With each SET sorted afresh every time, a SET nested in another was sorted
     * again for each of those encodings of its parent, so the work doubled with every level of
     * nesting: a few dozen nested SETs - a few hundred bytes of input - meant billions of encodings.
     * With the order cached, every SET is sorted once and the work only grows polynomially.
     */
    public void testNestedSetsDEREncodingIsNotExponential()
        throws IOException
    {
        EncodingCounter counter = new EncodingCounter(NESTING_DEPTH * NESTING_DEPTH * NESTING_DEPTH);

        ASN1Encodable nested = new CountingElement(new ASN1Integer(0), counter);
        ASN1Encodable expectedNested = new ASN1Integer(0);
        for (int i = 1; i <= NESTING_DEPTH; ++i)
        {
            // the nested SET first, out of DER order (SET sorts after INTEGER), as read off the wire
            nested = new DLSet(new ASN1Encodable[]{ nested, new CountingElement(new ASN1Integer(i), counter) });
            expectedNested = new DERSet(new ASN1Encodable[]{ expectedNested, new ASN1Integer(i) });
        }

        byte[] expected = ((ASN1Set)expectedNested).getEncoded(ASN1Encoding.DER);

        assertTrue("wrong DER encoding", Arrays.areEqual(expected, ((ASN1Set)nested).getEncoded(ASN1Encoding.DER)));
        assertTrue(nested.equals(expectedNested));
        assertTrue("wrong DER encoding", Arrays.areEqual(expected, ((ASN1Set)nested).getEncoded(ASN1Encoding.DER)));

        // the same nesting arriving as an encoding, as read by PEMParser: the parser builds SETs in
        // the order their elements arrive, not in DER order, just as above
        ASN1Set parsed = ASN1Set.getInstance(((ASN1Set)nested).getEncoded(ASN1Encoding.DL));
        assertTrue("parsed SET is a " + parsed.getClass().getName(), parsed instanceof DLSet);
        assertTrue("wrong DER encoding", Arrays.areEqual(expected, parsed.getEncoded(ASN1Encoding.DER)));
    }

    private static final int CONCURRENT_COUNT = 500;
    private static final int CONCURRENT_THREADS = 8;
    private static final int CONCURRENT_TRIALS = 25;

    /**
     * Holds the encoders back until all of them have started, so that they reach the SET together.
     */
    private static class StartGate
    {
        volatile boolean open;
    }

    /**
     * The first DER encoding of a SET not built in DER order - every SET the parser reads - sorts a
     * copy of the elements and caches it. The copy must only be cached once it is sorted: otherwise
     * another thread encoding the same SET at the same time could take it unsorted, or part way
     * through the sort with some elements present twice and others missing. A pass cannot prove the
     * race absent, but a failure is never spurious.
     */
    public void testConcurrentFirstDEREncoding()
        throws Exception
    {
        // descending order, so the cached copy is wrong for as long as it is unsorted
        ASN1EncodableVector v = new ASN1EncodableVector();
        for (int i = CONCURRENT_COUNT; i > 0; --i)
        {
            v.add(new DEROctetString(Pack.intToBigEndian(i)));
        }

        byte[] dlEncoding = new DLSet(v).getEncoded(ASN1Encoding.DL);
        byte[] expected = new DERSet(v).getEncoded(ASN1Encoding.DER);

        for (int trial = 0; trial != CONCURRENT_TRIALS; ++trial)
        {
            final ASN1Set shared = ASN1Set.getInstance(dlEncoding);
            final StartGate gate = new StartGate();
            final byte[][] results = new byte[CONCURRENT_THREADS][];
            final Throwable[] failures = new Throwable[CONCURRENT_THREADS];

            Thread[] threads = new Thread[CONCURRENT_THREADS];
            for (int t = 0; t != CONCURRENT_THREADS; ++t)
            {
                final int index = t;
                threads[t] = new Thread()
                {
                    public void run()
                    {
                        while (!gate.open)
                        {
                            Thread.yield();
                        }

                        try
                        {
                            results[index] = shared.getEncoded(ASN1Encoding.DER);
                        }
                        catch (Throwable e)
                        {
                            failures[index] = e;
                        }
                    }
                };
                threads[t].start();
            }

            gate.open = true;

            for (int t = 0; t != CONCURRENT_THREADS; ++t)
            {
                threads[t].join();
            }

            for (int t = 0; t != CONCURRENT_THREADS; ++t)
            {
                if (failures[t] != null)
                {
                    fail("trial " + trial + ", thread " + t + ": " + failures[t]);
                }
                assertTrue("trial " + trial + ", thread " + t + ": wrong DER encoding",
                    Arrays.areEqual(expected, results[t]));
            }
        }
    }
}
