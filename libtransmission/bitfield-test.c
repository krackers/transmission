/*
 * This file Copyright (C) 2010-2014 Mnemosyne LLC
 *
 * It may be used under the GNU GPL versions 2 or 3
 * or any future license endorsed by Mnemosyne LLC.
 *
 */

#include <string.h> /* strlen() */
#include "transmission.h"
#include "crypto-utils.h"
#include "bitfield.h"
#include "utils.h" /* tr_free */
#include "popcnt.h"

#include "libtransmission-test.h"

#define check_true_count_integrity(bf_ptr)                           \
    do {                                                             \
        tr_bitfield const* _bf = (bf_ptr);                           \
        size_t _manual_count = 0;                                    \
                                                                     \
        for (size_t _i = 0; _i < _bf->bit_count; ++_i)               \
        {                                                            \
            if (tr_bitfieldHas(_bf, _i)) _manual_count++;            \
        }                                                            \
                                                                     \
        check_int(_manual_count, ==, tr_bitfieldCountTrueBits(_bf)); \
    } while (0)

static int test_bitfield_count_range(void)
{
    int begin;
    int end;
    int count1;
    int count2;
    int const bitCount = 100 + tr_rand_int_weak(1000);
    tr_bitfield bf;

    /* generate a random bitfield */
    tr_bitfieldConstruct(&bf, bitCount);

    for (int i = 0, n = tr_rand_int_weak(bitCount); i < n; ++i)
    {
        tr_bitfieldAdd(&bf, tr_rand_int_weak(bitCount));
    }

    begin = tr_rand_int_weak(bitCount);

    do
    {
        end = tr_rand_int_weak(bitCount);
    }
    while (end == begin);

    /* ensure end <= begin */
    if (end < begin)
    {
        int const tmp = begin;
        begin = end;
        end = tmp;
    }

    /* test the bitfield */
    count1 = 0;

    for (int i = begin; i < end; ++i)
    {
        if (tr_bitfieldHas(&bf, i))
        {
            ++count1;
        }
    }

    count2 = tr_bitfieldCountRange(&bf, begin, end);
    check_int(count1, ==, count2);

    /* cleanup */
    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_bitfields(void)
{
    unsigned int bitcount = 500;
    tr_bitfield field;

    tr_bitfieldConstruct(&field, bitcount);
    check_true_count_integrity(&field);

    /* test tr_bitfieldAdd */
    for (unsigned int i = 0; i < bitcount; i++)
    {
        if (i % 7 == 0)
        {
            tr_bitfieldAdd(&field, i);
        }
    }
    check_true_count_integrity(&field);

    for (unsigned int i = 0; i < bitcount; i++)
    {
        check_bool(tr_bitfieldHas(&field, i), ==, (i % 7 == 0));
    }

    /* test tr_bitfieldAddRange */
    tr_bitfieldAddRange(&field, 0, bitcount);
    check_true_count_integrity(&field);

    for (unsigned int i = 0; i < bitcount; i++)
    {
        check(tr_bitfieldHas(&field, i));
    }

    /* test tr_bitfieldRem */
    for (unsigned int i = 0; i < bitcount; i++)
    {
        if (i % 7 != 0)
        {
            tr_bitfieldRem(&field, i);
        }
    }
    check_true_count_integrity(&field);

    for (unsigned int i = 0; i < bitcount; i++)
    {
        check_bool(tr_bitfieldHas(&field, i), ==, (i % 7 == 0));
    }

    /* test tr_bitfieldRemRange in the middle of a boundary */
    tr_bitfieldAddRange(&field, 0, 64);
    check_true_count_integrity(&field);
    tr_bitfieldRemRange(&field, 4, 21);
    check_true_count_integrity(&field);

    for (unsigned int i = 0; i < 64; i++)
    {
        check_bool(tr_bitfieldHas(&field, i), ==, (i < 4 || i >= 21));
    }

    /* test tr_bitfieldRemRange on the boundaries */
    tr_bitfieldAddRange(&field, 0, 64);
    check_true_count_integrity(&field);
    tr_bitfieldRemRange(&field, 8, 24);
    check_true_count_integrity(&field);

    for (unsigned int i = 0; i < 64; i++)
    {
        check_bool(tr_bitfieldHas(&field, i), ==, (i < 8 || i >= 24));
    }

    /* test tr_bitfieldRemRange when begin & end is on the same word */
    tr_bitfieldAddRange(&field, 0, 64);
    check_true_count_integrity(&field);
    tr_bitfieldRemRange(&field, 4, 5);
    check_true_count_integrity(&field);

    for (unsigned int i = 0; i < 64; i++)
    {
        check_bool(tr_bitfieldHas(&field, i), ==, (i < 4 || i >= 5));
    }

    /* test tr_bitfieldAddRange */
    tr_bitfieldRemRange(&field, 0, 64);
    check_true_count_integrity(&field);
    tr_bitfieldAddRange(&field, 4, 21);
    check_true_count_integrity(&field);

    for (unsigned int i = 0; i < 64; i++)
    {
        check_bool(tr_bitfieldHas(&field, i), ==, (4 <= i && i < 21));
    }

    /* test tr_bitfieldAddRange on the boundaries */
    tr_bitfieldRemRange(&field, 0, 64);
    check_true_count_integrity(&field);
    tr_bitfieldAddRange(&field, 8, 24);
    check_true_count_integrity(&field);

    for (unsigned int i = 0; i < 64; i++)
    {
        check_bool(tr_bitfieldHas(&field, i), ==, (8 <= i && i < 24));
    }

    /* test tr_bitfieldAddRange when begin & end is on the same word */
    tr_bitfieldRemRange(&field, 0, 64);
    check_true_count_integrity(&field);
    tr_bitfieldAddRange(&field, 4, 5);
    check_true_count_integrity(&field);

    for (unsigned int i = 0; i < 64; i++)
    {
        check_bool(tr_bitfieldHas(&field, i), ==, (4 <= i && i < 5));
    }

    tr_bitfieldDestruct(&field);
    return 0;
}

static int test_out_of_bounds(void)
{
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 10);

    /* Adding to btifield way past the boundary should be noop */
    tr_bitfieldAddRange(&bf, 15, 20);
    tr_bitfieldRemRange(&bf, 11, 15);
    check(tr_bitfieldHasNone(&bf));

    // Unknown length bitfield
    tr_bitfieldDestruct(&bf);
    tr_bitfieldConstruct(&bf, 0);

    /* Adding SIZE_MAX should safely abort inside tr_bitfieldEnsureNthBitAlloced */
    tr_bitfieldAdd(&bf, SIZE_MAX);
    check_int(bf.alloc_count, ==, 0); /* Ensure it didn't try to allocate max memory */

    // Should not trigger oob if undefined length
    tr_bitfieldAdd(&bf, 500);
    check(tr_bitfieldHas(&bf, 500));
    // Querying past length is fine for unknown field
    check(!tr_bitfieldHas(&bf, 600));

    // If set to all, querying has should reutrn true
    tr_bitfieldSetHasAll(&bf);
    check(tr_bitfieldHas(&bf, 600));
    // And setting back to none should clear it.
    tr_bitfieldSetHasNone(&bf);
    check(!tr_bitfieldHas(&bf, 600));

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_bitfield_has_all_none(void)
{
    tr_bitfield field;

    tr_bitfieldConstruct(&field, 3);

    check(!tr_bitfieldHasAll(&field));
    check(tr_bitfieldHasNone(&field));

    tr_bitfieldAdd(&field, 0);
    check(!tr_bitfieldHasAll(&field));
    check(!tr_bitfieldHasNone(&field));

    tr_bitfieldRem(&field, 0);
    tr_bitfieldAdd(&field, 1);
    check(!tr_bitfieldHasAll(&field));
    check(!tr_bitfieldHasNone(&field));

    tr_bitfieldRem(&field, 1);
    tr_bitfieldAdd(&field, 2);
    check(!tr_bitfieldHasAll(&field));
    check(!tr_bitfieldHasNone(&field));

    tr_bitfieldAdd(&field, 0);
    tr_bitfieldAdd(&field, 1);
    check(tr_bitfieldHasAll(&field));
    check(!tr_bitfieldHasNone(&field));

    tr_bitfieldSetHasNone(&field);
    check(!tr_bitfieldHasAll(&field));
    check(tr_bitfieldHasNone(&field));

    tr_bitfieldSetHasAll(&field);
    check(tr_bitfieldHasAll(&field));
    check(!tr_bitfieldHasNone(&field));

    tr_bitfieldDestruct(&field);
    tr_bitfieldConstruct(&field, 0);

    check(!tr_bitfieldHasAll(&field));
    check(!tr_bitfieldHasNone(&field));

    tr_bitfieldSetHasNone(&field);
    check(!tr_bitfieldHasAll(&field));
    check(tr_bitfieldHasNone(&field));

    tr_bitfieldSetHasAll(&field);
    check(tr_bitfieldHasAll(&field));
    check(!tr_bitfieldHasNone(&field));

    tr_bitfieldDestruct(&field);
    return 0;
}

static int test_large_ranges(void)
{
    unsigned int const bitcount = 1024;
    tr_bitfield field;
    tr_bitfieldConstruct(&field, bitcount);

    /* Spanning multiple 64-bit words (e.g., bits 70 through 400) */
    tr_bitfieldAddRange(&field, 70, 400);

    for (unsigned int i = 0; i < bitcount; i++)
    {
        check_bool(tr_bitfieldHas(&field, i), ==, (70 <= i && i < 400));
    }

    /* Punch a hole spanning multiple words */
    tr_bitfieldRemRange(&field, 100, 350);

    for (unsigned int i = 0; i < bitcount; i++)
    {
        bool const expected = (70 <= i && i < 100) || (350 <= i && i < 400);
        check_bool(tr_bitfieldHas(&field, i), ==, expected);
    }

    tr_bitfieldDestruct(&field);
    return 0;
}

static int test_raw_and_flags(void)
{
    tr_bitfield f1, f2;
    bool flags[16] = { true, false, true, true, false, false, false, false,
                       true, true, true, false, false, true, false, true };

    tr_bitfieldConstruct(&f1, 16);
    tr_bitfieldConstruct(&f2, 16);

    /* Test SetFromFlags */
    tr_bitfieldSetFromFlags(&f1, flags, 16);
    for (int i = 0; i < 16; ++i)
    {
        check_bool(tr_bitfieldHas(&f1, i), ==, flags[i]);
    }

    /* Test GetRaw */
    size_t byte_count;
    uint8_t* raw_bytes = tr_bitfieldGetRaw(&f1, &byte_count);
    check_int(byte_count, ==, 2);
    /* 10110000 = 0xB0, 11100101 = 0xE5 */
    check_int(raw_bytes[0], ==, 0xB0); 
    check_int(raw_bytes[1], ==, 0xE5); 

    /* Test SetRaw */
    tr_bitfieldSetRaw(&f2, raw_bytes, byte_count, true);
    for (int i = 0; i < 16; ++i)
    {
        check_bool(tr_bitfieldHas(&f2, i), ==, flags[i]);
    }

    /* Test SetFromBitfield */
    tr_bitfield f3;
    tr_bitfieldConstruct(&f3, 16);
    tr_bitfieldSetFromBitfield(&f3, &f1);
    check_int(tr_bitfieldCountTrueBits(&f3), ==, tr_bitfieldCountTrueBits(&f1));

    tr_free(raw_bytes);
    tr_bitfieldDestruct(&f1);
    tr_bitfieldDestruct(&f2);
    tr_bitfieldDestruct(&f3);
    return 0;
}

static int test_unaligned_flags_and_raw(void)
{
    tr_bitfield f1;
    /* 13 flags: tests the 8-bit chunk loop AND the tail loop */
    size_t const n = 13;
    bool flags[13] = { true, false, true, true, false, false, false, false, /* 8 bits */
                       true, true, true, false, false };                    /* 5 tail bits */

    tr_bitfieldConstruct(&f1, n);
    tr_bitfieldSetFromFlags(&f1, flags, n);

    for (size_t i = 0; i < n; ++i)
    {
        check_bool(tr_bitfieldHas(&f1, i), ==, flags[i]);
    }
    
    check_int(tr_bitfieldCountTrueBits(&f1), ==, 6);

    /* Test GetRaw / SetRaw with excess bits */
    size_t byte_count;
    uint8_t* raw_bytes = tr_bitfieldGetRaw(&f1, &byte_count);
    
    /* 13 bits requires 2 bytes */
    check_int(byte_count, ==, 2); 
    
    /* First byte: 10110000 (0xB0) */
    check_int(raw_bytes[0], ==, 0xB0);
    
    /* Second byte: 11100000 (0xE0) - The last 3 bits MUST be 0 */
    check_int(raw_bytes[1], ==, 0xE0);

    /* Mutate the raw bytes to add "dirty" excess bits at the end */
    raw_bytes[1] |= 0x07; /* Make it 0xE7 */
    
    tr_bitfield f2;
    tr_bitfieldConstruct(&f2, n);
    tr_bitfieldSetRaw(&f2, raw_bytes, byte_count, true); /* bounded = true */

    /* Ensure SetRaw correctly masked out the dirty excess bits */
    for (size_t i = 0; i < n; ++i)
    {
        check_bool(tr_bitfieldHas(&f2, i), ==, flags[i]);
    }
    f2.bit_count = 15; // artificially extend bit count so we can read dirty alloc'd bits
    check(!tr_bitfieldHas(&f2, 13)); /* Should have zero'd out dirty bits */
    check(!tr_bitfieldHas(&f2, 14)); /* Should have zero'd out dirty bits */

    tr_free(raw_bytes);
    tr_bitfieldDestruct(&f1);
    tr_bitfieldDestruct(&f2);
    return 0;
}

static int test_exact_64bit_boundaries(void)
{
    tr_bitfield field;
    tr_bitfieldConstruct(&field, 512);

    /* Exactly one 64-bit word (8 bytes = 64 bits) */
    tr_bitfieldAddRange(&field, 64, 128);
    check_int(tr_bitfieldCountTrueBits(&field), ==, 64);

    for (unsigned int i = 0; i < 512; i++)
    {
        check_bool(tr_bitfieldHas(&field, i), ==, (64 <= i && i < 128));
    }

    /* Clear exactly on a 64-bit boundary */
    tr_bitfieldRemRange(&field, 64, 128);
    check_int(tr_bitfieldCountTrueBits(&field), ==, 0);

    tr_bitfieldDestruct(&field);
    return 0;
}

static int test_setraw_short_buffer(void)
{
    tr_bitfield bf;

    tr_bitfieldConstruct(&bf, 16);

    uint8_t const short_buffer[1] = { 0xFF }; /* 8 bits of 1s */
    
    tr_bitfieldSetRaw(&bf, short_buffer, 1, true); /* bounded = true */

    /* 3. Verify the first 8 bits were parsed correctly */
    for (int i = 0; i < 8; ++i)
    {
        check(tr_bitfieldHas(&bf, i));
    }

    /* 4. Verify the missing 8 bits safely default to false 
          (since they are beyond the 1 byte we allocated) */
    for (int i = 8; i < 16; ++i)
    {
        check(!tr_bitfieldHas(&bf, i));
    }

    /* 5. The true count should be exactly 8 */
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 8);

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int fuzz_add_rem_ranges(void)
{
    int const bitCount = 500 + tr_rand_int_weak(1000);
    tr_bitfield bf;
    bool* naive_array = tr_new0(bool, bitCount);

    tr_bitfieldConstruct(&bf, bitCount);

    /* Fuzz 100 random Add/Rem operations */
    for (int step = 0; step < 100; ++step)
    {
        // Deliberately allow invalid ranges here
        int begin = tr_rand_int_weak(bitCount);
        int end = tr_rand_int_weak(bitCount);
        bool is_add = tr_rand_int_weak(2) == 0;

        if (is_add)
        {
            tr_bitfieldAddRange(&bf, begin, end);
            for (int i = begin; i < end; ++i) naive_array[i] = true;
        }
        else
        {
            tr_bitfieldRemRange(&bf, begin, end);
            for (int i = begin; i < end; ++i) naive_array[i] = false;
        }

        /* Verify integrity after every mutation */
        int true_count = 0;
        for (int i = 0; i < bitCount; ++i)
        {
            check_bool(tr_bitfieldHas(&bf, i), ==, naive_array[i]);
            if (naive_array[i]) true_count++;
        }
        check_int(tr_bitfieldCountTrueBits(&bf), ==, true_count);
    }

    tr_free(naive_array);
    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_unbounded_0_length_bitfield(void)
{
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 0);

    /* 1. Initial state should be perfectly clean */
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);
    check(!tr_bitfieldHas(&bf, 0));
    check(!tr_bitfieldHas(&bf, 1000));

    /* 2. Single additions should dynamically grow the array */
    tr_bitfieldAdd(&bf, 10);
    tr_bitfieldAdd(&bf, 500);
    check(tr_bitfieldHas(&bf, 10));
    check(tr_bitfieldHas(&bf, 500));
    check(!tr_bitfieldHas(&bf, 9));
    check(!tr_bitfieldHas(&bf, 11));
    check(!tr_bitfieldHas(&bf, 499));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 2);

    /* 3. Single removals should shrink true_count properly */
    tr_bitfieldRem(&bf, 10);
    check(!tr_bitfieldHas(&bf, 10));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 1);

    /* 4. Range operations on unbounded length
         should silently extend if needed */
    tr_bitfieldAddRange(&bf, 20, 50);
    check(tr_bitfieldHas(&bf, 27)); 
    check_int(tr_bitfieldCountRange(&bf, 0, 1000), ==, 31);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 31);

    /* Removing a range should work too. */
    tr_bitfieldRemRange(&bf, 0, 1000);
    check(tr_bitfieldHasNone(&bf)); 
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);

    // Verify that setFromFlags clears other bits
    tr_bitfieldAddRange(&bf, 0, 600);
    bool flags[5] = { true, false, true, false, true };
    tr_bitfieldSetFromFlags(&bf, flags, 5);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 3);
    check(tr_bitfieldHas(&bf, 0));
    check(!tr_bitfieldHas(&bf, 1));
    check(tr_bitfieldHas(&bf, 4));
    
    /* SetFromFlags frees the old array, so the old 500th bit is wiped */
    check(!tr_bitfieldHas(&bf, 500));

    tr_bitfieldSetHasAll(&bf);
    // Counting # of set bits can only return 0 for a unknown length have-all bitfield.
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);

    /* NOTE: tr_bitfieldGetRaw(&bf, &byte_count) is intentionally omitted. 
     * Calling it with bit_count == 0 hits a TR_ASSERT and will crash the test runner. */

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_rangeops_unknown(void) {
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 0);
    check(!tr_bitfieldHas(&bf, 50));

    tr_bitfieldAddRange(&bf, 5, 7);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 2);
    check(!tr_bitfieldHas(&bf, 4));
    check(tr_bitfieldHas(&bf, 5));
    check(tr_bitfieldHas(&bf, 6));
    check(!tr_bitfieldHas(&bf, 7));

    check_int(tr_bitfieldCountRange(&bf, 5, 7), ==, 2);
    check_int(tr_bitfieldCountRange(&bf, 5, 11), ==, 2);
    check_int(tr_bitfieldCountRange(&bf, 3, 11), ==, 2);
    check_int(tr_bitfieldCountRange(&bf, 6, 11), ==, 1);
    check_int(tr_bitfieldCountRange(&bf, 6, 7), ==, 1);
    check_int(tr_bitfieldCountRange(&bf, 6, 6), ==, 0);

    tr_bitfieldRemRange(&bf, 0, 100);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);
    tr_bitfieldSetRaw(&bf, (uint8_t[]){0x00}, 1, false);

    tr_bitfieldAddRange(&bf, 3, 10);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 7);
    tr_bitfieldRemRange(&bf, 5, 100);
    check(tr_bitfieldHas(&bf, 3));
    check(tr_bitfieldHas(&bf, 4));
    check(!tr_bitfieldHas(&bf, 5));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 2);

    return 0;
}

static int test_remrange_allocation_optimization(void) {
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 100);

    tr_bitfieldAddRange(&bf, 0, 8);
    check_int(bf.alloc_count, ==, 1); // Only 1 byte needed

    tr_bitfieldRemRange(&bf, 30, 70);
    check_int(bf.alloc_count, ==, 1); // Should not allocate
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 8);

    return 0;
}

static int test_setraw_unknown(void)
{
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 0);

    uint8_t const raw_bytes[2] = { 0xFF, 0x80 };

    // Bounded as true should be ignored with unknown length
    tr_bitfieldSetRaw(&bf, raw_bytes, 2, true);
    // Entire raw backing bitfield should be used
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 9);
    check(tr_bitfieldHas(&bf, 0));
    check(tr_bitfieldHas(&bf, 7));
    check(tr_bitfieldHas(&bf, 8));
    check(!tr_bitfieldHas(&bf, 9));

    // -- test bounded = false --
    tr_bitfieldSetRaw(&bf, raw_bytes, 2, false);

    /* It should absorb the 2 bytes exactly as-is and rebuild the true_count. */
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 9);
    
    /* Check the first byte (all 8 bits should be true) */
    for (int i = 0; i < 8; ++i)
    {
        check(tr_bitfieldHas(&bf, i));
    }

    /* Check the second byte. 
     * 0x80 puts the 1 at the 8th overall index, and 0s for indices 9 through 15. */
    check(tr_bitfieldHas(&bf, 8));
    for (int i = 9; i < 16; ++i)
    {
        check(!tr_bitfieldHas(&bf, i));
    }

    // Reset the bitfield back to 0.
    tr_bitfieldSetRaw(&bf, (uint8_t[]){0x00}, 1, true);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);
    for (int i = 0; i < 2; ++i)
    {
        check(!tr_bitfieldHas(&bf, i));
    }


    /* Accessing way out of bounds should still return false safely */
    check(!tr_bitfieldHas(&bf, 16));
    check(!tr_bitfieldHas(&bf, 500));

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_all_none_optimizations(void)
{
    tr_bitfield bf;
    size_t const bit_count = 100;
    
    tr_bitfieldConstruct(&bf, bit_count);
    tr_bitfieldSetHasAll(&bf);
    
    /* Verify the optimization guarantees no internal array is allocated yet */
    check(tr_bitfieldHasAll(&bf));
    check_int(bf.alloc_count, ==, 0);
    check(bf.bits == NULL);

    /* Removing a single bit should trigger EnsureBitsAlloced.
     * The bitfield must allocate the array, fill it entirely with 1s, 
     * and then successfully remove the requested bit. */
    tr_bitfieldRem(&bf, 50);
    
    check(!tr_bitfieldHasAll(&bf));
    check(bf.bits != NULL);
    check(bf.alloc_count > 0);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, bit_count - 1);
    
    for (size_t i = 0; i < bit_count; ++i)
    {
        check_bool(tr_bitfieldHas(&bf, i), ==, (i != 50));
    }

    tr_bitfieldDestruct(&bf);


    tr_bitfieldConstruct(&bf, 16);
    tr_bitfieldSetHasAll(&bf);
    
    size_t byte_count;
    uint8_t* raw = tr_bitfieldGetRaw(&bf, &byte_count);    
    check_int(byte_count, ==, 2);
    check_int(raw[0], ==, 0xFF);
    check_int(raw[1], ==, 0xFF);
    
    /* Extracting raw bytes should use the fast-path and NOT force 
     * the bitfield to allocate its internal array. */
    check(bf.bits == NULL);
    check_int(bf.alloc_count, ==, 0);

    tr_free(raw);
    tr_bitfieldDestruct(&bf);


    tr_bitfieldConstruct(&bf, 100);
    
    /* Test "All" fast paths */
    tr_bitfieldSetHasAll(&bf);
    check_int(tr_bitfieldCountRange(&bf, 10, 30), ==, 20);
    check(tr_bitfieldHas(&bf, 99));

    /* Test "None" fast paths */
    tr_bitfieldSetHasNone(&bf);
    check_int(tr_bitfieldCountRange(&bf, 10, 30), ==, 0);
    check(!tr_bitfieldHas(&bf, 99));
    
    tr_bitfieldDestruct(&bf);

    tr_bitfield src, dest;
    tr_bitfieldConstruct(&src, 50);
    tr_bitfieldConstruct(&dest, 50);

    /* Source has the "All" optimization applied */
    tr_bitfieldSetHasAll(&src);
    
    /* Dest should recognize the source is "All" and apply the same 
     * optimization, rather than allocating memory and copying 1s. */
    tr_bitfieldSetFromBitfield(&dest, &src);
    
    check(tr_bitfieldHasAll(&dest));
    check(dest.bits == NULL); 
    check_int(dest.alloc_count, ==, 0);

    tr_bitfieldDestruct(&src);
    tr_bitfieldDestruct(&dest);

    return 0;
}

static int test_range_all_none_optimizations(void)
{
    tr_bitfield bf;
    size_t const bit_count = 100;

    tr_bitfieldConstruct(&bf, bit_count);

    // Short circuit No-Ops

    /* AddRange on "All" should exit before allocating memory */
    tr_bitfieldSetHasAll(&bf);
    check(bf.bits == NULL);
    
    tr_bitfieldAddRange(&bf, 10, 50);
    check(tr_bitfieldHasAll(&bf));
    check(bf.bits == NULL); /* Array remains completely unallocated */

    /* RemRange on "None" should exit before allocating memory */
    tr_bitfieldSetHasNone(&bf);
    check(bf.bits == NULL);

    tr_bitfieldRemRange(&bf, 10, 50);
    check(tr_bitfieldHasNone(&bf));
    check(bf.bits == NULL);

    // Lazy materialization

    /* RemRange on "All" must force the array to materialize and fill with 1s */
    tr_bitfieldSetHasAll(&bf);
    check(bf.bits == NULL);

    tr_bitfieldRemRange(&bf, 20, 40); /* Remove 20 bits */

    check(!tr_bitfieldHasAll(&bf));
    check(bf.bits != NULL); /* Array must now exist in memory */
    check_int(bf.alloc_count, >, 0);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 80);

    for (size_t i = 0; i < bit_count; ++i)
    {
        check_bool(tr_bitfieldHas(&bf, i), ==, (i < 20 || i >= 40));
    }

    /* AddRange on "None" must force the array to materialize and fill with 0s */
    tr_bitfieldSetHasNone(&bf);
    check(bf.bits == NULL);

    tr_bitfieldAddRange(&bf, 20, 40); /* Add 20 bits */

    check(!tr_bitfieldHasNone(&bf));
    check(bf.bits != NULL);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 20);

    for (size_t i = 0; i < bit_count; ++i)
    {
        check_bool(tr_bitfieldHas(&bf, i), ==, (i >= 20 && i < 40));
    }

    // Auto-pruning

    /* If consecutive AddRanges complete the bitfield, it should auto-free */
    tr_bitfieldSetHasNone(&bf);
    check(bf.bits == NULL);

    tr_bitfieldAddRange(&bf, 0, 50); /* Add first half */
    check(bf.bits != NULL);          /* Materialized */

    tr_bitfieldAddRange(&bf, 50, 100); /* Add second half */
    
    /* true_count hits 100, tr_bitfieldHasAll becomes true, array gets freed! */
    check(tr_bitfieldHasAll(&bf));
    check(bf.bits == NULL);
    check_int(bf.alloc_count, ==, 0);

    /* If consecutive RemRanges empty the bitfield, it should auto-free */
    tr_bitfieldSetHasAll(&bf);
    check(bf.bits == NULL);

    tr_bitfieldRemRange(&bf, 0, 50); /* Remove first half */
    check(bf.bits != NULL);          /* Materialized */

    tr_bitfieldRemRange(&bf, 50, 100); /* Remove second half */
    
    /* true_count hits 0, tr_bitfieldHasNone becomes true, array gets freed! */
    check(tr_bitfieldHasNone(&bf));
    check(bf.bits == NULL);
    check_int(bf.alloc_count, ==, 0);

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_state_mutate_hinted_bitfield_unknown_length(void)
{
    tr_bitfield bf;
    
    /* Construct as UNKNOWN length */
    tr_bitfieldConstruct(&bf, 0);

    /* 1. Initial limbo phase: no hints, no array */
    check(!tr_bitfieldHasAll(&bf));
    check(!tr_bitfieldHasNone(&bf));

    /* 2. Apply protocol hint: state compresses to HaveNone */
    tr_bitfieldSetHasNone(&bf);
    check(tr_bitfieldHasNone(&bf));
    check(!tr_bitfieldHasAll(&bf));

    /* 3. Add bit (Transitions to dynamic array tracking). 
     * The HaveNone hint MUST be cleared to avoid "Sticky Flag" */
    tr_bitfieldAdd(&bf, 0);
    check(!tr_bitfieldHasNone(&bf)); 
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 1);

    /* 4. Remove bit (Transitions back to 0). 
     * SetTrueCount MUST re-compress the state to HaveNone */
    tr_bitfieldRem(&bf, 0);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);
    check(tr_bitfieldHasNone(&bf)); 
    check(bf.bits == NULL); /* Verify the array was successfully freed (memory optimization) */

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_state_mutate_hinted_bitfield_fixed_length(void)
{
    tr_bitfield bf;
    
    /* Construct as fixed length */
    tr_bitfieldConstruct(&bf, 5);

    check(!tr_bitfieldHasAll(&bf));
    check(tr_bitfieldHasNone(&bf));

    /* 3. Add bit (Transitions to dynamic array tracking). 
     * The HaveNone hint MUST be cleared to avoid "Sticky Flag" */
    tr_bitfieldAdd(&bf, 0);
    check(!tr_bitfieldHasNone(&bf)); 
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 1);

    /* 4. Remove bit (Transitions back to 0). 
     * SetTrueCount MUST re-compress the state to HaveNone */
    tr_bitfieldRem(&bf, 0);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);
    check(tr_bitfieldHasNone(&bf)); 
    check(bf.bits == NULL); /* Verify the array was successfully freed (memory optimization) */

    tr_bitfieldAddRange(&bf, 0, 5);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 5);
    check(tr_bitfieldHasAll(&bf)); 

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_bulk_operations_clear_hints(void)
{
    tr_bitfield bf;
    
    /* Construct as KNOWN length */
    tr_bitfieldConstruct(&bf, 100);

    /* Test 1: RemRange clears HasAll */
    tr_bitfieldSetHasAll(&bf);
    check(tr_bitfieldHasAll(&bf));
    tr_bitfieldRemRange(&bf, 0, 5);
    /* Strict mutator must have cleared the hint before evaluating math */
    check(!tr_bitfieldHasAll(&bf)); 

    /* Test 2: AddRange clears HasNone */
    tr_bitfieldSetHasNone(&bf);
    check(tr_bitfieldHasNone(&bf));
    tr_bitfieldAddRange(&bf, 0, 5);
    /* Strict mutator must have cleared the hint */
    check(!tr_bitfieldHasNone(&bf)); 

    /* Test 3: SetFromFlags clears both */
    tr_bitfieldSetHasAll(&bf);
    bool flags[5] = { true, false, true, false, true };
    tr_bitfieldSetFromFlags(&bf, flags, 5);
    check(!tr_bitfieldHasAll(&bf));
    check(!tr_bitfieldHasNone(&bf));

    /* Test 4: SetRaw clears both */
    tr_bitfieldSetHasAll(&bf);
    uint8_t raw[1] = { 0xAA }; /* 10101010 */
    tr_bitfieldSetRaw(&bf, raw, 1, true);
    check(!tr_bitfieldHasAll(&bf));
    check(!tr_bitfieldHasNone(&bf));

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_hint_operations_with_unknown_length(void) {
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 0);
    tr_bitfieldSetHasAll(&bf);

    // Rem or RemRange not allowed to be called with HasAll hinted

    // SetFromFlags should reset the hints
    bool flags[5] = { true, false, true, false, true };
    tr_bitfieldSetFromFlags(&bf, flags, 5);
    check(!tr_bitfieldHasAll(&bf));
    check(!tr_bitfieldHasNone(&bf));

    // SetRaw should work too
    tr_bitfieldSetHasAll(&bf);
    uint8_t raw[1] = { 0xAA }; /* 10101010 */
    tr_bitfieldSetRaw(&bf, raw, 1, false);
    check(!tr_bitfieldHasAll(&bf));
    check(!tr_bitfieldHasNone(&bf));

    // None hints should be cleared for 
    tr_bitfieldSetHasNone(&bf);
    bool flags2[5] = { true, false, false};
    tr_bitfieldSetFromFlags(&bf, flags2, 3);
    check(!tr_bitfieldHasAll(&bf));
    check(!tr_bitfieldHasNone(&bf));

    // Should expand as needed even when hinted
    tr_bitfieldSetHasNone(&bf);
    tr_bitfieldAdd(&bf, 30);
    check(tr_bitfieldHas(&bf, 30));
    check(!tr_bitfieldHas(&bf, 29));
    check(!tr_bitfieldHas(&bf, 31));
    tr_bitfieldRem(&bf, 30);
    check(!tr_bitfieldHas(&bf, 30));
    check(!tr_bitfieldHas(&bf, 29));
    check(!tr_bitfieldHas(&bf, 31));
    return 0;
}

static int test_constructor_strict_hints(void)
{
    tr_bitfield bf;

    /* KNOWN length starts mathematically empty -> SetTrueCount(0) 
     * should immediately elevate the hint to HasNone. */
    tr_bitfieldConstruct(&bf, 100);
    check(tr_bitfieldHasNone(&bf));
    check(!tr_bitfieldHasAll(&bf));
    tr_bitfieldDestruct(&bf);

    /* UNKNOWN length starts in limbo -> SetTrueCount(0) 
     * should leave both hints as false because there is no known bound. */
    tr_bitfieldConstruct(&bf, 0);
    check(!tr_bitfieldHasNone(&bf));
    check(!tr_bitfieldHasAll(&bf));
    tr_bitfieldDestruct(&bf);

    return 0;
}

static int test_set_true_count_compression(void)
{
    tr_bitfield bf;
    
    /* KNOWN length */
    tr_bitfieldConstruct(&bf, 10);
    check(tr_bitfieldHasNone(&bf));

    /* Add exactly all bits via a range (simulates receiving all pieces).
     * SetTrueCount should recognize it hit bit_count and compress state. */
    tr_bitfieldAddRange(&bf, 0, 10);
    check(tr_bitfieldHasAll(&bf));
    check(!tr_bitfieldHasNone(&bf));
    check(bf.bits == NULL); /* Array should be freed instantly */

    /* Remove all bits via a range.
     * SetTrueCount should recognize it hit 0 and compress state. */
    tr_bitfieldRemRange(&bf, 0, 10);
    check(tr_bitfieldHasNone(&bf));
    check(!tr_bitfieldHasAll(&bf));
    check(bf.bits == NULL); /* Array should be freed instantly */

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_self_assignment(void) {
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 16);
    tr_bitfieldAdd(&bf, 3);
    
    tr_bitfieldSetFromBitfield(&bf, &bf);
    check(tr_bitfieldHas(&bf, 3));
    
    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_bitfield_remrage_clamp(void) {
    tr_bitfield b;
    tr_bitfieldConstruct(&b, 64);
    tr_bitfieldSetHasAll(&b);
    tr_bitfieldRemRange(&b, 0, 1000); // should not crash
    check(tr_bitfieldHasNone(&b));

    tr_bitfield b2;    
    tr_bitfieldConstruct(&b2, 12);
    tr_bitfieldAdd(&b2, 3);
    tr_bitfieldRemRange(&b2, 0, 100000); // should not crash
    check(tr_bitfieldHasNone(&b2));
    return 0;
}

static int test_bitfield_setfrombitfield_unknown_dst(void) {
    // test dst as unknown, src hinted as have_all
    tr_bitfield dst = TR_BITFIELD_INIT;
    tr_bitfield src;
    tr_bitfieldConstruct(&src, 32);
    tr_bitfieldSetHasAll(&src);

    // Copy, dst should be hinted as all with defined bit count
    tr_bitfieldSetFromBitfield(&dst, &src);
    check_int(dst.bit_count, ==, 32);
    check(tr_bitfieldHasAll(&dst));

    // reset
    dst = TR_BITFIELD_INIT;
    tr_bitfieldConstruct(&src, 32);
    tr_bitfieldAdd(&src, 10);

    tr_bitfieldSetFromBitfield(&dst, &src);
    check_int(dst.bit_count, ==, 32);
    check(!tr_bitfieldHasAll(&dst));
    check(tr_bitfieldHas(&dst, 10));
    return 0;
}

static int test_unknown_bitfield_initialization(void) {
    // Test static construction
    tr_bitfield bf = TR_BITFIELD_INIT;
    // Should be in a true limbo state, neither hinted as haveAll or haveNone
    check(!tr_bitfieldHasNone(&bf));
    check(!tr_bitfieldHasAll(&bf));
    // Operations should still work
    check(!tr_bitfieldHas(&bf, 0));
    tr_bitfieldRem(&bf, 5);
    tr_bitfieldRemRange(&bf, 5, 10);
    // Should still be empty
    check(!tr_bitfieldHasNone(&bf));
    check(!tr_bitfieldHasAll(&bf));
    // Should now be collapsed
    tr_bitfieldAdd(&bf, 5);
    tr_bitfieldRem(&bf, 5);
    check(tr_bitfieldHasNone(&bf));
    check(!tr_bitfieldHasAll(&bf));

    // Test dynamic construction
    tr_bitfield bf2;
    tr_bitfieldConstruct(&bf2, 0);
    // Similarly in limbo state
    check(!tr_bitfieldHasNone(&bf2));
    check(!tr_bitfieldHasAll(&bf2));

    // Ensure that has none gets cleared and set as needed
    tr_bitfieldAdd(&bf2, 5);
    check(!tr_bitfieldHasNone(&bf2));
    tr_bitfieldRem(&bf2, 5);
    check(tr_bitfieldHasNone(&bf2));
    return 0;
}

static int test_set_from_flags_unknown_dest(void) {
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 0); // Dest is unknown length

    bool flags[] = { true, false, true, true, false, false, false, false, true };
    tr_bitfieldSetFromFlags(&bf, flags, 9); // Crosses a 1-byte boundary

    check_int(bf.bit_count, ==, 0); // Dest must strictly remain unknown length
    check(!tr_bitfieldHasNone(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 4);
    
    check(tr_bitfieldHas(&bf, 0));
    check(!tr_bitfieldHas(&bf, 1));
    check(tr_bitfieldHas(&bf, 8));  // 9th bit
    check(!tr_bitfieldHas(&bf, 9)); // Out-of-bounds reads naturally default to false 

    return 0;
}

static int test_set_from_flags_unknown_dest_all_false(void) {
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 0);
    tr_bitfieldAdd(&bf, 1); // Ensure it has dirty memory allocations

    bool flags[] = { false, false, false };
    tr_bitfieldSetFromFlags(&bf, flags, 3);

    // True count hits mathematically 0, automatically triggering a compression
    // that frees the backing array and turns into a memoryless HaveNone hint
    check_int(bf.bit_count, ==, 0);
    check(tr_bitfieldHasNone(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);
    check(bf.bits == NULL); 

    return 0;
}

static int test_set_raw_unknown_dest(void) {
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 0);

    // 2 bytes: 0xFF, 0x80
    uint8_t raw[] = { 0xFF, 0x80 }; 
    
    // The 'bounded=true' constraint is silently bypassed since bit_count is 0.
    tr_bitfieldSetRaw(&bf, raw, 2, true);

    check_int(bf.bit_count, ==, 0);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 9);
    check(tr_bitfieldHas(&bf, 7)); // Last bit of 1st byte
    check(tr_bitfieldHas(&bf, 8)); // First bit of 2nd byte
    check(!tr_bitfieldHas(&bf, 9));

    return 0;
}

static int test_set_raw_unknown_dest_trailing_bits(void) {
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 0);

    uint8_t raw[] = { 0xFF }; // All 1s

    // Normal `setRaw` masks excess bits beyond `bit_count`. Because 
    // `get_bytes_needed(0) == 0`, the trailing-bit mask logic should be skipped.
    tr_bitfieldSetRaw(&bf, raw, 1, false);

    check_int(bf.bit_count, ==, 0);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 8);
    check(tr_bitfieldHas(&bf, 7));

    return 0;
}

static int test_set_raw_unknown_dest_empty(void) {
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 0);
    tr_bitfieldAdd(&bf, 10); 

    tr_bitfieldSetRaw(&bf, NULL, 0, false);

    // Evaluating 0 bytes computes 0 true bits and triggers HaveNone hint
    check_int(bf.bit_count, ==, 0);
    check(tr_bitfieldHasNone(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);
    check(bf.bits == NULL);

    return 0;
}

static int test_set_from_bitfield_known_to_unknown(void) {
    tr_bitfield src, dest;
    tr_bitfieldConstruct(&src, 16); // Known length
    tr_bitfieldConstruct(&dest, 0); // Unknown length

    tr_bitfieldAdd(&src, 2);
    tr_bitfieldAdd(&src, 15);

    tr_bitfieldSetFromBitfield(&dest, &src);

    check_int(dest.bit_count, ==, 16); // Must adopt bit_count
    check_int(tr_bitfieldCountTrueBits(&dest), ==, 2);
    check(tr_bitfieldHas(&dest, 2));
    check(tr_bitfieldHas(&dest, 15));

    return 0;
}

static int test_set_from_bitfield_known_have_all_to_unknown(void) {
    tr_bitfield src, dest;
    tr_bitfieldConstruct(&src, 10);
    tr_bitfieldConstruct(&dest, 0);
    
    tr_bitfieldSetHasAll(&src); // Known length have_all (src.true_count = 10)

    tr_bitfieldSetFromBitfield(&dest, &src);

    check_int(dest.bit_count, ==, 10); // bit count copied over
    check_int(dest.alloc_count, ==, 0); // does not allocate backing memory
    check(tr_bitfieldHasAll(&dest));
    
    check_int(tr_bitfieldCountTrueBits(&dest), ==, 10); // all bits should be set
    return 0;
}

static int test_set_from_bitfield_uninitialized_to_unknown(void) {
    tr_bitfield src = TR_BITFIELD_INIT; // Empty, pointers NULL, hints false natively
    tr_bitfield dest;
    tr_bitfieldConstruct(&dest, 0);
    tr_bitfieldAdd(&dest, 5); // ensure dest is dirty

    // Because 'src' has no hints or backing array, this invokes SetRaw(dest, NULL, 0)
    tr_bitfieldSetFromBitfield(&dest, &src);

    check_int(dest.bit_count, ==, 0);
    check(tr_bitfieldHasNone(&dest));
    
    // Verify SetRaw properly computed 0 true bits and formalized it by upgrading it 
    // to a true have_none_hint!
    check(dest.have_none_hint == true);

    return 0;
}

static int test_set_from_bitfield_self_assignment_unknown(void) {
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 0);
    tr_bitfieldAdd(&bf, 10);

    // Asserts `if (b == src) return;` properly prevents wiping dynamic memory sizes
    tr_bitfieldSetFromBitfield(&bf, &bf);

    check_int(bf.bit_count, ==, 0);
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 1);
    check(tr_bitfieldHas(&bf, 10));

    return 0;
}

static int test_known_length_set_from_flags_zero(void)
{
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 10);
    
    // Ensure it's non-empty
    tr_bitfieldAdd(&bf, 1);
    check(tr_bitfieldHas(&bf, 1));
    check(!tr_bitfieldHasNone(&bf));

    // Test 0-length SetFromFlags
    tr_bitfieldSetFromFlags(&bf, (bool[]){}, 0);
    check(tr_bitfieldHasNone(&bf));
    check(!tr_bitfieldHasAll(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);

    // Ensure it's still fully functional
    tr_bitfieldAdd(&bf, 2);
    check(tr_bitfieldHas(&bf, 2));
    check(!tr_bitfieldHasNone(&bf));    

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_known_length_set_raw_zero(void)
{
    tr_bitfield bf;
    tr_bitfieldConstruct(&bf, 16);
    
    // Set to all 1s
    tr_bitfieldSetHasAll(&bf);
    check(tr_bitfieldHasAll(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 16);

    // Test 0-length SetRaw (bounded = true)
    // This specifically tests the fix for the old upstream bug where 
    // bounded=true on 0-bytes used to crash on trailing-bits math.
    tr_bitfieldSetRaw(&bf, NULL, 0, true);
    check(tr_bitfieldHasNone(&bf));
    check(!tr_bitfieldHasAll(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);

    // Test unbounded 0-length SetRaw 
    tr_bitfieldAdd(&bf, 5);
    tr_bitfieldSetRaw(&bf, NULL, 0, false);
    check(tr_bitfieldHasNone(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_unknown_length_set_from_flags_zero(void)
{
    tr_bitfield bf = TR_BITFIELD_INIT;

    // Verify uninitialized state
    // An unknown length bitfield starts with both hints explicitly false
    check(!tr_bitfieldHasNone(&bf));
    check(!tr_bitfieldHasAll(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);

    // Test 0-length SetFromFlags
    tr_bitfieldSetFromFlags(&bf, (bool[]){}, 0);

    // It should now transition into explicitly HasNone
    check(tr_bitfieldHasNone(&bf));
    check(!tr_bitfieldHasAll(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);

    // Ensure we can use it again (unknown length arrays should auto-expand safely)
    tr_bitfieldAdd(&bf, 50);
    check(tr_bitfieldHas(&bf, 50));
    check(!tr_bitfieldHasNone(&bf));

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_unknown_length_set_raw_zero(void)
{
    tr_bitfield bf = TR_BITFIELD_INIT;
    
    // Give it some data first so it allocates an array
    uint8_t const data[] = { 0xFF }; // 8 bits set to 1
    tr_bitfieldSetRaw(&bf, data, sizeof(data), false);
    
    check(!tr_bitfieldHasNone(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 8);

    // Test 0-length SetRaw
    tr_bitfieldSetRaw(&bf, NULL, 0, false);
    
    // Should safely free the underlying array and compress into HasNone
    check(tr_bitfieldHasNone(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);

    tr_bitfieldDestruct(&bf);
    return 0;
}

static int test_uninitialized_reads_are_safe(void) {
    tr_bitfield bf = TR_BITFIELD_INIT;

    // Verify initial semantic state: unknown length, NOT explicitly empty
    check(!tr_bitfieldHasNone(&bf));
    check(!tr_bitfieldHasAll(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);

    // Read Operations: Bypasses the HasNone short-circuit, but safely falls 
    // through to checking `alloc_count == 0` (via unsigned math `n >> 3U >= 0`) 
    // and returns 0/false without any out-of-bounds behavior.
    check(!tr_bitfieldHas(&bf, 0));
    check(!tr_bitfieldHas(&bf, 9999));
    check_int(tr_bitfieldCountRange(&bf, 0, 100), ==, 0);

    return 0;
}

static int test_uninitialized_clears_are_noops(void) {
    tr_bitfield bf = TR_BITFIELD_INIT; // Could also use tr_bitfieldConstruct(&bf, 0)

    check(!tr_bitfieldHasNone(&bf));

    // Remove Operations: Should short-circuit safely.
    // Since tr_bitfieldHas returns false, Rem does nothing.
    tr_bitfieldRem(&bf, 42);
    
    // Since it was never allocated and true_count never mathematically hit 0 
    // from a non-zero state, it remains strictly "uninitialized".
    check(!tr_bitfieldHasNone(&bf)); 

    // RemRange safely limits bounds to MIN(..., b->alloc_count * 8) which is 0,
    // and instantly aborts without changing the hint.
    tr_bitfieldRemRange(&bf, 0, 100);
    check(!tr_bitfieldHasNone(&bf)); 

    return 0;
}

static int test_uninitialized_transitions_to_empty(void) {
    tr_bitfield bf = TR_BITFIELD_INIT;

    // Add bits: Should seamlessly allocate, track, and clear any remaining hints
    tr_bitfieldAdd(&bf, 5);
    check(tr_bitfieldHas(&bf, 5));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 1);
    check(!tr_bitfieldHasNone(&bf)); 

    // Clear bits: Hitting 0 mathematically triggers memory compression
    tr_bitfieldRem(&bf, 5);
    check(!tr_bitfieldHas(&bf, 5));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);
    
    // The bitfield should now be explicitly empty
    check(tr_bitfieldHasNone(&bf));

    return 0;
}

static int test_uninitialized_clone_normalizes_to_empty(void) {
    tr_bitfield src = TR_BITFIELD_INIT;
    tr_bitfield dst = TR_BITFIELD_INIT;

    check(!tr_bitfieldHasNone(&src));

    // Clone it
    tr_bitfieldSetFromBitfield(&dst, &src);

    // src should remain unchanged and uninitialized
    check(!tr_bitfieldHasNone(&src));
    check_int(tr_bitfieldCountTrueBits(&src), ==, 0);
    
    // NOTE: dst was normalized to "known empty" because SetFromBitfield
    // bypasses the HasNone fast-path on src, falls back to SetRaw, and explicitly 
    // calculates/sets true_count = 0, which triggers the memory compression hint update.
    check(tr_bitfieldHasNone(&dst));
    check_int(tr_bitfieldCountTrueBits(&dst), ==, 0);

    return 0;
}

static int test_uninitialized_set_from_flags_normalizes(void) {
    tr_bitfield bf = TR_BITFIELD_INIT;
    check(!tr_bitfieldHasNone(&bf));
    
    // Simulating setting 0 bits (e.g. receiving an empty message from a peer)
    tr_bitfieldSetFromFlags(&bf, NULL, 0);

    // Since SetFromFlags explicitly computes true_count = 0 and calls 
    // tr_bitfieldSetTrueCount, the hint correctly evaluates into an explicitly empty state.
    check(tr_bitfieldHasNone(&bf));
    check_int(tr_bitfieldCountTrueBits(&bf), ==, 0);

    return 0;
}


/* ---------- popcount ---------- */

/* Independent reference: deliberately not __builtin_popcount, which is
 * what the hw path itself uses. */
static size_t naive_popcount64(uint64_t x)
{
    size_t c = 0;
    for (; x != 0; x >>= 1)
    {
        c += (size_t)(x & 1);
    }
    return c;
}

static size_t naive_popcount_buf(uint8_t const* p, size_t n)
{
    size_t c = 0;
    for (size_t i = 0; i < n; ++i)
    {
        c += naive_popcount64(p[i]);
    }
    return c;
}

/* Deterministic xorshift64* so failures are reproducible */
static uint64_t popcnt_rng_state = UINT64_C(0x9E3779B97F4A7C15);

static uint64_t popcnt_rand(void)
{
    popcnt_rng_state ^= popcnt_rng_state >> 12;
    popcnt_rng_state ^= popcnt_rng_state << 25;
    popcnt_rng_state ^= popcnt_rng_state >> 27;
    return popcnt_rng_state * UINT64_C(2685821657736338717);
}

static int test_popcnt_byte(void)
{
    for (int i = 0; i <= 255; ++i) /* was `< 255`, which skipped 0xFF */
    {
        check_int(tr_popcount_byte((uint8_t)i), ==, naive_popcount64((uint64_t)i));
    }
    return 0;
}

/* Software word popcount: every magic constant gets exercised in every lane.
 * Only compiled on builds that have the sw path (dispatch builds, or archs
 * without a hw primitive). */
static int test_popcnt_word_sw(void)
{
#if !defined(TR_POPCNT64) || defined(TR_POPCNT_DISPATCH)
    check_int(tr_popcnt64_sw(0), ==, 0);
    check_int(tr_popcnt64_sw(~UINT64_C(0)), ==, 64);

    for (int i = 0; i < 64; ++i)
    {
        uint64_t const b = UINT64_C(1) << i;
        check_int(tr_popcnt64_sw(b), ==, 1);
        check_int(tr_popcnt64_sw(~b), ==, 63);
        check_int(tr_popcnt64_sw(b - 1), ==, i);         /* low mask */
        check_int(tr_popcnt64_sw(~(b - 1)), ==, 64 - i); /* high mask */
        for (int j = i + 1; j < 64; ++j)
        {
            check_int(tr_popcnt64_sw(b | (UINT64_C(1) << j)), ==, 2);
        }
    }

    for (int v = 0; v <= 255; ++v)
    {
        size_t const expect = naive_popcount64((uint64_t)v);
        for (int lane = 0; lane < 8; ++lane)
        {
            check_int(tr_popcnt64_sw((uint64_t)v << (8 * lane)), ==, expect);
        }
        /* all 8 lanes at once: max per-byte sum, checks the final multiply */
        check_int(tr_popcnt64_sw(UINT64_C(0x0101010101010101) * (uint64_t)v), ==, 8 * expect);
    }

    for (int k = 0; k < 200000; ++k)
    {
        uint64_t x = popcnt_rand();
        if (k % 3 == 1) x &= popcnt_rand() & popcnt_rand(); /* sparse */
        if (k % 3 == 2) x |= popcnt_rand() | popcnt_rand(); /* dense */
        check_int(tr_popcnt64_sw(x), ==, naive_popcount64(x));
    }
#endif
    return 0;
}

/* tr_gather_tail must equal the zero-extended little-endian load of exactly
 * n bytes. That's stronger than matching the popcount: a misplaced byte
 * would go unnoticed with all-ones input. Buffers are exact-size so ASan
 * flags any over-read. */
static int test_popcnt_tail(void)
{
    for (size_t n = 1; n <= 7; ++n)
    {
        for (int trial = 0; trial < 1000; ++trial)
        {
            uint8_t* p = tr_malloc(n);
            uint64_t expect = 0;
            for (size_t i = 0; i < n; ++i)
            {
                p[i] = trial == 0 ? 0xFF : trial == 1 ? 0x00 : (uint8_t)popcnt_rand();
                expect |= (uint64_t)p[i] << (8 * i);
            }
            uint64_t const got = tr_gather_tail(p, n);
            tr_free(p);
            check_int(got, ==, expect);
        }

        /* each single bit must land at its own position */
        for (size_t bit = 0; bit < 8 * n; ++bit)
        {
            uint8_t* p = tr_malloc0(n);
            p[bit / 8] = (uint8_t)(1U << (bit % 8));
            uint64_t const got = tr_gather_tail(p, n);
            tr_free(p);
            check_int(got, ==, UINT64_C(1) << bit);
        }
    }

    /* original end-to-end check */
    {
        uint8_t const ones[8] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
        for (size_t n = 1; n <= 7; ++n)
        {
            check_int(tr_popcount(ones, n), ==, n * 8);
        }
    }
    return 0;
}

/* Every size 0..300 covers each (16-byte blocks, 8-byte step, 1..7 tail)
 * combination many times. Exact-size heap buffers catch over-reads under
 * ASan; offsets 0..15 cover misaligned starts. */
static int check_popcount_impl(size_t (*fn)(void const*, size_t))
{
    for (size_t size = 0; size <= 300; ++size)
    {
        for (int trial = 0; trial < 20; ++trial)
        {
            uint8_t* p = tr_malloc(size); /* NULL for size 0: exercises (NULL, 0) */
            for (size_t i = 0; i < size; ++i)
            {
                uint8_t b = (uint8_t)popcnt_rand();
                if (trial == 0) b = 0xFF;
                if (trial == 1) b = 0x00;
                if (trial == 2) b = (uint8_t)(i == size - 1 ? 0x80 : 0); /* only the last bit */
                if (trial == 3) b = (uint8_t)(i == 0 ? 0x01 : 0);        /* only the first bit */
                p[i] = b;
            }
            size_t const got = fn(p, size);
            size_t const expect = naive_popcount_buf(p, size);
            tr_free(p);
            check_int(got, ==, expect);
        }

        for (size_t off = 0; off < 16; ++off)
        {
            uint8_t* base = tr_malloc(size + off + 1);
            for (size_t i = 0; i < size + off + 1; ++i)
            {
                base[i] = (uint8_t)popcnt_rand();
            }
            size_t const got = fn(base + off, size);
            size_t const expect = naive_popcount_buf(base + off, size);
            tr_free(base);
            check_int(got, ==, expect);
        }
    }

    /* large buffer with an odd-sized tail */
    {
        size_t const size = ((size_t)1 << 20) + 13;
        uint8_t* p = tr_malloc(size);
        for (size_t i = 0; i < size; ++i)
        {
            p[i] = (uint8_t)popcnt_rand();
        }
        size_t const got_rand = fn(p, size);
        size_t const expect_rand = naive_popcount_buf(p, size);
        memset(p, 0xFF, size);
        size_t const got_ones = fn(p, size);
        tr_free(p);
        check_int(got_rand, ==, expect_rand);
        check_int(got_ones, ==, 8 * size);
    }
    return 0;
}

static int test_popcnt_buffers_sw(void)
{
#if !defined(TR_POPCNT64) || defined(TR_POPCNT_DISPATCH)
    return check_popcount_impl(tr_popcount_sw);
#else
    return 0; /* sw path not compiled on this build */
#endif
}

static int test_popcnt_buffers_hw(void)
{
#if defined(TR_POPCNT64)
  #if defined(TR_POPCNT_DISPATCH)
    if (!tr_system_has_popcnt())
    {
        return 0; /* would SIGILL on this CPU */
    }
  #endif
    return check_popcount_impl(tr_popcount_hw);
#else
    return 0; /* no hw primitive on this arch */
#endif
}

static int test_popcnt_buffers_dispatch(void)
{
    return check_popcount_impl(tr_popcount);
}

static void print_popcnt_config(void)
{
#if defined(TR_POPCNT_ARCH_X64)
    char const* const arch = "x64";
#elif defined(TR_POPCNT_ARCH_ARM64)
    char const* const arch = "arm64";
#else
    char const* const arch = "other";
#endif

#if defined(TR_POPCNT_DISPATCH)
    int const dispatch = 1;
    /* hw buffer test is skipped when this is "no" */
    char const* const cpu_popcnt = tr_system_has_popcnt() ? "yes" : "no";
#else
    int const dispatch = 0;
    char const* const cpu_popcnt = "n/a";
#endif

#if defined(TR_POPCNT_HW_INTRIN)
    int const hw_intrin = 1;
#else
    int const hw_intrin = 0;
#endif

    printf("popcnt: arch=%s dispatch=%d hw_intrin=%d cpu_popcnt=%s\n",
           arch, dispatch, hw_intrin, cpu_popcnt);
}


int main(void)
{
    print_popcnt_config();
    testFunc const tests[] =
    {
        test_bitfields,
        test_bitfield_has_all_none,
        test_large_ranges,
        test_raw_and_flags,
        test_out_of_bounds,
        test_unaligned_flags_and_raw,
        test_exact_64bit_boundaries,
        test_setraw_short_buffer,
        test_unbounded_0_length_bitfield,
        test_setraw_unknown,
        test_rangeops_unknown,
        test_remrange_allocation_optimization,
        test_all_none_optimizations,
        test_range_all_none_optimizations,
        test_state_mutate_hinted_bitfield_unknown_length,
        test_state_mutate_hinted_bitfield_fixed_length,
        test_bulk_operations_clear_hints,
        test_constructor_strict_hints,
        test_set_true_count_compression,
        test_hint_operations_with_unknown_length,
        test_self_assignment,
        test_unknown_bitfield_initialization,
        test_set_from_flags_unknown_dest,
        test_set_from_flags_unknown_dest_all_false,
        test_set_raw_unknown_dest,
        test_set_raw_unknown_dest_trailing_bits,
        test_set_raw_unknown_dest_empty,
        test_set_from_bitfield_known_to_unknown,
        test_set_from_bitfield_known_have_all_to_unknown,
        test_set_from_bitfield_uninitialized_to_unknown,
        test_set_from_bitfield_self_assignment_unknown,
        test_known_length_set_from_flags_zero,
        test_known_length_set_raw_zero,
        test_unknown_length_set_from_flags_zero,
        test_unknown_length_set_raw_zero,
        test_uninitialized_reads_are_safe,
        test_uninitialized_clears_are_noops,
        test_uninitialized_transitions_to_empty,
        test_uninitialized_clone_normalizes_to_empty,
        test_uninitialized_set_from_flags_normalizes,
        test_bitfield_remrage_clamp,
        test_bitfield_setfrombitfield_unknown_dst,
        test_popcnt_byte,
        test_popcnt_word_sw,
        test_popcnt_tail,
        test_popcnt_buffers_sw,
        test_popcnt_buffers_hw,
        test_popcnt_buffers_dispatch
    };

    int ret = runTests(tests, NUM_TESTS(tests));

    /* bitfield count range */
    for (int l = 0; l < 10000; ++l)
    {
        if (test_bitfield_count_range() != 0)
        {
            ++ret;
        }
    }

    for (int l = 0; l < 1000; l++) {
        fuzz_add_rem_ranges();
    }

    return ret;
}
