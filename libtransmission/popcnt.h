/*
 * This file Copyright (C) 2008-2014 Mnemosyne LLC
 *
 * It may be used under the GNU GPL versions 2 or 3
 * or any future license endorsed by Mnemosyne LLC.
 *
 */

#pragma once

#include <string.h> // memcpy
#include <stdint.h>
#include <stdbool.h>
#include "log.h"
#include "tr-macros.h"
#include "tr-assert.h"

#if defined(_MSC_VER)
  #include <intrin.h>
#endif

/* ---------- toolchain / architecture ---------- */
#if defined(_MSC_VER) && !defined(__clang__)
  #define TR_MSVC 1
#endif

#if defined(__aarch64__) || defined(_M_ARM64) || \
    ((defined(__arm64ec__) || defined(_M_ARM64EC)) && !defined(TR_MSVC))
  #define TR_POPCNT_ARCH_ARM64 1
#elif defined(__x86_64__) || defined(_M_X64) || defined(_M_AMD64)
  #define TR_POPCNT_ARCH_X64 1
#endif

/* tr_gather_tail assumes little-endian */
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__)
  #if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
    #error "tr_popcount requires a little-endian target"
  #endif
#elif !(defined(_MSC_VER) || defined(TR_POPCNT_ARCH_X64) || defined(__i386__) || \
        defined(__AARCH64EL__) || defined(__ARMEL__) || defined(__LITTLE_ENDIAN__))
  #error "Cannot determine byte order; tr_popcount requires little-endian"
#endif

/* ---------- strategy selection ----------
 *   TR_POPCNT64(x)       hardware popcount primitive (x64 / arm64 only)
 *   TR_POPCNT_TARGET     attribute required on functions using TR_POPCNT64
 *   TR_POPCNT_DISPATCH   runtime CPUID check required before TR_POPCNT64 is safe
 *   TR_POPCNT_HW_INTRIN  TR_POPCNT64 is an intrinsic usable anywhere (esp. inline)
 *                         without runtime check. Assembly intentionally does not
 *                         set this as inline asm prevents optimization
 */
#if defined(TR_POPCNT_ARCH_ARM64)
  /* CNT is part of mandatory Advanced SIMD */
  #if defined(TR_MSVC)
    #if _MSC_VER >= 1931 /* Only defined after VS 2022 */
      #define TR_POPCNT64(x) ((uint64_t)_CountOneBits64(x))
      #define TR_POPCNT_HW_INTRIN 1
    #endif
  #else
    #define TR_POPCNT64(x) ((uint64_t)__builtin_popcountll(x))
    #define TR_POPCNT_HW_INTRIN 1
  #endif
#elif defined(TR_POPCNT_ARCH_X64)
  #if defined(TR_MSVC)
   /* In MSVC __popcnt64 always emits POPCNT regardless of /arch */
    #define TR_POPCNT64(x) ((uint64_t)__popcnt64(x))
    /* MSVC never defines __POPCNT__; every AVX-capable CPU has POPCNT. */
    #if defined(__AVX__) || defined(__SSE4_2__) || defined(TR_ASSUME_POPCNT)
      #define TR_POPCNT_HW_INTRIN 1
    #else
      #define TR_POPCNT_DISPATCH 1
    #endif
  #elif defined(__POPCNT__)
    #define TR_POPCNT64(x) ((uint64_t)__builtin_popcountll(x))
    #define TR_POPCNT_HW_INTRIN 1
  #else
    /* TR_HAVE_TARGET_ATTR detection */
    #if defined(__has_attribute)
      #if __has_attribute(target)
        #define TR_HAVE_TARGET_ATTR 1
      #endif
    #endif
    #if !defined(TR_HAVE_TARGET_ATTR) && defined(__GNUC__) && \
        (__GNUC__ > 4 || (__GNUC__ == 4 && __GNUC_MINOR__ >= 4))
      /* GCC 4.4+ supports target but predates __has_attribute (GCC 5). */
      #define TR_HAVE_TARGET_ATTR 1
    #endif

    #if defined(TR_HAVE_TARGET_ATTR)
      #define TR_POPCNT_TARGET __attribute__((target("popcnt")))
      #define TR_POPCNT64(x) ((uint64_t)__builtin_popcountll(x))
    #else
      static TR_FORCE_INLINE uint64_t tr_popcnt64_asm(uint64_t x)
      {
          // Using 'x' as both input and output breaks false dependencies on older Intel chips
          __asm__ ("popcnt %0, %0" : "+r" (x) : : "cc");
          return x;
      }
      #define TR_POPCNT64(x) tr_popcnt64_asm(x)
    #endif
    #if !defined(TR_ASSUME_POPCNT)
      #define TR_POPCNT_DISPATCH 1
    #else
      #pragma message("TR_ASSUME_POPCNT set without -mpopcnt; add -mpopcnt for best codegen")
    #endif
  #endif
#endif

/* Must come after above block */
#if !defined(TR_POPCNT_TARGET)
  #if defined(TR_POPCNT_DISPATCH)
    /* Ensure that hw loop is not inlined into tr_popcount, which might cause
       compiler to reorder ahead of CPUID since popcnt is pure operation */
    #define TR_POPCNT_TARGET TR_NOINLINE
  #else
    #define TR_POPCNT_TARGET
  #endif
#endif

/* ---------- runtime detection (x64 only) ---------- */
#if defined(TR_POPCNT_DISPATCH)

enum { TR_POPCNT_UNKNOWN = 0, TR_NO_POPCNT = 1, TR_HAS_POPCNT = 2 };

/* Benign race: all threads compute the same value; only a tear-free
 * int load/store is needed. Avoids <stdatomic.h> for old compilers. */
#if defined(__ATOMIC_RELAXED) /* GCC 4.7+, Clang */
  static int g_tr_popcnt_state;
  #define TR_POPCNT_STATE_LOAD()   __atomic_load_n(&g_tr_popcnt_state, __ATOMIC_RELAXED)
  #define TR_POPCNT_STATE_STORE(v) __atomic_store_n(&g_tr_popcnt_state, (v), __ATOMIC_RELAXED)
#else /* MSVC, older GCC: aligned int access is atomic on x64 */
  static volatile int g_tr_popcnt_state;
  #define TR_POPCNT_STATE_LOAD()   (g_tr_popcnt_state)
  #define TR_POPCNT_STATE_STORE(v) (g_tr_popcnt_state = (v))
#endif

/* Don't inline heavy initialization done only once */
static TR_NOINLINE int tr_system_init_popcnt(void)
{
    int abcd[4];
    enum { TR_CPUID_LEAF_FEATURES = 1, TR_CPUID_POPCNT_MASK_ECX = 1 << 23 };
#if defined(TR_MSVC)
    __cpuid(abcd, TR_CPUID_LEAF_FEATURES);
#else
    __asm__ ("cpuid"
             : "=a" (abcd[0]), "=b" (abcd[1]), "=c" (abcd[2]), "=d" (abcd[3])
             : "a" (TR_CPUID_LEAF_FEATURES), "c" (0));
#endif
    int s = (abcd[2] & TR_CPUID_POPCNT_MASK_ECX) ? TR_HAS_POPCNT : TR_NO_POPCNT;
    TR_POPCNT_STATE_STORE(s);
    tr_logAddDeepNamed("popcnt", "Popcnt feature state %d", s);
    return s;
}

static TR_FORCE_INLINE bool tr_system_has_popcnt(void)
{
    int s = TR_POPCNT_STATE_LOAD();
    if (TR_UNLIKELY(s == TR_POPCNT_UNKNOWN))
    {
        s = tr_system_init_popcnt();
    }
    return s == TR_HAS_POPCNT;
}
#endif /* TR_POPCNT_DISPATCH */

/* Gather 1..7 trailing bytes into one word (little-endian). Overlapping
 * bytes land at the same bit positions, so OR is idempotent. */
static TR_FORCE_INLINE uint64_t tr_gather_tail(uint8_t const* p, size_t n)
{
    TR_ASSERT(n >= 1 && n <= 7);
    if (n >= 4)
    {
        uint32_t a, b;
        memcpy(&a, p, sizeof(a));
        memcpy(&b, p + n - 4, sizeof(b));
        return (uint64_t)a | ((uint64_t)b << (8U * (n - 4)));
    }
    if (n >= 2)
    {
        uint16_t a, b;
        memcpy(&a, p, sizeof(a));
        memcpy(&b, p + n - 2, sizeof(b));
        return (uint64_t)a | ((uint64_t)b << (8U * (n - 2)));
    }
    return p[0];
}

/* One loop body for both hw and sw; dual accumulators for ILP. */
#define TR_DEFINE_POPCOUNT_LOOP(name, attr, POP)                        \
    static attr size_t name(void const* data, size_t size)              \
    {                                                                    \
        uint8_t const* ptr = (uint8_t const*)data;                       \
        size_t cnt0 = 0, cnt1 = 0, i = 0;                                \
        for (; size - i >= 16; i += 16)                                  \
        {                                                                \
            uint64_t w0, w1;                                             \
            memcpy(&w0, ptr + i, sizeof(w0));                            \
            memcpy(&w1, ptr + i + 8, sizeof(w1));                        \
            cnt0 += (size_t)POP(w0);                                     \
            cnt1 += (size_t)POP(w1);                                     \
        }                                                                \
        if (i + 8 <= size)                                               \
        {                                                                \
            uint64_t w;                                                  \
            memcpy(&w, ptr + i, sizeof(w));                              \
            cnt0 += (size_t)POP(w);                                      \
            i += 8;                                                      \
        }                                                                \
        if (i < size)                                                    \
        {                                                                \
            cnt1 += (size_t)POP(tr_gather_tail(ptr + i, size - i));      \
        }                                                                \
        return cnt0 + cnt1;                                              \
    }

#if defined(TR_POPCNT64)
TR_DEFINE_POPCOUNT_LOOP(tr_popcount_hw, TR_POPCNT_TARGET, TR_POPCNT64)
#endif

#if !defined(TR_POPCNT64) || defined(TR_POPCNT_DISPATCH)
/* popcount64c from https://en.wikipedia.org/wiki/Hamming_weight#Efficient_implementation
 * Optimized for CPUs with fast multiplication */
static TR_FORCE_INLINE uint64_t tr_popcnt64_sw(uint64_t x)
{
    x -= (x >> 1) & 0x5555555555555555ull;
    x = (x & 0x3333333333333333ull) + ((x >> 2) & 0x3333333333333333ull);
    x = (x + (x >> 4)) & 0x0F0F0F0F0F0F0F0Full;
    return (x * 0x0101010101010101ull) >> 56;
}

TR_DEFINE_POPCOUNT_LOOP(tr_popcount_sw, , tr_popcnt64_sw)
#endif

/* Count the number of set bits in the array of given size in bytes */
static TR_FORCE_INLINE size_t tr_popcount(void const* data, size_t size)
{
#if defined(TR_POPCNT_DISPATCH)
    return tr_system_has_popcnt() ? tr_popcount_hw(data, size)
                                  : tr_popcount_sw(data, size);
#elif defined(TR_POPCNT64)
    return tr_popcount_hw(data, size);
#else
    return tr_popcount_sw(data, size);
#endif
}

/* Population count for a single byte. Software path is a SWAR reduction
 * Adds adjacent bit-fields pairwise, doubling field width each round
 * (1 -> 2 -> 4 bit fields); see
 * https://graphics.stanford.edu/~seander/bithacks.html#CountBitsSetParallel */
static TR_FORCE_INLINE size_t tr_popcount_byte(uint8_t val)
{
#if defined(TR_POPCNT_HW_INTRIN)
    return (size_t)TR_POPCNT64(val & 0xFFU);
#else
    /* No runtime dispatch: for 8 bits this is within a few cycles of hw */
    uint32_t x = val & 0xFFU;
    x = x - ((x >> 1) & 0x55U);             /* pairs: v - (v >> 1), no borrow */
    x = (x & 0x33U) + ((x >> 2) & 0x33U);   /* nibbles: mask before add */
    return (size_t)((x + (x >> 4)) & 0x0FU); /* byte: mask after add */
#endif
}
