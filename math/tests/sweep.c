/* SPDX-License-Identifier: Apache-2.0
 * Exhaustive, independent binary32 model of the two-update path in stack_math.
 * Every comparison to the 5 ppm error threshold uses exact integer arithmetic.
 * Compile on a binary32 host with contraction and fast math disabled.
 */
#include <fenv.h>
#include <float.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if FLT_RADIX != 2 || FLT_MANT_DIG != 24 || FLT_MAX_EXP != 128 || FLT_MIN_EXP != -125 || FLT_EVAL_METHOD != 0
#error "Requires strict IEEE binary32 operations"
#endif
#if defined(__FAST_MATH__)
#error "Do not use fast math"
#endif

_Static_assert(sizeof(float) == sizeof(uint32_t), "Expected binary32");
typedef unsigned __int128 wide;

static float from_bits(uint32_t bits) {
    float value;
    memcpy(&value, &bits, sizeof value);
    return value;
}

static uint32_t to_bits(float value) {
    uint32_t bits;
    memcpy(&bits, &value, sizeof bits);
    return bits;
}

static uint32_t mantissa(uint32_t bits) {
    return (bits & 0x007fffffu) | 0x00800000u;
}

static uint32_t model(uint32_t bits) {
    float x = from_bits(bits);
    float y = from_bits(0x5f3759dfu - (bits >> 1));
    for (int step = 0; step < 2; ++step) {
        float xy = x * y;
        float product = xy * y;
        float correction = 1.5f - 0.5f * product;
        y *= correction;
    }
    return to_bits(y);
}

static int acceptable(uint32_t bits, uint32_t y) {
    if (y < 0x00800000u || y >= 0x7f800000u) return 0;
    /* For a positive normal, x = mantissa(x) * 2^(exponent(x) - 150).
     * Squaring the positive bounds avoids evaluating sqrt or dividing.
     * Require (1 - 1/D)^2 < x*y^2 < (1 + 1/D)^2 with D = 200000.
     */
    int shift = 450 - (int)(bits >> 23) - 2 * (int)(y >> 23);
    if (shift < 0 || shift > 92) return 0;
    const wide d = 200000;
    /* 24 + 24 + 24 + 36 = 108 bits. The shifted limits fit in 36 + 92 bits. */
    wide scaled = (wide)mantissa(bits) * mantissa(y) * mantissa(y) * d * d;
    return (((d - 1) * (d - 1)) << shift) < scaled &&
           scaled < (((d + 1) * (d + 1)) << shift);
}

int main(void) {
    if (fegetround() != FE_TONEAREST || to_bits(1.0f) != 0x3f800000u ||
        !acceptable(0x3f800000u, 0x3f800000u) ||
        !acceptable(0x40800000u, 0x3f000000u) ||
        acceptable(0x3f800000u, 0x3f80002au) || /* 42 ulps above 1 is too far. */
        !acceptable(0x3f800000u, 0x3f800029u) ||
        acceptable(0x3f800000u, 0x3f7fffacu) || /* 84 ulps below 1 is too far. */
        !acceptable(0x3f800000u, 0x3f7fffadu) ||
        acceptable(0x3f800000u, 0xbf800000u) ||
        model(0x3f800000u) != 0x3f7fffb7u) {
        fputs("Unexpected float environment or broken error test.\n", stderr);
        return 2;
    }
    uint32_t count = 0;
    for (uint32_t bits = 0x00800000u; bits < 0x7f800000u; ++bits) {
        uint32_t y = model(bits);
        if (!acceptable(bits, y)) {
            fprintf(stderr, "Outside the bound at 0x%08" PRIx32 " -> 0x%08" PRIx32 "\n", bits, y);
            return 1;
        }
        ++count;
    }
    printf("Checked %" PRIu32 " positive normal binary32 inputs. Relative error below 5 ppm.\n", count);
    return count == 254u * 8388608u ? 0 : 2;
}
