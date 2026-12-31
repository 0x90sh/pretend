// Reads and writes the elements of vectors at places that other vectors hold.
#include <immintrin.h>
#include <stdio.h>
#ifdef _WIN32
#define ALONE __declspec(noinline)
#else
#define ALONE __attribute__((noinline))
#endif

ALONE int move(int *to, const int *from, const int *where)
{
    __m512i at = _mm512_loadu_si512(where);
    __m256i few = _mm256_i32gather_epi32(from, _mm256_loadu_si256((const __m256i *)where), 4);
    __m512i all = _mm512_i32gather_epi32(at, from + 1, 4);
    all = _mm512_mask_add_epi32(all, 0x00ff, all, _mm512_castsi256_si512(few));
    _mm512_mask_i32scatter_epi32(to, 0x7ffe, at, all, 4);
    return _mm256_extract_epi32(few, 3);
}

int main(void)
{
    int from[17], to[16] = {0}, where[16];
    printf("at %llx\n", (unsigned long long)(size_t)move);
    for (int i = 0; i < 17; i++)
        from[i] = i * i + 7;
    for (int round = 1; round < 6; round += 2) {
        for (int i = 0; i < 16; i++)
            where[i] = (i * round + round) & 15;
        int last = move(to, from, where), sum = 0;
        for (int i = 0; i < 16; i++)
            sum = sum * 31 + to[i];
        printf("%d %08x\n", last, sum);
    }
    return 0;
}
