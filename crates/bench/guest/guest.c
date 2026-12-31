typedef unsigned long u64; typedef unsigned int u32; typedef unsigned char u8;

u64 g_mix(u64 n, u8 *m) {
    u64 x = 88172645463325252ul, s = 0;
    for (u64 i = 0; i < n; i++) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        s += x * 0x9E3779B97F4A7C15ul; s = (s << 5) | (s >> 59);
        if (s & 1) s ^= i;
    }
    return s;
}

static const u32 K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define R(x,n) (((x) >> (n)) | ((x) << (32 - (n))))
u64 g_sha(u64 n, u8 *m) {
    u32 h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    for (u64 b = 0; b < n; b++) {
        u32 w[64]; u8 *p = m + (b & 1023) * 64;
        for (int i = 0; i < 16; i++) w[i] = __builtin_bswap32(((u32 *)p)[i]);
        for (int i = 16; i < 64; i++) {
            u32 a = w[i-15], c = w[i-2];
            w[i] = w[i-16] + (R(a,7) ^ R(a,18) ^ (a >> 3)) + w[i-7] + (R(c,17) ^ R(c,19) ^ (c >> 10));
        }
        u32 a=h[0],c=h[1],d=h[2],e=h[3],f=h[4],g=h[5],i=h[6],j=h[7];
        for (int t = 0; t < 64; t++) {
            u32 x = j + (R(f,6) ^ R(f,11) ^ R(f,25)) + ((f & g) ^ (~f & i)) + K[t] + w[t];
            u32 y = (R(a,2) ^ R(a,13) ^ R(a,22)) + ((a & c) ^ (a & d) ^ (c & d));
            j = i; i = g; g = f; f = e + x; e = d; d = c; c = a; a = x + y;
        }
        h[0]+=a;h[1]+=c;h[2]+=d;h[3]+=e;h[4]+=f;h[5]+=g;h[6]+=i;h[7]+=j;
    }
    return ((u64)h[0] << 32) | h[1];
}

u64 g_sort(u64 n, u8 *m) {
    u32 *v = (u32 *)m; u64 c = 16384; u32 s = 1; u64 sum = 0;
    for (u64 r = 0; r < n; r++) {
        for (u64 i = 0; i < c; i++) { s = s * 1664525 + 1013904223; v[i] = s; }
        for (u64 gap = c / 2; gap; gap /= 2)
            for (u64 i = gap; i < c; i++) {
                u32 t = v[i]; u64 j = i;
                while (j >= gap && v[j - gap] > t) { v[j] = v[j - gap]; j -= gap; }
                v[j] = t;
            }
        sum += v[r & 16383];
    }
    return sum;
}

// a small bytecode interpreter, as in virtualized code: one jump through a table per step
static const u8 prog[] = {0,1,17, 1,2,1, 2,3,5, 4,2,3, 5,1,3, 3,2,7, 6,1,2, 1,3,2, 7,0,0};
u64 g_vm(u64 n, u8 *m) {
    u32 r[4] = {0, 1, 2, 3}; u32 pc = 0; u64 left = n;
    for (;;) {
        u8 op = prog[pc], a = prog[pc + 1], b = prog[pc + 2]; pc += 3;
        switch (op) {
        case 0: r[a & 3] += b; break;
        case 1: r[a & 3] ^= r[b & 3]; break;
        case 2: r[a & 3] = (r[a & 3] << b) | (r[a & 3] >> (32 - b)); break;
        case 3: r[a & 3] *= b; break;
        case 4: r[a & 3] -= r[b & 3]; break;
        case 5: r[a & 3] = ~r[b & 3]; break;
        case 6: r[a & 3] &= r[b & 3] | 0x55555555; break;
        case 7: if (--left == 0) return r[1] ^ r[2]; pc = 0; break;
        default: return 0;
        }
    }
}

u64 g_pages(u64 n, u8 *m) {
    u64 x = 88172645463325252ul;
    for (u64 i = 0; i < n; i++) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        *(u64 *)(m + (x & 0x3fffff8)) += i;
        for (int k = 0; k < 200; k++) x += x >> 3 ^ k;
    }
    return x;
}
