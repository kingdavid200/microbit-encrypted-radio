/*
The MIT License (MIT)

Copyright (c) 2025 Chukwuebuka David Harris, Jacob Eaton, and Hemal Karmakar

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

*/


#ifndef ENCRYPTION_UTILITY_H
#define ENCRYPTION_UTILITY_H

#include <stdint.h>
#include <string.h>
#include <stdlib.h> 



/*AES TABLE (JACOB'S SECTION)
 * AES IMPLEMENTATION REFERENCE
 * The following AES-256 CBC implementation is derived from the tiny-AES-c library.
 * Source: https://github.com/kokke/tiny-AES-c
 * Author: kokke
 * License: Public Domain / Unlicense (as per the repository)
 * This section includes KeyExpansion, Cipher/InvCipher, and CBC buffering logic.
 */

#define AES256 1
#define CBC 1
#define AES_BLOCKLEN 16  
#define AES_KEYLEN 32    
#define Nr 14            
#define Nk 8             

typedef struct {
  uint8_t RoundKey[240]; //LEAVES EXTRA 16
  uint8_t Iv[AES_BLOCKLEN]; 
} AES_ctx;

#define RIGHTROTATE(x, c) (((x) >> (c)) | ((x) << (32 - (c))))
#define LEFTROTATE(x, c) (((x) << (c)) | ((x) >> (32 - (c))))



static const uint8_t sbox[256] = {
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16 
};

static const uint8_t rsbox[256] = {
  0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
  0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
  0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
  0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
  0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
  0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
  0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
  0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
  0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
  0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
  0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
  0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
  0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
  0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
  0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
  0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

static const uint8_t Rcon[11] = { 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 };

//IMPLEMENTATION

static inline uint8_t Multiply(uint8_t x, uint8_t y) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (y & 1) p ^= x;
        uint8_t hi_bit_set = (x & 0x80);
        x <<= 1;
        if (hi_bit_set) x ^= 0x1b; /* x^8 + x^4 + x^3 + x + 1 */
        y >>= 1;
    }
    return p;
}

static inline void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key) {
  unsigned i, j, k;
  uint8_t tempa[4]; 
  for (i = 0; i < Nk; ++i) {
    RoundKey[(i * 4) + 0] = Key[(i * 4) + 0];
    RoundKey[(i * 4) + 1] = Key[(i * 4) + 1];
    RoundKey[(i * 4) + 2] = Key[(i * 4) + 2];
    RoundKey[(i * 4) + 3] = Key[(i * 4) + 3];
  }
  for (i = Nk; i < 4 * (Nr + 1); ++i) {
    {
      k = (i - 1) * 4;
      tempa[0]=RoundKey[k + 0]; tempa[1]=RoundKey[k + 1]; tempa[2]=RoundKey[k + 2]; tempa[3]=RoundKey[k + 3];
    }
    if (i % Nk == 0) {
      {
        const uint8_t u8tmp = tempa[0];
        tempa[0] = tempa[1]; tempa[1] = tempa[2]; tempa[2] = tempa[3]; tempa[3] = u8tmp;
      }
      {
        tempa[0] = sbox[tempa[0]]; tempa[1] = sbox[tempa[1]]; tempa[2] = sbox[tempa[2]]; tempa[3] = sbox[tempa[3]];
      }
      tempa[0] = tempa[0] ^ Rcon[i/Nk];
    }
    if (i % Nk == 4) {
      {
        tempa[0] = sbox[tempa[0]]; tempa[1] = sbox[tempa[1]]; tempa[2] = sbox[tempa[2]]; tempa[3] = sbox[tempa[3]];
      }
    }
    j = i * 4; k=(i - Nk) * 4;
    RoundKey[j + 0] = RoundKey[k + 0] ^ tempa[0];
    RoundKey[j + 1] = RoundKey[k + 1] ^ tempa[1];
    RoundKey[j + 2] = RoundKey[k + 2] ^ tempa[2];
    RoundKey[j + 3] = RoundKey[k + 3] ^ tempa[3];
  }
}

static inline void AddRoundKey(uint8_t round, uint8_t* state, const uint8_t* RoundKey) {
  uint8_t i,j;
  for (i = 0; i < 4; ++i) {
    for (j = 0; j < 4; ++j) {
      state[i * 4 + j] ^= RoundKey[(round * 4 * 4) + (i * 4) + j];
    }
  }
}

static inline void SubBytes(uint8_t* state) {
  uint8_t i, j;
  for (i = 0; i < 4; ++i) {
    for (j = 0; j < 4; ++j) {
      state[j + (i * 4)] = sbox[state[j + (i * 4)]];
    }
  }
}

// AES state is column-major: byte (row r, column c) lives at state[c * 4 + r].
// Row r is rotated left by r positions across the four columns.
static inline void ShiftRows(uint8_t* state) {
  uint8_t temp;
  // row 1: rotate left by 1
  temp = state[1]; state[1] = state[5]; state[5] = state[9]; state[9] = state[13]; state[13] = temp;
  // row 2: rotate left by 2
  temp = state[2]; state[2] = state[10]; state[10] = temp;
  temp = state[6]; state[6] = state[14]; state[14] = temp;
  // row 3: rotate left by 3 (same as right by 1)
  temp = state[3]; state[3] = state[15]; state[15] = state[11]; state[11] = state[7]; state[7] = temp;
}

static inline uint8_t xtime(uint8_t x) { return ((x<<1) ^ (((x>>7) & 1) * 0x1b)); }

static inline void MixColumns(uint8_t* state) {
  uint8_t i;
  uint8_t Tmp, Tm, t;
  for (i = 0; i < 4; ++i) {
    t = state[i * 4 + 0];
    Tmp = state[i * 4 + 0] ^ state[i * 4 + 1] ^ state[i * 4 + 2] ^ state[i * 4 + 3];
    Tm = state[i * 4 + 0] ^ state[i * 4 + 1] ; Tm = xtime(Tm);  state[i * 4 + 0] ^= Tm ^ Tmp ;
    Tm = state[i * 4 + 1] ^ state[i * 4 + 2] ; Tm = xtime(Tm);  state[i * 4 + 1] ^= Tm ^ Tmp ;
    Tm = state[i * 4 + 2] ^ state[i * 4 + 3] ; Tm = xtime(Tm);  state[i * 4 + 2] ^= Tm ^ Tmp ;
    Tm = state[i * 4 + 3] ^ t ;              Tm = xtime(Tm);  state[i * 4 + 3] ^= Tm ^ Tmp ;
  }
}

static inline void InvSubBytes(uint8_t* state) {
  uint8_t i, j;
  for (i = 0; i < 4; ++i) {
    for (j = 0; j < 4; ++j) {
      state[j + (i * 4)] = rsbox[state[j + (i * 4)]];
    }
  }
}

static inline void InvShiftRows(uint8_t* state) {
  uint8_t temp;
  // row 1: rotate right by 1
  temp = state[13]; state[13] = state[9]; state[9] = state[5]; state[5] = state[1]; state[1] = temp;
  // row 2: rotate right by 2
  temp = state[2]; state[2] = state[10]; state[10] = temp;
  temp = state[6]; state[6] = state[14]; state[14] = temp;
  // row 3: rotate right by 3 (same as left by 1)
  temp = state[3]; state[3] = state[7]; state[7] = state[11]; state[11] = state[15]; state[15] = temp;
}


static inline void InvMixColumns(uint8_t* state) {
  uint8_t i;
  uint8_t a, b, c, d;
  for (i = 0; i < 4; ++i) { 
    a = state[i * 4 + 0];
    b = state[i * 4 + 1];
    c = state[i * 4 + 2];
    d = state[i * 4 + 3];

    state[i * 4 + 0] = Multiply(a, 0x0e) ^ Multiply(b, 0x0b) ^ Multiply(c, 0x0d) ^ Multiply(d, 0x09);
    state[i * 4 + 1] = Multiply(a, 0x09) ^ Multiply(b, 0x0e) ^ Multiply(c, 0x0b) ^ Multiply(d, 0x0d);
    state[i * 4 + 2] = Multiply(a, 0x0d) ^ Multiply(b, 0x09) ^ Multiply(c, 0x0e) ^ Multiply(d, 0x0b);
    state[i * 4 + 3] = Multiply(a, 0x0b) ^ Multiply(b, 0x0d) ^ Multiply(c, 0x09) ^ Multiply(d, 0x0e);
  }
}

static inline void Cipher(uint8_t* state, const uint8_t* RoundKey) {
  uint8_t round = 0;
  AddRoundKey(0, state, RoundKey);
  for (round = 1; round < Nr; ++round) {
    SubBytes(state); ShiftRows(state); MixColumns(state); AddRoundKey(round, state, RoundKey);
  }
  SubBytes(state); ShiftRows(state); AddRoundKey(Nr, state, RoundKey);
}

static inline void InvCipher(uint8_t* state, const uint8_t* RoundKey) {
  uint8_t round = 0;
  AddRoundKey(Nr, state, RoundKey);
  for (round = Nr - 1; round > 0; --round) {
    InvShiftRows(state); InvSubBytes(state); AddRoundKey(round, state, RoundKey); InvMixColumns(state);
  }
  InvShiftRows(state); InvSubBytes(state); AddRoundKey(0, state, RoundKey);
}

static inline void XorWithIv(uint8_t* buf, const uint8_t* Iv) {
  uint8_t i;
  for (i = 0; i < AES_BLOCKLEN; ++i) buf[i] ^= Iv[i];
}

inline void AES_CBC_encrypt_buffer(AES_ctx* ctx, uint8_t* buf, size_t length) {
  size_t i;
  uint8_t* Iv = ctx->Iv;
  for (i = 0; i < length; i += AES_BLOCKLEN) {
    XorWithIv(buf, Iv);
    Cipher(buf, ctx->RoundKey);
    Iv = buf;
    buf += AES_BLOCKLEN;
  }
  memcpy(ctx->Iv, Iv, AES_BLOCKLEN);
}

inline void AES_CBC_decrypt_buffer(AES_ctx* ctx, uint8_t* buf, size_t length) {
  size_t i;
  uint8_t temp[AES_BLOCKLEN];
  uint8_t* Iv = ctx->Iv;
  for (i = 0; i < length; i += AES_BLOCKLEN) {
    memcpy(temp, buf, AES_BLOCKLEN);
    InvCipher(buf, ctx->RoundKey);
    XorWithIv(buf, Iv);
    memcpy(Iv, temp, AES_BLOCKLEN);
    buf += AES_BLOCKLEN;
  }
}

inline void AES_init_ctx_iv(AES_ctx* ctx, const uint8_t* key, const uint8_t* iv) {
  KeyExpansion(ctx->RoundKey, key); 
  memcpy (ctx->Iv, iv, AES_BLOCKLEN); 
}
// End of JACOB'S SECTION

// SHA-256 and MD5 IMPLEMENTATION Key Generation (DAVID'S SECTION)

static const uint32_t k_sha[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

inline void sha256(uint8_t *message, size_t message_length, uint32_t *hash_out = NULL) {
    // Local state variables
    uint32_t h0_sha = 0x6a09e667, h1_sha = 0xbb67ae85, h2_sha = 0x3c6ef372, h3_sha = 0xa54ff53a;
    uint32_t h4_sha = 0x510e527f, h5_sha = 0x9b05688c, h6_sha = 0x1f83d9ab, h7_sha = 0x5be0cd19;

    int new_length;
    for(new_length = message_length * 8 + 1; new_length % 512 != 448; new_length++);
    new_length /= 8;
    uint8_t *padded_message = (uint8_t*)calloc(new_length + 64, 1);
    memcpy(padded_message, message, message_length);
    padded_message[message_length] = 0x80;
    uint64_t bits_length = 8 * message_length;
    for(int i = 0; i < 8; i++) padded_message[new_length + i] = (bits_length >> (56 - i * 8)) & 0xFF;

    for(int offset = 0; offset < new_length; offset += 64) {
        uint32_t w[64];
        for(int i = 0; i < 16; i++) {
            w[i] = (padded_message[offset + i*4] << 24) | (padded_message[offset + i*4 + 1] << 16) | (padded_message[offset + i*4 + 2] << 8) | (padded_message[offset + i*4 + 3]);
        }
        for(int i = 16; i < 64; i++) {
            uint32_t s0 = RIGHTROTATE(w[i-15], 7) ^ RIGHTROTATE(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = RIGHTROTATE(w[i-2], 17) ^ RIGHTROTATE(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a = h0_sha, b = h1_sha, c = h2_sha, d = h3_sha, e = h4_sha, f = h5_sha, g = h6_sha, h = h7_sha;
        for(int i = 0; i < 64; i++) {
            uint32_t S1 = RIGHTROTATE(e, 6) ^ RIGHTROTATE(e, 11) ^ RIGHTROTATE(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + S1 + ch + k_sha[i] + w[i];
            uint32_t S0 = RIGHTROTATE(a, 2) ^ RIGHTROTATE(a, 13) ^ RIGHTROTATE(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            h = g; g = f; f = e; e = d + temp1; d = c; c = b; b = a; a = temp1 + temp2;
        }
        h0_sha += a; h1_sha += b; h2_sha += c; h3_sha += d; h4_sha += e; h5_sha += f; h6_sha += g; h7_sha += h;
    }
    free(padded_message);
    
    if(hash_out) {
        hash_out[0] = h0_sha; hash_out[1] = h1_sha; hash_out[2] = h2_sha; hash_out[3] = h3_sha;
        hash_out[4] = h4_sha; hash_out[5] = h5_sha; hash_out[6] = h6_sha; hash_out[7] = h7_sha;
    }
}

inline void md5(uint8_t *initial_msg, size_t initial_len, uint32_t *hash_out = NULL) {
    uint32_t h0_md5 = 0x67452301, h1_md5 = 0xefcdab89, h2_md5 = 0x98badcfe, h3_md5 = 0x10325476;

    int offset; int new_length; uint8_t *msg = NULL;
    uint32_t r[] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 
                    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
    uint32_t k[] = {0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 
        0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 
        0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97, 
        0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391}; 
    
    for(new_length = initial_len*8 + 1; new_length%512!=448; new_length++);
    new_length /= 8;
    msg = (uint8_t*)calloc(new_length + 64, 1);
    memcpy(msg, initial_msg, initial_len);
    msg[initial_len] = 0x80;
    uint32_t bits_length = 8*initial_len;
    memcpy(msg + new_length, &bits_length, 4);

    for(offset=0; offset<new_length; offset += (512/8)) {
        uint32_t *w = (uint32_t *) (msg + offset);
        uint32_t a = h0_md5, b = h1_md5, c = h2_md5, d = h3_md5, i;
        for(i = 0; i<64; i++) {
            uint32_t f, g;
            if (i < 16) { f = (b & c) | ((~b) & d); g = i; } 
            else if (i < 32) { f = (d & b) | ((~d) & c); g = (5*i + 1) % 16; } 
            else if (i < 48) { f = b ^ c ^ d; g = (3*i + 5) % 16; } 
            else { f = c ^ (b | (~d)); g = (7*i) % 16; }
            uint32_t temp = d; d = c; c = b; b = b + LEFTROTATE((a + f + k[i] + w[g]), r[i]); a = temp;
        }
        h0_md5 += a; h1_md5 += b; h2_md5 += c; h3_md5 += d;
    }
    free(msg);

    if(hash_out) {
        hash_out[0] = h0_md5; hash_out[1] = h1_md5; hash_out[2] = h2_md5; hash_out[3] = h3_md5;
    }
}


 // Derives a 32-byte key using SHA-256 (for the secret) and MD5 (for the salt).
 
inline void key_derivation(const char *secret, const uint8_t *salt, uint8_t *dpk) {
    uint32_t sha_result[8];
    uint32_t md5_result[4];

    sha256((uint8_t*)secret, strlen(secret), sha_result);
    md5((uint8_t*)salt, 16, md5_result); 

    uint32_t k1[4] = {sha_result[0], sha_result[1], sha_result[2], sha_result[3]}; // Low 16 bytes
    uint32_t kr[4] = {sha_result[4], sha_result[5], sha_result[6], sha_result[7]}; // High 16 bytes
    
    uint32_t k2[4] = {md5_result[0], md5_result[1], md5_result[2], md5_result[3]};

    uint32_t k3[4];
    k3[0] = k1[0] ^ k2[0]; k3[1] = k1[1] ^ k2[1]; k3[2] = k1[2] ^ k2[2]; k3[3] = k1[3] ^ k2[3];

    // Key Composition (256 bits total)
    memcpy(dpk, k3, 16);      // XOR result
    memcpy(dpk + 16, kr, 16); // DPK = High 256 bits of SHA-256
}

// Generic salt generation (using raw bytes from Micro:bit RNG)
inline void generate_salt(uint8_t *salt, int length) {
    for(int i = 0; i < length; i++) {
        salt[i] = (uint8_t)(rand() % 256); 
    }
}

// Public Encrypt Wrapper (Used by Sender)
inline void aes_encrypt_packet(uint8_t *buffer, size_t len, uint8_t *dpk, uint8_t *iv_buffer) {
    AES_ctx ctx;
    AES_init_ctx_iv(&ctx, dpk, iv_buffer); 
    AES_CBC_encrypt_buffer(&ctx, buffer, len);
}

// Public Decrypt Wrapper (Used by Receiver)
inline void aes_decrypt_packet(uint8_t *buffer, size_t len, uint8_t *dpk, uint8_t *iv_buffer) {
    AES_ctx ctx;
    AES_init_ctx_iv(&ctx, dpk, iv_buffer); 
    AES_CBC_decrypt_buffer(&ctx, buffer, len);
}

#endif // ENCRYPTION_UTILITY_H
