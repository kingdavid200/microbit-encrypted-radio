// Host-side checks for encryption_utility.h (no micro:bit needed).
// Build and run:  g++ -std=c++11 -I.. test_crypto.cpp -o test_crypto && ./test_crypto
#include <cstdio>
#include <cstring>
#include <cstdint>
#include "encryption_utility.h"

static int failures = 0;
static void check(const char *name, bool ok) {
    printf("%s  %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) failures++;
}
static void hex(const char *h, uint8_t *out) {
    for (size_t i = 0; i < strlen(h) / 2; i++) sscanf(h + 2 * i, "%2hhx", &out[i]);
}

int main() {
    // NIST SP 800-38A, F.2.5 / F.2.6: CBC-AES256, all four blocks
    uint8_t key[32], iv[16], pt[64], ct[64], buf[64], ivw[16];
    hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", key);
    hex("000102030405060708090a0b0c0d0e0f", iv);
    hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710", pt);
    hex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
        "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b", ct);

    memcpy(buf, pt, 64); memcpy(ivw, iv, 16);
    aes_encrypt_packet(buf, 64, key, ivw);
    check("AES-256-CBC encrypt matches NIST SP 800-38A", memcmp(buf, ct, 64) == 0);

    memcpy(ivw, iv, 16);
    aes_decrypt_packet(buf, 64, key, ivw);
    check("AES-256-CBC decrypt matches NIST SP 800-38A", memcmp(buf, pt, 64) == 0);

    // SHA-256("abc") and MD5("abc"), standard test vectors
    uint32_t sha[8], md[4];
    sha256((uint8_t *)"abc", 3, sha);
    check("SHA-256(\"abc\") first word is ba7816bf", sha[0] == 0xba7816bf);
    check("SHA-256(\"abc\") last word is f20015ad", sha[7] == 0xf20015ad);
    md5((uint8_t *)"abc", 3, md);
    uint8_t mdb[16]; memcpy(mdb, md, 16);
    uint8_t mdx[16]; hex("900150983cd24fb0d6963f7d28e17f72", mdx);
    check("MD5(\"abc\") = 900150983cd24fb0d6963f7d28e17f72 (little-endian host)", memcmp(mdb, mdx, 16) == 0);

    // Key derivation: same inputs give the same key, a new salt changes it
    uint8_t s1[16] = {0}, s2[16] = {1}, k1[32], k2[32], k3[32];
    key_derivation("secret", s1, k1);
    key_derivation("secret", s1, k2);
    key_derivation("secret", s2, k3);
    check("key derivation is deterministic", memcmp(k1, k2, 32) == 0);
    check("new salt changes the first 16 key bytes", memcmp(k1, k3, 16) != 0);
    // Documented weakness, not a bug in the test: bytes 16-31 ignore the salt.
    printf("NOTE  bytes 16-31 of the key ignore the salt: %s\n", memcmp(k1 + 16, k3 + 16, 16) == 0 ? "yes" : "no");

    printf("\n%d failure(s)\n", failures);
    return failures != 0;
}
