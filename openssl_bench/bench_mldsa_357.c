#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double elapsed_us(struct timespec t0, struct timespec t1) {
    return (double)(t1.tv_sec - t0.tv_sec) * 1e6 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e3;
}

static void bench_key(const char *label, const char *key_path, size_t sign_len, size_t ver_len) {
    FILE *fp = fopen(key_path, "r");
    if (!fp) return;
    EVP_PKEY *pkey = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    fclose(fp);
    if (!pkey) return;

    unsigned char *smsg = (unsigned char *)calloc(1, sign_len);
    unsigned char *vmsg = (unsigned char *)calloc(1, ver_len);
    smsg[0] = 0x42;
    vmsg[0] = 0x43;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t siglen = 0;
    EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey);
    EVP_DigestSign(ctx, NULL, &siglen, smsg, sign_len);
    unsigned char *sig = (unsigned char *)malloc(siglen);

    for (int i = 0; i < 20; i++) {
        size_t l = siglen;
        EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey);
        EVP_DigestSign(ctx, sig, &l, smsg, sign_len);
    }

    struct timespec t0, t1;
    const int iters = 1000;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < iters; i++) {
        size_t l = siglen;
        EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey);
        EVP_DigestSign(ctx, sig, &l, smsg, sign_len);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double sign_us = elapsed_us(t0, t1) / iters;

    size_t vlen = siglen;
    EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey);
    EVP_DigestSign(ctx, sig, &vlen, vmsg, ver_len);

    for (int i = 0; i < 20; i++) {
        EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey);
        EVP_DigestVerify(ctx, sig, vlen, vmsg, ver_len);
    }

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < iters; i++) {
        EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey);
        EVP_DigestVerify(ctx, sig, vlen, vmsg, ver_len);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ver_us = elapsed_us(t0, t1) / iters;

    printf("%s sign_bytes=%zu sign_us=%.2f verify_bytes=%zu verify_us=%.2f sig_bytes=%zu\n",
           label, sign_len, sign_us, ver_len, ver_us, vlen);

    free(sig);
    free(smsg);
    free(vmsg);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
}

int main(int argc, char **argv) {
    if (argc < 3) return 1;
    bench_key("ML-DSA-44", argv[1], 2400, 3850);
    bench_key("ML-DSA-65", argv[2], 2400, 5380);
    return 0;
}
