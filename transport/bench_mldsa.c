#include <stdio.h>
#include <time.h>
#include <openssl/evp.h>

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

static void bench_alg(const char *alg, int iters) {
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, alg);
    if (!pkey) {
        fprintf(stderr, "keygen failed for %s\n", alg);
        return;
    }

    unsigned char msg[64] = {1};
    unsigned char sig[8192];
    size_t siglen = sizeof(sig);

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    double t0 = now_us();
    for (int i = 0; i < iters; i++) {
        siglen = sizeof(sig);
        EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, pkey, NULL);
        EVP_DigestSign(ctx, sig, &siglen, msg, sizeof(msg));
    }
    double sign_us = (now_us() - t0) / iters;

    t0 = now_us();
    for (int i = 0; i < iters; i++) {
        EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, pkey, NULL);
        EVP_DigestVerify(ctx, sig, siglen, msg, sizeof(msg));
    }
    double verify_us = (now_us() - t0) / iters;

    printf("%s: sig_bytes=%zu sign_us=%.2f verify_us=%.2f\n", alg, siglen, sign_us, verify_us);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
}

int main(void) {
    bench_alg("ML-DSA-44", 1000);
    bench_alg("ML-DSA-65", 1000);
    return 0;
}
