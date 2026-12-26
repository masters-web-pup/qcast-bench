#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}

static int cmp_dbl(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "Usage: %s <ip> <port> <trials> <resume 0|1>\n", argv[0]);
        return 1;
    }
    const char *ip = argv[1];
    int port = atoi(argv[2]);
    int trials = atoi(argv[3]);
    int use_resume = atoi(argv[4]);

    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (!ctx) { ERR_print_errors_fp(stderr); return 1; }

    static const unsigned char alpn[] = { 5, 'q','c','a','s','t' };
    SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn));
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &addr.sin_addr);

    SSL_SESSION *saved_sess = NULL;
    double *samples = calloc((size_t)trials, sizeof(double));
    int ok = 0;

    // Warm-up once to obtain session ticket / NEW_TOKEN if resuming
    int start_i = use_resume ? -1 : 0;

    for (int i = start_i; i < trials; i++) {
        int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            close(fd);
            continue;
        }

        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, "qcast");
        if (use_resume && saved_sess) {
            SSL_set_session(ssl, saved_sess);
        }

        double t0 = now_ms();
        int ret = SSL_connect(ssl);
        double elapsed = now_ms() - t0;

        if (ret == 1) {
            // Trigger 1-byte exchange so server sends NewSessionTicket on warm-up
            if (i < 0) {
                size_t nw = 0, nr = 0;
                char buf[16];
                SSL_write_ex(ssl, "H", 1, &nw);
                SSL_read_ex(ssl, buf, sizeof(buf), &nr);
                saved_sess = SSL_get1_session(ssl);
            } else {
                samples[ok++] = elapsed;
            }
        }

        SSL_shutdown_ex(ssl, SSL_SHUTDOWN_FLAG_RAPID, NULL, 0);
        SSL_free(ssl);
        close(fd);
    }

    if (ok == 0) {
        fprintf(stderr, "0 successful handshakes\n");
        return 1;
    }

    qsort(samples, (size_t)ok, sizeof(double), cmp_dbl);
    double sum = 0.0;
    for (int i = 0; i < ok; i++) sum += samples[i];
    double p50 = samples[ok / 2];
    double p95 = samples[(int)(ok * 0.95) < ok ? (int)(ok * 0.95) : ok - 1];
    printf("ok=%d p50=%.2f mean=%.2f p95=%.2f\n", ok, p50, sum / ok, p95);

    if (saved_sess) SSL_SESSION_free(saved_sess);
    free(samples);
    SSL_CTX_free(ctx);
    return 0;
}
