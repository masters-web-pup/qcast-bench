#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

static volatile int keep_running = 1;
static void on_sig(int s) { (void)s; keep_running = 0; }

static int alpn_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                   const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl; (void)arg;
    static const unsigned char proto[] = { 5, 'q','c','a','s','t' };
    if (SSL_select_next_proto((unsigned char **)out, outlen,
                              proto, sizeof(proto), in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <port> <cert.pem> <key.pem>\n", argv[0]);
        return 1;
    }
    int port = atoi(argv[1]);
    const char *cert_file = argv[2];
    const char *key_file = argv[3];

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx) { ERR_print_errors_fp(stderr); return 1; }

    SSL_CTX_set_alpn_select_cb(ctx, alpn_cb, NULL);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) <= 0) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        return 1;
    }

    SSL *listener = SSL_new_listener(ctx, 0);
    if (!listener || !SSL_set_fd(listener, fd) || !SSL_listen(listener)) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    while (keep_running) {
        SSL *conn = SSL_accept_connection(listener, 0);
        if (!conn) continue;

        char buf[64];
        size_t nread = 0;
        if (SSL_read_ex(conn, buf, sizeof(buf), &nread) > 0) {
            size_t nwritten = 0;
            SSL_write_ex(conn, "OK\n", 3, &nwritten);
            SSL_stream_conclude(conn, 0);
        }
        SSL_shutdown_ex(conn, SSL_SHUTDOWN_FLAG_RAPID, NULL, 0);
        SSL_free(conn);
    }

    SSL_free(listener);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}
