#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

static const unsigned char alpn_proto[] = { 5, 'q', 'c', 'a', 's', 't' };

static int alpn_select_cb(SSL *ssl, const unsigned char **out,
                          unsigned char *outlen, const unsigned char *in,
                          unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    if (SSL_select_next_proto((unsigned char **)out, outlen,
                              alpn_proto, sizeof(alpn_proto),
                              in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <port> <cert.pem> <key.pem> [no_validate 0|1]\n", argv[0]);
        return 1;
    }
    int port = atoi(argv[1]);
    const char *cert_file = argv[2];
    const char *key_file = argv[3];
    uint64_t lflags = 0;
    if (argc >= 5 && atoi(argv[4]) == 1) {
        lflags = SSL_LISTENER_FLAG_NO_VALIDATE;
    }

    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) <= 0) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }

    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, NULL);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");

    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
        perror("socket");
        SSL_CTX_free(ctx);
        return 1;
    }

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    SSL *listener = SSL_new_listener(ctx, lflags);
    if (!listener) {
        ERR_print_errors_fp(stderr);
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    if (!SSL_set_fd(listener, fd) || !SSL_listen(listener)) {
        ERR_print_errors_fp(stderr);
        SSL_free(listener);
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    for (;;) {
        SSL *conn = SSL_accept_connection(listener, 0);
        if (!conn) {
            continue;
        }

        char buf[16];
        size_t nr = 0, nw = 0;
        if (SSL_read_ex(conn, buf, sizeof(buf), &nr) && nr > 0) {
            SSL_write_ex(conn, "O", 1, &nw);
        }

        SSL_shutdown_ex(conn, SSL_SHUTDOWN_FLAG_RAPID, NULL, 0);
        SSL_free(conn);
    }

    SSL_free(listener);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}
