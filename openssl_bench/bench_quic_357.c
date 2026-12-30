#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static SSL_SESSION *g_saved_sess = NULL;

static const unsigned char kAlpnWire[] = { 5, 'q', 'c', 'a', 's', 't' };

static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    if (SSL_select_next_proto((unsigned char **)out, outlen,
                              kAlpnWire, sizeof(kAlpnWire), in, inlen) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    return SSL_TLSEXT_ERR_OK;
}

static int new_sess_cb(SSL *ssl, SSL_SESSION *sess) {
    (void)ssl;
    if (g_saved_sess != NULL) {
        SSL_SESSION_free(g_saved_sess);
    }
    g_saved_sess = sess;
    return 1;
}

static double elapsed_ms(struct timespec t0, struct timespec t1) {
    return (double)(t1.tv_sec - t0.tv_sec) * 1000.0 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
}

static void rapid_close(SSL *ssl) {
    SSL_SHUTDOWN_EX_ARGS sargs;
    memset(&sargs, 0, sizeof(sargs));
    SSL_shutdown_ex(ssl, SSL_SHUTDOWN_FLAG_RAPID | SSL_SHUTDOWN_FLAG_NO_BLOCK, &sargs, sizeof(sargs));
}

static int run_server(const char *bind_ip, int port, const char *cert_path,
                      const char *key_path, int noval, int need_warmup) {
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) <= 0 ||
        !SSL_CTX_check_private_key(ctx)) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 2;
    }
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
    SSL_CTX_set_session_id_context(ctx, (const unsigned char *)"qcast", 5);
    SSL_CTX_set_num_tickets(ctx, 2);

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 5;
    int reuse = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, bind_ip, &sa.sin_addr);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) return 6;

    uint64_t flags = 0;
#ifdef SSL_LISTENER_FLAG_NO_VALIDATE
    if (noval) flags |= SSL_LISTENER_FLAG_NO_VALIDATE;
#else
    (void)noval;
#endif
    SSL *listener = SSL_new_listener(ctx, flags);
    if (!listener) {
        ERR_print_errors_fp(stderr);
        return 7;
    }
    BIO *bio = BIO_new_dgram(fd, BIO_CLOSE);
    SSL_set_bio(listener, bio, bio);
    SSL_set_blocking_mode(listener, 1);
    if (!SSL_listen(listener)) {
        ERR_print_errors_fp(stderr);
        return 8;
    }

    printf("READY\n");
    fflush(stdout);

    int accepted = 0;
    for (;;) {
        SSL *conn = SSL_accept_connection(listener, 0);
        if (!conn) {
            ERR_print_errors_fp(stderr);
            continue;
        }
        SSL_set_blocking_mode(conn, 1);
        if (need_warmup && accepted < 3) {
            unsigned char b = 0x5A;
            SSL_write(conn, &b, 1);
        }
        unsigned char ack = 0;
        SSL_read(conn, &ack, 1);
        accepted++;
        rapid_close(conn);
        SSL_free(conn);
    }

    SSL_free(listener);
    SSL_CTX_free(ctx);
    return 0;
}

static int run_client_one(SSL_CTX *ctx, const struct sockaddr_in *sa, int use_sess,
                          int read_ticket, double *ms_out, long *reused_out) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 1;
    if (connect(fd, (const struct sockaddr *)sa, sizeof(*sa)) < 0) {
        close(fd);
        return 2;
    }
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        close(fd);
        return 3;
    }
    BIO *bio = BIO_new_dgram(fd, BIO_CLOSE);
    SSL_set_bio(ssl, bio, bio);
    BIO_ADDR *peer = BIO_ADDR_new();
    BIO_ADDR_rawmake(peer, AF_INET, &sa->sin_addr, sizeof(sa->sin_addr), sa->sin_port);
    SSL_set1_initial_peer_addr(ssl, peer);
    BIO_ADDR_free(peer);

    SSL_set_tlsext_host_name(ssl, "localhost");
    SSL_set_alpn_protos(ssl, kAlpnWire, sizeof(kAlpnWire));
    SSL_set_blocking_mode(ssl, 1);
    if (use_sess && g_saved_sess != NULL) {
        SSL_SESSION *dup = SSL_SESSION_dup(g_saved_sess);
        if (dup != NULL) {
            SSL_set_session(ssl, dup);
            SSL_SESSION_free(dup);
        } else {
            SSL_set_session(ssl, g_saved_sess);
        }
    }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int rc = SSL_connect(ssl);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (rc != 1) {
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        return 4;
    }
    *ms_out = elapsed_ms(t0, t1);
    *reused_out = SSL_session_reused(ssl);

    if (read_ticket) {
        unsigned char buf[16];
        SSL_read(ssl, buf, 1);
        for (int k = 0; k < 200 && g_saved_sess == NULL; k++) {
            SSL_handle_events(ssl);
            usleep(10000);
        }
    }
    unsigned char ack = 0xA5;
    SSL_write(ssl, &ack, 1);

    rapid_close(ssl);
    SSL_free(ssl);
    return 0;
}

static int run_client(const char *srv_ip, int port, const char *cert_path, int trials, int resumed) {
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    if (SSL_CTX_load_verify_locations(ctx, cert_path, NULL) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_sess_set_new_cb(ctx, new_sess_cb);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, srv_ip, &sa.sin_addr);

    if (resumed) {
        for (int w = 0; w < 3 && g_saved_sess == NULL; w++) {
            double wms = 0.0;
            long wr = 0;
            run_client_one(ctx, &sa, 0, 1, &wms, &wr);
        }
        if (g_saved_sess == NULL) {
            fprintf(stderr, "warmup did not capture session ticket\n");
            SSL_CTX_free(ctx);
            return 3;
        }
        if (!SSL_SESSION_is_resumable(g_saved_sess) || !SSL_SESSION_has_ticket(g_saved_sess)) {
            fprintf(stderr, "captured session not resumable (resumable=%d ticket=%d)\n",
                    SSL_SESSION_is_resumable(g_saved_sess), SSL_SESSION_has_ticket(g_saved_sess));
        }
    }

    for (int i = 0; i < trials; i++) {
        double ms = 0.0;
        long reused = 0;
        if (run_client_one(ctx, &sa, resumed, 0, &ms, &reused) == 0) {
            printf("TRIAL,%d,%.3f,%ld\n", i, ms, reused);
            fflush(stdout);
        }
    }

    if (g_saved_sess != NULL) {
        SSL_SESSION_free(g_saved_sess);
        g_saved_sess = NULL;
    }
    SSL_CTX_free(ctx);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    if (strcmp(argv[1], "server") == 0 && argc == 8) {
        return run_server(argv[2], atoi(argv[3]), argv[4], argv[5],
                          atoi(argv[6]), atoi(argv[7]));
    }
    if (strcmp(argv[1], "client") == 0 && argc == 7) {
        return run_client(argv[2], atoi(argv[3]), argv[4], atoi(argv[5]), atoi(argv[6]));
    }
    return 1;
}
