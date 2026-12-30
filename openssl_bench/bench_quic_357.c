#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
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
    SSL_handle_events(ssl);
}

static void wait_poll(SSL *ssl, int fd, int rem_ms) {
    struct timeval tv;
    int is_inf = 0;
    int wait_ms = rem_ms;
    if (SSL_get_event_timeout(ssl, &tv, &is_inf) == 1 && !is_inf) {
        long tv_ms = tv.tv_sec * 1000L + (tv.tv_usec + 999L) / 1000L;
        if (tv_ms < wait_ms) wait_ms = (int)tv_ms;
    }
    if (wait_ms < 1) wait_ms = 1;
    if (wait_ms > 50) wait_ms = 50;
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = 0;
    if (SSL_net_read_desired(ssl)) pfd.events |= POLLIN;
    if (SSL_net_write_desired(ssl)) pfd.events |= POLLOUT;
    if (pfd.events == 0) pfd.events = POLLIN;
    poll(&pfd, 1, wait_ms);
    SSL_handle_events(ssl);
}

static int run_server(const char *bind_ip, int port, const char *cert_path,
                      const char *key_path, int noval, int num_accepts, int need_warmup) {
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx) return 1;
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) <= 0) return 2;
    if (SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) <= 0) return 3;
    if (!SSL_CTX_check_private_key(ctx)) return 4;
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
    if (!listener) return 7;
    BIO *bio = BIO_new_dgram(fd, BIO_CLOSE);
    SSL_set_bio(listener, bio, bio);
    SSL_set_blocking_mode(listener, 1);
    if (!SSL_listen(listener)) return 8;

    printf("READY\n");
    fflush(stdout);

    for (int i = 0; i < num_accepts; i++) {
        SSL *conn = SSL_accept_connection(listener, 0);
        if (!conn) continue;
        SSL_set_blocking_mode(conn, 0);
        if (i == 0 && need_warmup) {
            unsigned char b = 1;
            SSL_write(conn, &b, 1);
            SSL_handle_events(conn);
            struct timespec w0, w1;
            clock_gettime(CLOCK_MONOTONIC, &w0);
            for (;;) {
                unsigned char ack = 0;
                int r = SSL_read(conn, &ack, 1);
                if (r > 0) break;
                int err = SSL_get_error(conn, r);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) break;
                clock_gettime(CLOCK_MONOTONIC, &w1);
                int rem = 3000 - (int)elapsed_ms(w0, w1);
                if (rem <= 0) break;
                wait_poll(conn, fd, rem);
            }
        }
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
    SSL_set_blocking_mode(ssl, 0);
    if (use_sess && g_saved_sess != NULL) {
        SSL_set_session(ssl, g_saved_sess);
    }

    struct timespec t0, t1, now;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int connected = 0;
    for (;;) {
        int rc = SSL_connect(ssl);
        if (rc == 1) {
            clock_gettime(CLOCK_MONOTONIC, &t1);
            connected = 1;
            break;
        }
        int err = SSL_get_error(ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            break;
        }
        clock_gettime(CLOCK_MONOTONIC, &now);
        int rem = 10000 - (int)elapsed_ms(t0, now);
        if (rem <= 0) break;
        wait_poll(ssl, fd, rem);
    }
    if (!connected) {
        SSL_free(ssl);
        return 4;
    }
    *ms_out = elapsed_ms(t0, t1);
    *reused_out = SSL_session_reused(ssl);

    struct timespec d0, d1;
    clock_gettime(CLOCK_MONOTONIC, &d0);
    if (read_ticket) {
        for (;;) {
            unsigned char buf[16];
            int r = SSL_read(ssl, buf, sizeof(buf));
            if (r > 0) {
                unsigned char ack = 1;
                SSL_write(ssl, &ack, 1);
                SSL_handle_events(ssl);
                break;
            }
            int err = SSL_get_error(ssl, r);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) break;
            clock_gettime(CLOCK_MONOTONIC, &d1);
            int rem = 5000 - (int)elapsed_ms(d0, d1);
            if (rem <= 0) break;
            wait_poll(ssl, fd, rem);
        }
    } else {
        for (;;) {
            unsigned char buf[16];
            int r = SSL_read(ssl, buf, sizeof(buf));
            if (r <= 0) {
                int err = SSL_get_error(ssl, r);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) break;
            }
            clock_gettime(CLOCK_MONOTONIC, &d1);
            int rem = 1500 - (int)elapsed_ms(d0, d1);
            if (rem <= 0) break;
            wait_poll(ssl, fd, rem);
        }
    }

    rapid_close(ssl);
    SSL_free(ssl);
    return 0;
}

static int run_client(const char *srv_ip, int port, int trials, int resumed) {
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (!ctx) return 1;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(ctx, new_sess_cb);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, srv_ip, &sa.sin_addr);

    if (resumed) {
        double wms = 0.0;
        long wr = 0;
        if (run_client_one(ctx, &sa, 0, 1, &wms, &wr) != 0) return 2;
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
    if (strcmp(argv[1], "server") == 0 && argc == 9) {
        return run_server(argv[2], atoi(argv[3]), argv[4], argv[5],
                          atoi(argv[6]), atoi(argv[7]), atoi(argv[8]));
    }
    if (strcmp(argv[1], "client") == 0 && argc == 6) {
        return run_client(argv[2], atoi(argv[3]), atoi(argv[4]), atoi(argv[5]));
    }
    return 1;
}
