#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <poll.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/bio.h>

#define MAX_ACTIVE_CONNS 64
#define HANDSHAKE_TIMEOUT_MS 15000.0
#define WARMUP_TICKET_TIMEOUT_MS 2000.0
#define SERVER_DRAIN_TIMEOUT_MS 1500.0

static volatile sig_atomic_t stop_srv = 0;

static void on_sig(int sig) {
    (void)sig;
    stop_srv = 1;
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec / 1e6;
}

static int alpn_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                   const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    static const unsigned char proto[] = {2, 'h', '3'};
    if (SSL_select_next_proto((unsigned char **)out, outlen, proto, sizeof(proto), in, inlen) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    return SSL_TLSEXT_ERR_OK;
}

typedef struct {
    SSL *ssl;
    double accepted_ms;
    int wrote;
} active_conn_t;

static void close_slot(active_conn_t *slots, int *count, int idx) {
    SSL_shutdown(slots[idx].ssl);
    SSL_handle_events(slots[idx].ssl);
    SSL_free(slots[idx].ssl);
    slots[idx] = slots[*count - 1];
    (*count)--;
}

static int run_server(const char *ip, int port, const char *cert, const char *key,
                      int no_validate, int enable_tickets, int use_rpk) {
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    signal(SIGPIPE, SIG_IGN);

    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }
    if (use_rpk) {
        unsigned char rpk_types[] = { TLSEXT_cert_type_rpk };
        if (SSL_CTX_set1_server_cert_type(ctx, rpk_types, sizeof(rpk_types)) != 1) {
            ERR_print_errors_fp(stderr);
            SSL_CTX_free(ctx);
            return 1;
        }
    }
    SSL_CTX_set_alpn_select_cb(ctx, alpn_cb, NULL);
    if (SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") != 1) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }
    static const unsigned char sid_ctx[] = "qcast-35x";
    SSL_CTX_set_session_id_context(ctx, sid_ctx, (unsigned int)(sizeof(sid_ctx) - 1));
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
    SSL_CTX_set_num_tickets(ctx, enable_tickets ? 2 : 0);

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("server socket");
        SSL_CTX_free(ctx);
        return 1;
    }
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
        fprintf(stderr, "invalid server ip: %s\n", ip);
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        perror("server bind");
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }
    if (!BIO_socket_nbio(fd, 1)) {
        perror("server BIO_socket_nbio");
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    uint64_t lflags = no_validate ? SSL_LISTENER_FLAG_NO_VALIDATE : 0;
    SSL *listener = SSL_new_listener(ctx, lflags);
    if (!listener) {
        ERR_print_errors_fp(stderr);
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }
    BIO *bio = BIO_new_dgram(fd, BIO_NOCLOSE);
    SSL_set_bio(listener, bio, bio);
    SSL_set_blocking_mode(listener, 0);
    if (SSL_listen(listener) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_free(listener);
        close(fd);
        SSL_CTX_free(ctx);
        return 1;
    }

    printf("READY\n");
    fflush(stdout);

    active_conn_t active[MAX_ACTIVE_CONNS];
    int n_active = 0;

    uint64_t aflags = 0;
#ifdef SSL_ACCEPT_CONNECTION_NO_BLOCK
    aflags = SSL_ACCEPT_CONNECTION_NO_BLOCK;
#endif

    while (!stop_srv) {
        SSL_handle_events(listener);

        while (n_active < MAX_ACTIVE_CONNS) {
            SSL *c = SSL_accept_connection(listener, aflags);
            if (!c) break;
            SSL_set_blocking_mode(c, 0);
            active[n_active].ssl = c;
            active[n_active].accepted_ms = now_ms();
            active[n_active].wrote = 0;
            n_active++;
        }

        double now = now_ms();
        for (int i = 0; i < n_active; ) {
            SSL *c = active[i].ssl;
            SSL_handle_events(c);

            if (!active[i].wrote) {
                size_t written = 0;
                if (SSL_write_ex(c, "K", 1, &written) == 1 && written == 1) {
                    active[i].wrote = 1;
                    SSL_handle_events(c);
                }
            }

            unsigned char rbuf[16];
            size_t rlen = 0;
            int rrc = SSL_read_ex(c, rbuf, sizeof(rbuf), &rlen);
            if (rrc == 1 && rlen > 0) {
                close_slot(active, &n_active, i);
                continue;
            }
            int err = SSL_get_error(c, rrc);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                close_slot(active, &n_active, i);
                continue;
            }
            if (now - active[i].accepted_ms > SERVER_DRAIN_TIMEOUT_MS) {
                close_slot(active, &n_active, i);
                continue;
            }
            i++;
        }

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        poll(&pfd, 1, 2);
    }

    while (n_active > 0) {
        close_slot(active, &n_active, 0);
    }
    SSL_free(listener);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
}

static unsigned char *saved_sess_der = NULL;
static int saved_sess_len = 0;

static int new_sess_cb(SSL *ssl, SSL_SESSION *sess) {
    (void)ssl;
    if (saved_sess_der != NULL) return 0;
    if (!SSL_SESSION_is_resumable(sess) || !SSL_SESSION_has_ticket(sess)) return 0;
    int len = i2d_SSL_SESSION(sess, NULL);
    if (len <= 0) return 0;
    unsigned char *buf = malloc((size_t)len);
    if (!buf) return 0;
    unsigned char *p = buf;
    if (i2d_SSL_SESSION(sess, &p) != len) {
        free(buf);
        return 0;
    }
    saved_sess_der = buf;
    saved_sess_len = len;
    return 0;
}

static int apply_saved_session(SSL *ssl) {
    if (!saved_sess_der || saved_sess_len <= 0) {
        fprintf(stderr, "apply_saved_session: no saved session\n");
        return 0;
    }
    const unsigned char *p = saved_sess_der;
    SSL_SESSION *s = d2i_SSL_SESSION(NULL, &p, saved_sess_len);
    if (!s) {
        fprintf(stderr, "apply_saved_session: d2i_SSL_SESSION failed\n");
        ERR_print_errors_fp(stderr);
        return 0;
    }
    int ok = SSL_SESSION_is_resumable(s) && SSL_SESSION_has_ticket(s) && SSL_set_session(ssl, s) == 1;
    if (!ok) {
        fprintf(stderr, "apply_saved_session: resumable=%d ticket=%d\n",
                SSL_SESSION_is_resumable(s), SSL_SESSION_has_ticket(s));
        ERR_print_errors_fp(stderr);
    }
    SSL_SESSION_free(s);
    return ok;
}

static double dial_once(SSL_CTX *ctx, const char *ip, int port,
                        int use_resume, int is_warmup, int *reused_out, int *ctype_out) {
    *reused_out = 0;
    *ctype_out = -1;

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("client socket");
        return -1.0;
    }
    if (!BIO_socket_nbio(fd, 1)) {
        perror("client BIO_socket_nbio");
        close(fd);
        return -1.0;
    }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
        fprintf(stderr, "invalid client target ip: %s\n", ip);
        close(fd);
        return -1.0;
    }

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        ERR_print_errors_fp(stderr);
        close(fd);
        return -1.0;
    }

    BIO *bio = BIO_new_dgram(fd, BIO_NOCLOSE);
    SSL_set_bio(ssl, bio, bio);
    SSL_set_blocking_mode(ssl, 0);

    BIO_ADDR *peer = BIO_ADDR_new();
    if (!peer || !BIO_ADDR_rawmake(peer, AF_INET, &sa.sin_addr, sizeof(sa.sin_addr), sa.sin_port) ||
        SSL_set1_initial_peer_addr(ssl, peer) != 1) {
        fprintf(stderr, "SSL_set1_initial_peer_addr failed\n");
        ERR_print_errors_fp(stderr);
        if (peer) BIO_ADDR_free(peer);
        SSL_free(ssl);
        close(fd);
        return -1.0;
    }
    BIO_ADDR_free(peer);

    static const unsigned char alpn[] = {2, 'h', '3'};
    SSL_set_alpn_protos(ssl, alpn, sizeof(alpn));
    SSL_set_tlsext_host_name(ssl, "qcast");

    if (use_resume) {
        if (!apply_saved_session(ssl)) {
            SSL_free(ssl);
            close(fd);
            return -1.0;
        }
    }

    double t0 = now_ms();
    int rc = 0;
    int timed_out = 1;
    while (now_ms() - t0 < HANDSHAKE_TIMEOUT_MS) {
        rc = SSL_connect(ssl);
        if (rc == 1) {
            timed_out = 0;
            break;
        }
        int err = SSL_get_error(ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            timed_out = 0;
            fprintf(stderr, "SSL_connect failed: rc=%d err=%d\n", rc, err);
            ERR_print_errors_fp(stderr);
            break;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        poll(&pfd, 1, 2);
        SSL_handle_events(ssl);
    }
    double dt = now_ms() - t0;
    if (timed_out) {
        fprintf(stderr, "SSL_connect timed out after %.1f ms\n", dt);
    }

    if (rc == 1) {
        *reused_out = (int)SSL_session_reused(ssl);
        *ctype_out = SSL_get_negotiated_server_cert_type(ssl);
        if (is_warmup) {
            double w0 = now_ms();
            while (now_ms() - w0 < WARMUP_TICKET_TIMEOUT_MS && saved_sess_len == 0) {
                SSL_handle_events(ssl);
                unsigned char tmp[16];
                size_t rlen = 0;
                SSL_read_ex(ssl, tmp, sizeof(tmp), &rlen);
                if (saved_sess_len > 0) break;
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = POLLIN;
                pfd.revents = 0;
                poll(&pfd, 1, 5);
            }
            size_t wlen = 0;
            SSL_write_ex(ssl, "W", 1, &wlen);
            SSL_handle_events(ssl);
        } else {
            size_t wlen = 0;
            SSL_write_ex(ssl, "T", 1, &wlen);
            SSL_handle_events(ssl);
        }
        SSL_shutdown(ssl);
        SSL_handle_events(ssl);
    }

    SSL_free(ssl);
    close(fd);
    return rc == 1 ? dt : -1.0;
}

static int run_client(const char *ip, int port, int trials, int use_resume, int use_rpk) {
    signal(SIGPIPE, SIG_IGN);

    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    if (use_rpk) {
        unsigned char rpk_types[] = { TLSEXT_cert_type_rpk };
        if (SSL_CTX_set1_server_cert_type(ctx, rpk_types, sizeof(rpk_types)) != 1) {
            ERR_print_errors_fp(stderr);
            SSL_CTX_free(ctx);
            return 1;
        }
    }
    if (SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") != 1) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 1;
    }
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_sess_set_new_cb(ctx, new_sess_cb);

    if (use_resume) {
        for (int attempt = 0; attempt < 8 && saved_sess_len == 0; attempt++) {
            int dummy_r = 0, dummy_c = 0;
            dial_once(ctx, ip, port, 0, 1, &dummy_r, &dummy_c);
        }
        if (saved_sess_len == 0) {
            fprintf(stderr, "ERROR: failed to capture resumable session ticket\n");
            SSL_CTX_free(ctx);
            return 1;
        }
    }

    int reused_ok = 0;
    int rpk_ok = 0;
    int completed = 0;
    for (int i = 0; i < trials; i++) {
        int reused = 0, ctype = -1;
        double dt = dial_once(ctx, ip, port, use_resume, 0, &reused, &ctype);
        if (dt >= 0.0) {
            printf("TRIAL,%d,%.3f,%d,%d\n", i, dt, reused, ctype);
            fflush(stdout);
            completed++;
            if (reused) reused_ok++;
            if (ctype == TLSEXT_cert_type_rpk) rpk_ok++;
        }
    }

    free(saved_sess_der);
    saved_sess_der = NULL;
    saved_sess_len = 0;
    SSL_CTX_free(ctx);

    if (completed == 0) {
        fprintf(stderr, "ERROR: zero handshakes completed\n");
        return 1;
    }
    if (use_resume && reused_ok == 0) {
        fprintf(stderr, "ERROR: session resumption did not trigger\n");
        return 1;
    }
    if (use_rpk && !use_resume && rpk_ok == 0) {
        fprintf(stderr, "ERROR: RFC 7250 RPK was not negotiated\n");
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s server <ip> <port> <cert> <key> [no_validate] [tickets] [use_rpk]\n", argv[0]);
        fprintf(stderr, "       %s client <ip> <port> <trials> [use_resume] [use_rpk]\n", argv[0]);
        return 1;
    }
    if (strcmp(argv[1], "server") == 0) {
        if (argc < 6) return 1;
        int no_val = argc > 6 ? atoi(argv[6]) : 0;
        int tickets = argc > 7 ? atoi(argv[7]) : 1;
        int rpk = argc > 8 ? atoi(argv[8]) : 0;
        return run_server(argv[2], atoi(argv[3]), argv[4], argv[5], no_val, tickets, rpk);
    }
    if (strcmp(argv[1], "client") == 0) {
        if (argc < 5) return 1;
        int trials = atoi(argv[4]);
        int resume = argc > 5 ? atoi(argv[5]) : 0;
        int rpk = argc > 6 ? atoi(argv[6]) : 0;
        return run_client(argv[2], atoi(argv[3]), trials, resume, rpk);
    }
    return 1;
}
