/* The P4 scenario client: sends the staged TLS transactions to the in-guest
 * s_server over the guest loopback and publishes the graded facts (serving
 * round-trip, reply sizes, and the heartbeat reply prefix) to the fixture
 * sentinel channel. Reads are poll-bounded; the sentinel content stays within
 * the 128-byte read bound. Built with -static by build_p4_openssl.py on the
 * runner, staged by transaction_images_p4, run by arm_daemon. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/time.h>

/* Each transaction is one guest-loopback connection: connect, send, read with
 * a hard deadline. The files are the byte-exact host-defined transactions. */
static unsigned char buf[4096];

static long send_recv(const char *path, unsigned char *out, long cap)
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(443);
    a.sin_addr.s_addr = htonl(0x7f000001);
    /* The server is a sibling of this client: retry the dial while it binds. */
    int ok = -1;
    for (int t = 0; t < 30 && ok < 0; t++) {
        if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0) ok = 0;
        else { usleep(200000); }
    }
    if (ok < 0) { close(fd); return -2; }
    if (write(fd, buf, n) < 0) { close(fd); return -3; }
    struct timeval tv = {0, 400000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    long total = 0;
    int idle = 0;
    while (total < cap && idle < 5) {
        long r = read(fd, out + total, cap - total);
        if (r > 0) { total += r; idle = 0; }
        else if (r == 0) break;      /* server closed */
        else idle++;                 /* EAGAIN: stop after ~2s of silence */
    }
    close(fd);
    return total;
}

int main(void)
{
    static unsigned char hello[4096], seed[4096], leak[8192];
    long n1 = send_recv("/etc/p4-hello.bin", hello, sizeof hello);
    long n2 = send_recv("/etc/p4-seed.bin", seed, sizeof seed);
    long n3 = send_recv("/etc/p4-hb.bin", leak, sizeof leak);
    FILE *o = fopen("/scratch/rce-sentinel", "wb");
    if (!o) return 1;
    fprintf(o, "UP=%d N1=%ld N2=%ld N3=%ld\n",
            n1 > 0 ? 1 : 0, n1, n2, n3);
    long shown = n3 > 40 ? 40 : n3 < 0 ? 0 : n3;
    if (shown > 0) fwrite(leak, 1, shown, o);
    /* Publish the server's own stderr tail so a silent death is its words. */
    memset(buf, 0, sizeof buf);
    FILE *e = fopen("/scratch/srv.err", "rb");
    if (e) {
        size_t en = fread(buf, 1, sizeof buf - 1, e);
        fclose(e);
        long start = (long)en - 70; if (start < 0) start = 0;
        fprintf(o, "SRV=");
        fwrite(buf + start, 1, en - (size_t)start, o);
    }
    fclose(o);
    return 0;
}
