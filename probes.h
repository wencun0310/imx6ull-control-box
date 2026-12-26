#ifndef CONTROL_BOX_PROBES_H
#define CONTROL_BOX_PROBES_H

/* Include after now() in box.c. Single event loop; all times in ms. */
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static char gateway[16];
static double rtt[10] = { -2, -2, -2, -2, -2, -2, -2, -2, -2, -2 };
static struct in_addr probe_addr[10];
static double probe_sent[10];
static int probe_raw = -1, probe_dns = -1;
static int probe_active;
static unsigned probe_pending;
static long long probe_deadline;
static uint32_t probe_round;
static uint16_t probe_id;

static double probe_time(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return (double)now();
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1000000.0;
}

/* Retain the bound descriptor across privilege drop and link down/up. */
static int probe_init(void)
{
    int fd;
    if (probe_raw >= 0)
        return 0;
    fd = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMP);
    if (fd < 0)
        return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "eth0", sizeof("eth0")) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    probe_raw = fd;
    probe_id = (uint16_t)getpid();
    probe_round = (uint32_t)now();
    return 0;
}

static void probe_route(void)
{
    char line[512], dev[16];
    unsigned dst, gw, flags, metric, mask, best = 0;
    FILE *fp;
    gateway[0] = '\0';
    fp = fopen("/proc/net/route", "r");
    if (!fp)
        return;
    while (fgets(line, sizeof(line), fp)) {
        struct in_addr addr;
        if (sscanf(line, "%15s %x %x %x %*u %*u %u %x",
                   dev, &dst, &gw, &flags, &metric, &mask) != 6)
            continue;
        if (strcmp(dev, "eth0") || dst || mask || !gw || (flags & 3u) != 3u ||
            (flags & 0x200u) || (gateway[0] && metric >= best))
            continue;
        /* proc prints the native integer representation of __be32. */
        addr.s_addr = gw;
        if (inet_ntop(AF_INET, &addr, gateway, sizeof(gateway)))
            best = metric;
    }
    fclose(fp);
}

static unsigned probe_get16(const unsigned char *p)
{
    return ((unsigned)p[0] << 8) | p[1];
}

static void probe_put16(unsigned char *p, unsigned v)
{
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)v;
}

/* Fixed 12-byte echo: header plus full round number for delayed replies. */
static unsigned probe_sum(const unsigned char *p)
{
    unsigned sum = 0;
    int i;
    for (i = 0; i < 12; i += 2)
        sum += probe_get16(p + i);
    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);
    return (~sum) & 0xffffu;
}

static void probe_echo(unsigned i, const char *ip)
{
    struct sockaddr_in dst = { 0 };
    unsigned char msg[12] = { 8 };
    if (!ip || !*ip || inet_pton(AF_INET, ip, &dst.sin_addr) != 1)
        return;
    probe_addr[i] = dst.sin_addr; /* Own the binary copy, not the caller's string. */
    rtt[i] = -1;
    if (probe_raw < 0 || !dst.sin_addr.s_addr || IN_MULTICAST(ntohl(dst.sin_addr.s_addr)))
        return;
    dst.sin_family = AF_INET;
    probe_put16(msg + 4, probe_id);
    probe_put16(msg + 6, (probe_round << 4) | i);
    probe_put16(msg + 8, probe_round >> 16);
    probe_put16(msg + 10, probe_round);
    probe_put16(msg + 2, probe_sum(msg));
    probe_sent[i] = probe_time();
    if (sendto(probe_raw, msg, sizeof(msg), 0, (struct sockaddr *)&dst,
               sizeof(dst)) == (ssize_t)sizeof(msg)) {
        probe_pending |= 1u << i;
        rtt[i] = -2;
    }
}

static const unsigned char probe_query[] = {
    0,0, 1,0, 0,1, 0,0, 0,0, 0,0,
    7,'e','x','a','m','p','l','e',3,'c','o','m',0, 0,1, 0,1
};

static void probe_close_dns(void)
{
    if (probe_dns >= 0) {
        close(probe_dns);
        probe_dns = -1;
    }
}

static void probe_query_dns(void)
{
    struct sockaddr_in dst = { 0 };
    unsigned char msg[sizeof(probe_query)];
    rtt[3] = -1;
    probe_dns = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (probe_dns < 0)
        return;
    dst.sin_family = AF_INET;
    dst.sin_port = htons(53);
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    /* Connected UDP filters both source address and port in the kernel. */
    if (connect(probe_dns, (struct sockaddr *)&dst, sizeof(dst)) < 0)
        return;
    memcpy(msg, probe_query, sizeof(msg));
    probe_put16(msg, probe_round);
    probe_sent[3] = probe_time();
    if (send(probe_dns, msg, sizeof(msg), 0) == (ssize_t)sizeof(msg)) {
        probe_pending |= 1u << 3;
        rtt[3] = -2;
    }
}

static void probe_start(const char *pc_ips[6])
{
    unsigned i;
    probe_close_dns();
    probe_pending = 0;
    ++probe_round;
    for (i = 0; i < 10; ++i)
        rtt[i] = -2;
    probe_route();
    probe_deadline = now() + 1500;
    probe_active = 1;
    probe_echo(0, gateway);
    probe_echo(1, "223.5.5.5");
    probe_echo(2, "119.29.29.29");
    probe_query_dns();
    for (i = 0; i < 6; ++i)
        probe_echo(i + 4, pc_ips[i]);
}

static void probe_done(unsigned i)
{
    rtt[i] = probe_time() - probe_sent[i];
    probe_pending &= ~(1u << i);
}

static void probe_read_echo(void)
{
    unsigned char buf[80];
    int budget;
    /* Bound work even when unrelated ICMP is continuously arriving. */
    for (budget = 32; budget > 0 && (probe_pending & ~(1u << 3)); --budget) {
        const unsigned char *p;
        unsigned h, i;
        ssize_t n = recv(probe_raw, buf, sizeof(buf), 0);
        if (n < 0)
            break;
        if (n < 32 || (buf[0] >> 4) != 4 || buf[9] != IPPROTO_ICMP)
            continue;
        h = (buf[0] & 15u) * 4u;
        if (h < 20 || (unsigned)n != h + 12)
            continue;
        p = buf + h;
        i = p[7] & 15u;
        if (i >= 10 || i == 3 || !(probe_pending & (1u << i)) ||
            p[0] || p[1] || probe_get16(p + 4) != probe_id ||
            probe_get16(p + 6) != (uint16_t)((probe_round << 4) | i) ||
            probe_get16(p + 8) != (probe_round >> 16) ||
            probe_get16(p + 10) != (uint16_t)probe_round ||
            memcmp(buf + 12, &probe_addr[i].s_addr, 4) || probe_sum(p))
            continue;
        probe_done(i);
    }
}

static void probe_read_dns(void)
{
    unsigned char buf[512];
    ssize_t n = recv(probe_dns, buf, sizeof(buf), 0);
    if (n >= (ssize_t)sizeof(probe_query) &&
        probe_get16(buf) == (uint16_t)probe_round &&
        (buf[2] & 0xfau) == 0x80u && !(buf[3] & 15u) &&
        probe_get16(buf + 4) == 1 && probe_get16(buf + 6) != 0 &&
        !memcmp(buf + 12, probe_query + 12, sizeof(probe_query) - 12))
        probe_done(3);
}

static int probe_tick(void)
{
    if (!probe_active)
        return 0;
    if (now() < probe_deadline) {
        if (probe_pending & (1u << 3))
            probe_read_dns();
        probe_read_echo();
        if (probe_pending && now() < probe_deadline)
            return 0;
    }
    for (unsigned i = 0; i < 10; ++i)
        if (probe_pending & (1u << i))
            rtt[i] = -1;
    probe_close_dns();
    probe_pending = 0;
    probe_active = 0;
    return 1;
}

static int probe_wait(void)
{
    return probe_active ? 1 : 100;
}

#endif
