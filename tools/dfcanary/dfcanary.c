/*
 * dfcanary — DBY2-W09 / DirtyFrag Legacy P0 native önden-dinleme aracı
 *
 * Modlar:
 *   info   : yapılandırma/kapı tespiti (unshare, NETLINK_XFRM, AF_ALG, AF_RXRPC,
 *            kallsyms, config.gz) — hiçbir paket göndermez, hiçbir şeyi değiştirmez.
 *   xfrm   : izole user+net namespace'inde ESP SA + policy kurulumu denemesi.
 *            Bu test çekirdeğin `echainiv(authenc(digest_null,cbc(aes)))`
 *            zincirini (cipher-only ESP) allocating edip edemediğini kanıtlar —
 *            DirtyFrag yazma primitivinin ön koşulu. Sadece kendi netns'ine
 *            dokunur; sistem ağına etkisi yoktur.
 *
 * Güvenlik: Cihazda yalnızca okuma + izole netns testi. Hiçbir sistem dosyasına
 * yazmaz. Yazma kanaryası (P1) henüz bu araca dahil değildir.
 *
 * Derleme:  build.sh  (NDK varsa static aarch64, yoksa host cc ile smoke test)
 * Çalıştırma: push_and_run.sh
 *
 * Lisans: Apache-2.0 (depo lisansı).
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/if_alg.h>
#include <linux/if_ether.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/xfrm.h>
#include <net/if.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef AF_RXRPC
#define AF_RXRPC 33
#endif
#ifndef NETLINK_XFRM
#define NETLINK_XFRM 6
#endif
#ifndef IPPROTO_ESP
#define IPPROTO_ESP 50
#endif
/* netinet/in.h zig-musl hedefinde linux/in6.h ile çakıştığı için kaldırıldı;
 * byte-order dönüşümü yerleşik ile yapılır (hedefler little-endian). */
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define be32(x) ((uint32_t) (x))
#else
#define be32(x) __builtin_bswap32((uint32_t) (x))
#endif

static int g_pass = 0, g_fail = 0;

static void result(int ok, const char *name, const char *detail)
{
    if (ok) {
        g_pass++;
        printf("PASS  %-28s %s\n", name, detail ? detail : "");
    } else {
        g_fail++;
        printf("FAIL  %-28s %s\n", name, detail ? detail : "");
    }
    fflush(stdout);
}

/* ────────────────────────── info modu ────────────────────────── */

static void test_config_gz(void)
{
    char buf[128];
    if (access("/proc/config.gz", R_OK) == 0) {
        snprintf(buf, sizeof buf, "okunabilir");
        result(1, "proc_config_gz", buf);
    } else {
        result(0, "proc_config_gz", "yok/okunamıyor (IKCONFIG_PROC kapalı olabilir)");
    }
}

static void test_kallsyms(void)
{
    FILE *f = fopen("/proc/kallsyms", "r");
    if (!f) {
        result(0, "kallsyms_okunabilir", strerror(errno));
        return;
    }
    char line[256];
    int nonzero = 0, seen = 0;
    while (fgets(line, sizeof line, f) && seen < 5) {
        unsigned long addr = 0;
        if (sscanf(line, "%lx", &addr) == 1) {
            seen++;
            if (addr != 0) nonzero = 1;
        }
    }
    fclose(f);
    char d[64];
    snprintf(d, sizeof d, "%d adres göründü (%s)", seen,
             nonzero ? "adresler AÇIK" : "adresler 000000 — kptr_restrict");
    result(nonzero, "kallsyms_adresler", d);
}

static void test_unshare_child(void)
{
    pid_t pid = fork();
    if (pid == 0) {
        int rc = unshare(CLONE_NEWUSER | CLONE_NEWNET);
        if (rc != 0) {
            printf("FAIL  %-28s %s\n", "unshare_userns_netns", strerror(errno));
            _exit(2);
        }
        /* uid_map yaz (kendi uid'imizi 0'a) */
        char buf[64];
        int fd = open("/proc/self/setgroups", O_WRONLY);
        if (fd >= 0) { if (write(fd, "deny", 4)) {} close(fd); }
        snprintf(buf, sizeof buf, "0 %u 1", (unsigned) getuid());
        fd = open("/proc/self/uid_map", O_WRONLY);
        if (fd >= 0) { if (write(fd, buf, strlen(buf))) {} close(fd); }
        snprintf(buf, sizeof buf, "0 %u 1", (unsigned) getgid());
        fd = open("/proc/self/gid_map", O_WRONLY);
        if (fd >= 0) { if (write(fd, buf, strlen(buf))) {} close(fd); }
        _exit(0);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
        result(1, "unshare_userns_netns", "kendi namespace'inde geçti");
    else
        result(0, "unshare_userns_netns", "açılamadı (EACCES/EPERM — yetkisiz userns kapalı olabilir)");
}

static void test_netlink_xfrm(void)
{
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_XFRM);
    if (s < 0) {
        result(0, "netlink_xfrm_socket", strerror(errno));
        return;
    }
    close(s);
    result(1, "netlink_xfrm_socket", "açıldı");
}

static void test_af_alg(const char *type, const char *name, const char *label)
{
    int s = socket(AF_ALG, SOCK_SEQPACKET, 0);
    if (s < 0) {
        char d[160];
        snprintf(d, sizeof d, "%s: socket(AF_ALG) %s", label, strerror(errno));
        result(0, label, d);
        return;
    }
    struct sockaddr_alg sa;
    memset(&sa, 0, sizeof sa);
    sa.salg_family = AF_ALG;
    snprintf((char *) sa.salg_type, sizeof sa.salg_type, "%s", type);
    snprintf((char *) sa.salg_name, sizeof sa.salg_name, "%s", name);
    if (bind(s, (struct sockaddr *) &sa, sizeof sa) != 0) {
        char d[192];
        snprintf(d, sizeof d, "%s: bind(%s,%s) %s", label, type, name, strerror(errno));
        result(0, label, d);
    } else {
        char d[192];
        snprintf(d, sizeof d, "%s: bind(%s,%s) ok", label, type, name);
        result(1, label, d);
    }
    close(s);
}

static void test_rxrpc(void)
{
    int s = socket(AF_RXRPC, SOCK_DGRAM, PF_INET);
    if (s < 0) {
        char d[128];
        snprintf(d, sizeof d, "%s", strerror(errno));
        result(0, "af_rxrpc", d);
        return;
    }
    close(s);
    result(1, "af_rxrpc", "açıldı (CVE-2026-43500 yolu mevcut olabilir)");
}

static void test_esp_raw(void)
{
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_ESP);
    if (s < 0) {
        char d[128];
        snprintf(d, sizeof d, "%s", strerror(errno));
        result(0, "raw_socket_ipproto_esp", d);
        return;
    }
    close(s);
    result(1, "raw_socket_ipproto_esp", "açıldı");
}

static int cmd_info(void)
{
    printf("── dfcanary info ──\n");
    char rel[128] = "?";
    FILE *u = fopen("/proc/sys/kernel/osrelease", "r");
    if (u) { if (fgets(rel, sizeof rel, u)) rel[strcspn(rel, "\n")] = 0; fclose(u); }
    printf("uname-r: %s   uid=%d gid=%d\n", rel, (int) getuid(), (int) getgid());

    test_config_gz();
    test_kallsyms();
    test_unshare_child();
    test_netlink_xfrm();
    test_af_alg("aead", "authencesn(hmac(sha256),cbc(aes))", "alg_authencesn_aead");  /* CopyFail prereq */
    test_af_alg("aead", "authenc(hmac(sha1),cbc(aes))", "alg_authenc_aead");
    test_af_alg("skcipher", "cbc(aes)", "alg_cbc_aes");
    test_rxrpc();
    test_esp_raw();

    printf("── info özeti: %d PASS / %d FAIL ──\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}

/* ────────────────────────── xfrm modu ────────────────────────── */

static int write_str(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n == (ssize_t) strlen(s) ? 0 : -1;
}

static int enter_isolated_ns(void)
{
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) {
        printf("FAIL  %-28s unshare: %s\n", "netns_kurulumu", strerror(errno));
        return -1;
    }
    write_str("/proc/self/setgroups", "deny");
    char buf[64];
    snprintf(buf, sizeof buf, "0 %u 1", (unsigned) uid);
    if (write_str("/proc/self/uid_map", buf) != 0) return -1;
    snprintf(buf, sizeof buf, "0 %u 1", (unsigned) gid);
    if (write_str("/proc/self/gid_map", buf) != 0) return -1;
    return 0;
}

static int lo_up(void)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    snprintf(ifr.ifr_name, IFNAMSIZ, "lo");
    if (ioctl(s, SIOCGIFFLAGS, &ifr) != 0) { close(s); return -1; }
    ifr.ifr_flags |= IFF_UP | IFF_LOOPBACK | IFF_RUNNING;
    int rc = ioctl(s, SIOCSIFFLAGS, &ifr);
    close(s);
    return rc;
}

static int nl_talk(int s, void *msg, size_t len)
{
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof sa);
    sa.nl_family = AF_NETLINK;
    if (sendto(s, msg, len, 0, (struct sockaddr *) &sa, sizeof sa) < 0)
        return -errno;
    char buf[4096];
    ssize_t n = recv(s, buf, sizeof buf, 0);
    if (n < 0) return -errno;
    struct nlmsghdr *nlh = (struct nlmsghdr *) buf;
    if (nlh->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *e = (struct nlmsgerr *) NLMSG_DATA(nlh);
        return e->error; /* 0 = ACK, <0 = -errno */
    }
    return 0;
}

static void fill_sel(struct xfrm_selector *sel, uint8_t proto)
{
    memset(sel, 0, sizeof *sel);
    sel->daddr.a4 = be32(0x7f000001);
    sel->saddr.a4 = be32(0x7f000001);
    sel->family = AF_INET;
    sel->prefixlen_d = 32;
    sel->prefixlen_s = 32;
    sel->proto = proto;
}

static void fill_lft(struct xfrm_lifetime_cfg *lft)
{
    memset(lft, 0, sizeof *lft);
    lft->soft_byte_limit = XFRM_INF;
    lft->hard_byte_limit = XFRM_INF;
    lft->soft_packet_limit = XFRM_INF;
    lft->hard_packet_limit = XFRM_INF;
}

static int xfrm_newpolicy(int s)
{
    char buf[1024];
    memset(buf, 0, sizeof buf);
    struct nlmsghdr *nlh = (struct nlmsghdr *) buf;
    struct xfrm_userpolicy_info *p =
        (struct xfrm_userpolicy_info *) NLMSG_DATA(nlh);

    fill_sel(&p->sel, IPPROTO_ESP);
    fill_lft(&p->lft);
    p->dir = XFRM_POLICY_IN;
    p->action = XFRM_POLICY_ALLOW;

    nlh->nlmsg_len = NLMSG_LENGTH(sizeof *p);
    nlh->nlmsg_type = XFRM_MSG_NEWPOLICY;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    nlh->nlmsg_seq = 1;
    return nl_talk(s, nlh, nlh->nlmsg_len);
}

static int xfrm_newsa_esp_cbc(int s)
{
    char buf[1024];
    memset(buf, 0, sizeof buf);
    struct nlmsghdr *nlh = (struct nlmsghdr *) buf;
    struct xfrm_usersa_info *sa =
        (struct xfrm_usersa_info *) NLMSG_DATA(nlh);

    fill_sel(&sa->sel, IPPROTO_ESP);
    sa->sel.dport = 0; sa->sel.dport_mask = 0;
    fill_lft(&sa->lft);
    sa->id.daddr.a4 = be32(0x7f000001);
    sa->id.spi = be32(0x12345678);
    sa->id.proto = IPPROTO_ESP;
    sa->saddr.a4 = be32(0x7f000001);
    sa->family = AF_INET;
    sa->mode = XFRM_MODE_TRANSPORT;
    sa->replay_window = 0;

    char *p = (char *) NLMSG_DATA(nlh) + NLMSG_ALIGN(sizeof *sa);

    /* XFRMA_ALG_CRYPT: struct xfrm_algo + 16 bayt anahtar (AES-128) */
    struct {
        struct nlattr nla;
        struct xfrm_algo alg;
        uint8_t key[16];
    } __attribute__((packed)) attr;
    memset(&attr, 0, sizeof attr);
    snprintf(attr.alg.alg_name, sizeof attr.alg.alg_name, "cbc(aes)");
    attr.alg.alg_key_len = 128; /* bit */
    memset(attr.alg.alg_key, 0x41, 16);
    attr.nla.nla_len = (uint16_t) (NLA_HDRLEN + sizeof(struct xfrm_algo) + 16);
    attr.nla.nla_type = XFRMA_ALG_CRYPT;

    memcpy(p, &attr, NLA_ALIGN(attr.nla.nla_len));
    p += NLA_ALIGN(attr.nla.nla_len);

    nlh->nlmsg_len = (uint32_t) (p - buf);
    nlh->nlmsg_type = XFRM_MSG_NEWSA;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    nlh->nlmsg_seq = 2;
    return nl_talk(s, nlh, nlh->nlmsg_len);
}

static int cmd_xfrm(void)
{
    printf("── dfcanary xfrm (izole netns) ──\n");

    if (enter_isolated_ns() != 0) return 1;
    result(1, "netns_kurulumu", "user+net namespace kuruldu (yalnızca bu süreç)");

    if (lo_up() == 0)
        result(1, "lo_up", "loopback açık");
    else
        result(0, "lo_up", strerror(errno));

    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_XFRM);
    if (s < 0) {
        result(0, "netlink_xfrm_socket", strerror(errno));
        return 1;
    }
    /* ACK beklerken sonsuz askida kalmasin: 10sn alici zaman asimi */
    {
        struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }

    int rc = xfrm_newpolicy(s);
    if (rc == 0)
        result(1, "xfrm_NEWPOLICY_in", "ESP IN policy kabul edildi");
    else {
        char d[96];
        snprintf(d, sizeof d, "errno=%d (%s)", -rc, strerror(-rc));
        result(0, "xfrm_NEWPOLICY_in", d);
    }

    rc = xfrm_newsa_esp_cbc(s);
    if (rc == 0)
        result(1, "xfrm_NEWSA_esp_cbc(aes)",
               "SA kuruldu → esp4 + echainiv(authenc(digest_null,cbc(aes)) hazir)");
    else {
        char d[160];
        snprintf(d, sizeof d,
                 "errno=%d (%s) — esp4/alg yok, cipher-only desteklenmiyor ya da policy",
                 -rc, strerror(-rc));
        result(0, "xfrm_NEWSA_esp_cbc(aes)", d);
    }

    close(s);
    printf("── xfrm özeti: %d PASS / %d FAIL ──\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "kullanım: %s info|xfrm\n", argv[0]);
        return 2;
    }
    if (!strcmp(argv[1], "info")) return cmd_info();
    if (!strcmp(argv[1], "xfrm")) return cmd_xfrm();
    fprintf(stderr, "bilinmeyen mod: %s\n", argv[1]);
    return 2;
}
