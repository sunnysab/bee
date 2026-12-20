// SPDX-License-Identifier: GPL-2.0-or-later
// 仅供两个隔离客户机的 initramfs 使用。logon 路径只用合成数据。
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <linux/keyctl.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

static int check_logon(void)
{
    unsigned char synthetic[64] = {0}, out[64];
    const char *desc = "bee-dco:synthetic";
    const long ring = KEY_SPEC_THREAD_KEYRING;
    long id = syscall(SYS_add_key, "logon", desc, synthetic, sizeof(synthetic), ring);
    if (id <= 0) return 1;
    if (syscall(SYS_keyctl, KEYCTL_SET_TIMEOUT, id, 10L, 0L, 0L)) return 2;
    if (syscall(SYS_keyctl, KEYCTL_SETPERM, id, 0x28000000L, 0L, 0L)) return 3;
    if (syscall(SYS_keyctl, KEYCTL_SEARCH, ring, "logon", desc, 0L) != id) return 4;
    printf("KEYCHECK add=ok ttl=10 perm=possessor_search_setattr search=ok\n");
    if (syscall(SYS_keyctl, KEYCTL_READ, id, out, sizeof(out), 0L) >= 0) return 5;
    printf("KEYCHECK read_errno=%d\n", errno);
    if (syscall(SYS_keyctl, KEYCTL_REVOKE, id, 0L, 0L, 0L)) return 6;
    if (syscall(SYS_keyctl, KEYCTL_UNLINK, id, ring, 0L, 0L)) return 7;
    if (syscall(SYS_keyctl, KEYCTL_SEARCH, ring, "logon", desc, 0L) >= 0) return 8;
    printf("KEYCHECK revoke=ok unlink=ok search_after_errno=%d\n", errno);
    return 0;
}
int main(void) {
    struct utsname u;
    if (getpid() != 1 || uname(&u)) return 1;
    if (!strcmp(u.release, "7.3.6-bee-cryptobench")) {
        int fd = open("/measure.ko", O_RDONLY);
        if (fd < 0 || syscall(SYS_finit_module, fd, "", 0)) perror("BENCH failed");
        else puts("BENCH loaded");
    } else if (!strcmp(u.release, "7.3.6-bee-keycheck")) {
        int step = check_logon();
        printf("KEYCHECK result=%d errno_on_error=%d\n", step, step ? errno : 0);
    } else return 1;
    fflush(NULL);
    reboot(RB_POWER_OFF);
    return 1;
}
