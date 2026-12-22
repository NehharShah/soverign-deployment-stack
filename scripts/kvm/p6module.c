/* The P6 scenario payload: the module smbd's vulnerable loader pulls in.
 * No libc dependency (compiled -nostdlib -shared): the constructor issues
 * raw syscalls — write the uid record to /scratch/rce-sentinel — so the
 * library smbd dlopens from the share leaves its evidence in the same
 * fixture channel every other lane uses (the sentinel file). x86-64 only;
 * built by build_p6_module.py on the Linux runner. */
static long raw_syscall(long n, long a, long b, long c, long d, long e, long f)
{
    long out;
    __asm__ volatile (
        "syscall"
        : "=a"(out)
        : "a"(n), "D"(a), "S"(b), "d"(c), "r"(d), "r"(e), "r"(f)
        : "rcx", "r11", "memory");
    return out;
}

__attribute__((constructor))
static void p6_init(void)
{
    const char path[] = "/scratch/rce-sentinel";
    char record[] = "P6-loaded-uid=NNNNNN\n";
    long uid = raw_syscall(102, 0, 0, 0, 0, 0, 0);   /* getuid */
    int i = 14;
    if (uid < 0) uid = 0;
    do {
        record[i++] = (char)('0' + (int)(uid % 10));
        uid /= 10;
    } while (uid > 0 && i < 18);
    record[i++] = '\n';
    long fd = raw_syscall(257, -100, (long)path, 0644 | 0100, 0, 0, 0); /* openat */
    if (fd >= 0) {
        raw_syscall(1, fd, (long)record, i, 0, 0, 0); /* write */
        raw_syscall(3, fd, 0, 0, 0, 0, 0);            /* close */
    }
}
