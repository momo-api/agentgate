#ifndef __AGENTGATE_VMLINUX_MIN_H__
#define __AGENTGATE_VMLINUX_MIN_H__

/* Minimal self-contained CO-RE BPF definitions (zero libbpf-dev dependency). */

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed char __s8;
typedef short __s16;
typedef int __s32;
typedef long long __s64;
typedef __u16 __be16;
typedef __u32 __be32;
typedef __u32 __wsum;

#define SEC(NAME) __attribute__((section(NAME), used))
#define __always_inline inline __attribute__((always_inline))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#ifndef BPF_ANY
#define BPF_ANY 0
#endif

enum bpf_map_type {
    BPF_MAP_TYPE_HASH = 1,
    BPF_MAP_TYPE_ARRAY = 2,
    BPF_MAP_TYPE_RINGBUF = 27,
};

/* Minimal CO-RE kernel structures (preserve_access_index adapts to host BTF) */
struct qstr {
    const unsigned char *name;
} __attribute__((preserve_access_index));

struct inode {
    unsigned long i_ino;
} __attribute__((preserve_access_index));

struct dentry {
    struct dentry *d_parent;
    struct inode *d_inode;
    struct qstr d_name;
} __attribute__((preserve_access_index));

struct path {
    struct dentry *dentry;
} __attribute__((preserve_access_index));

struct file {
    struct path f_path;
} __attribute__((preserve_access_index));

struct linux_binprm {
    struct file *file;
} __attribute__((preserve_access_index));

struct task_struct {
    struct task_struct *real_parent;
    struct task_struct *group_leader;
    __s32 tgid;
    char comm[16];
} __attribute__((preserve_access_index));

struct sockaddr {
    unsigned short sa_family;
    char sa_data[14];
} __attribute__((preserve_access_index));

struct in_addr {
    __be32 s_addr;
};

struct sockaddr_in {
    unsigned short sin_family;
    __be16 sin_port;
    struct in_addr sin_addr;
};

struct socket {
    short type;
};

/* BPF helper function prototypes */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static __u64 (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)113;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;

#define CORE_READ(dst, ptr, field) \
    bpf_probe_read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(&((ptr)->field)))

#define AF_INET 2
#define EPERM 1

#define EVENT_FILE_OPEN 1
#define EVENT_EXEC_BLOCK 2
#define EVENT_NET_CONNECT 3

struct shield_event {
    __u64 ts_ns;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 event_type;
    __u64 target_ino;
    __u32 dst_ip;
    __u16 dst_port;
    __u8 blocked;
    __u8 _pad;
    char comm[16];
};

#endif /* __AGENTGATE_VMLINUX_MIN_H__ */
