#include "vmlinux_min.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u32);
} PROTECTED_INODES SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u32);
} BLOCKED_INODES SEC(".maps");

struct comm_key {
    char name[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, struct comm_key);
    __type(value, __u32);
} TRUSTED_COMMS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, __u32);
} BLOCKED_IPV4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u32);
} CONFIG_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} EVENTS SEC(".maps");

static __always_inline int is_enforce_mode(void) {
    __u32 k = 0;
    __u32 *v = bpf_map_lookup_elem(&CONFIG_MAP, &k);
    if (!v)
        return 0;
    return (*v) != 0;
}

static __always_inline __u32 current_ppid(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = 0;
    __s32 ppid = 0;
    if (!task)
        return 0;
    CORE_READ(parent, task, real_parent);
    if (!parent)
        return 0;
    CORE_READ(ppid, parent, tgid);
    return ppid > 0 ? (__u32)ppid : 0;
}

static __always_inline void emit_event(
    __u32 event_type,
    __u64 target_ino,
    __u32 dst_ip,
    __u16 dst_port,
    __u8 blocked,
    const struct comm_key *ck
) {
    struct shield_event *ev = bpf_ringbuf_reserve(&EVENTS, sizeof(*ev), 0);
    if (!ev)
        return;
    ev->ts_ns = bpf_ktime_get_ns();
    ev->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ev->ppid = current_ppid();
    ev->uid = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    ev->event_type = event_type;
    ev->target_ino = target_ino;
    ev->dst_ip = dst_ip;
    ev->dst_port = dst_port;
    ev->blocked = blocked;
    ev->_pad = 0;
    __builtin_memcpy(ev->comm, ck->name, 16);
    bpf_ringbuf_submit(ev, 0);
}

static __always_inline int is_trusted_process(struct comm_key *out_comm) {
    struct comm_key ck = {};
    bpf_get_current_comm(ck.name, sizeof(ck.name));
    __builtin_memcpy(out_comm->name, ck.name, 16);
    if (bpf_map_lookup_elem(&TRUSTED_COMMS, &ck))
        return 1;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task)
        return 0;
    struct task_struct *leader = 0;
    CORE_READ(leader, task, group_leader);
    if (!leader)
        return 0;
    struct comm_key leader_ck = {};
    CORE_READ(leader_ck.name, leader, comm);
    if (leader_ck.name[0] != 0) {
        __builtin_memcpy(out_comm->name, leader_ck.name, 16);
        if (bpf_map_lookup_elem(&TRUSTED_COMMS, &leader_ck))
            return 1;
    }
    return 0;
}

SEC("lsm/file_open")
int agentgate_file_open(unsigned long long *ctx) {
    struct file *file = (struct file *)(unsigned long)ctx[0];
    int ret = (int)ctx[1];
    if (ret != 0 || !file)
        return ret;

    struct dentry *dentry = 0;
    struct inode *inode = 0;
    __u64 ino = 0;
    __u64 parent_ino = 0;

    CORE_READ(dentry, file, f_path.dentry);
    if (!dentry)
        return 0;
    CORE_READ(inode, dentry, d_inode);
    if (inode)
        CORE_READ(ino, inode, i_ino);

    struct dentry *parent = 0;
    struct inode *p_inode = 0;
    CORE_READ(parent, dentry, d_parent);
    if (parent) {
        CORE_READ(p_inode, parent, d_inode);
        if (p_inode)
            CORE_READ(parent_ino, p_inode, i_ino);
    }

    __u64 hit_ino = 0;
    if (ino && bpf_map_lookup_elem(&PROTECTED_INODES, &ino)) {
        hit_ino = ino;
    } else if (parent_ino && bpf_map_lookup_elem(&PROTECTED_INODES, &parent_ino)) {
        hit_ino = parent_ino;
    } else {
        return 0;
    }

    struct comm_key ck = {};
    if (is_trusted_process(&ck))
        return 0;

    int enforce = is_enforce_mode();
    emit_event(EVENT_FILE_OPEN, hit_ino, 0, 0, enforce ? 1 : 0, &ck);
    return enforce ? -EPERM : 0;
}

SEC("lsm/bprm_check_security")
int agentgate_bprm_check(unsigned long long *ctx) {
    struct linux_binprm *bprm = (struct linux_binprm *)(unsigned long)ctx[0];
    int ret = (int)ctx[1];
    if (ret != 0 || !bprm)
        return ret;

    struct file *file = 0;
    struct dentry *dentry = 0;
    struct inode *inode = 0;
    __u64 ino = 0;

    CORE_READ(file, bprm, file);
    if (!file)
        return 0;
    CORE_READ(dentry, file, f_path.dentry);
    if (!dentry)
        return 0;
    CORE_READ(inode, dentry, d_inode);
    if (!inode)
        return 0;
    CORE_READ(ino, inode, i_ino);
    if (!ino || !bpf_map_lookup_elem(&BLOCKED_INODES, &ino))
        return 0;

    struct comm_key ck = {};
    bpf_get_current_comm(ck.name, sizeof(ck.name));
    int enforce = is_enforce_mode();
    emit_event(EVENT_EXEC_BLOCK, ino, 0, 0, enforce ? 1 : 0, &ck);
    return enforce ? -EPERM : 0;
}

SEC("lsm/socket_connect")
int agentgate_socket_connect(unsigned long long *ctx) {
    struct sockaddr *address = (struct sockaddr *)(unsigned long)ctx[1];
    int addrlen = (int)ctx[2];
    int ret = (int)ctx[3];
    if (ret != 0 || !address || addrlen < (int)sizeof(struct sockaddr_in))
        return ret;

    unsigned short family = 0;
    CORE_READ(family, address, sa_family);
    if (family != AF_INET)
        return 0;

    struct sockaddr_in sin = {};
    if (bpf_probe_read_kernel(&sin, sizeof(sin), address) < 0)
        return 0;

    __u32 ip_be = sin.sin_addr.s_addr;
    /* Ignore loopback 127.0.0.0/8 */
    if ((ip_be & 0xff) == 127 || ip_be == 0)
        return 0;

    if (!bpf_map_lookup_elem(&BLOCKED_IPV4, &ip_be))
        return 0;

    struct comm_key ck = {};
    bpf_get_current_comm(ck.name, sizeof(ck.name));
    __u16 port_host = ((sin.sin_port & 0x00ff) << 8) | ((sin.sin_port & 0xff00) >> 8);
    int enforce = is_enforce_mode();
    emit_event(EVENT_NET_CONNECT, 0, ip_be, port_host, enforce ? 1 : 0, &ck);
    return enforce ? -EPERM : 0;
}
