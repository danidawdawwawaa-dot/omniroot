/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * kernist - kernel side ABI contract
 *
 * This header is the boundary between the userspace daemon (kernistd) and
 * whichever privilege backend the device ends up with. It is the piece that
 * makes ADR-003 (backend as plugin) real:
 *
 *   - app_profile  : KernelSU-style. grant/revoke/profile implemented in-kernel.
 *   - kernelpatch  : APatch/KernelPatch-style. SuperCall replaced by the
 *                    ephemeral-secret handshake of ADR-004.
 *   - userspace    : Magisk-style. All calls land in the daemon; ioctls are
 *                    no-ops and the daemon enforces in userspace.
 *
 * Nothing here is device-specific. A backend implements these operations and
 * reports which ones are real via ->caps.
 *
 * NOTE: not compiled in this repository. See kernel/BUILD.md.
 */
#ifndef _KERNIST_H
#define _KERNIST_H

#include <linux/types.h>

#define KERNIST_ABI_VERSION 1
#define KERNIST_MAX_APPID    64        /* backends must accept <= 64 per call */
#define KERNIST_SECRET_LEN   32        /* per-boot ephemeral, ADR-004 */
#define KERNIST_NAME_LEN     256

/* capability bits: what the selected backend actually does in-kernel */
#define KERNIST_CAP_GRANT         (1ULL << 0)  /* grant/revoke enforced in-kernel */
#define KERNIST_CAP_PROFILE       (1ULL << 1)  /* per-app uid/gid/caps/selinux */
#define KERNIST_CAP_HIDE          (1ULL << 2)  /* module unmount per app */
#define KERNIST_CAP_KPM           (1ULL << 3)  /* kernel modules loadable */
#define KERNIST_CAP_EPHEMERAL_KEY (1ULL << 4)  /* ADR-004 handshake available */
#define KERNIST_CAP_ZYGOTE_HOOK   (1ULL << 5)  /* in-core zygisk injection */

/* per-app profile, mirrors KernelSU's App Profile (provenance: KernelSU) */
struct kernist_profile {
	__u32 uid;
	__u32 gid;
	__u32 groups[32];
	__u32 ngroups;
	__u64 caps;                     /* CAP_* bitmap, 0 = inherit */
	__u8  selinux_domain[KERNIST_NAME_LEN];
	__u8  flags;                    /* KERNIST_PROFILE_* */
};

#define KERNIST_PROFILE_HIDE_MODULES  0x01
#define KERNIST_PROFILE_NO_UMOUNT     0x02
#define KERNIST_PROFILE_SU_ONLY       0x04

struct kernist_grant_req {
	__u32 appid;                    /* kernel appid / uid */
	__u8  package[KERNIST_NAME_LEN];
	__u8  cert_sha256[32];          /* signer, checked by the backend */
	struct kernist_profile profile;
	__u32 flags;
};

/* ADR-004: replaces APatch's SuperKey. Issued by the kernel at first contact,
 * valid until reboot, never stored on disk, never shown to the user. */
struct kernist_session {
	__u32 version;                  /* == KERNIST_ABI_VERSION */
	__u64 caps;                     /* backend capabilities */
	__u8  secret[KERNIST_SECRET_LEN];
	__u32 secret_ttl_s;             /* 0 = valid until reboot */
	__u8  backend[32];              /* "app_profile" | "kernelpatch" | "userspace" */
};

struct kernist_kpm_req {
	__u8  path[KERNIST_NAME_LEN];  /* file under /data/adb/kernist/kpm */
	__u32 flags;
	__u32 reserved;
};

/* ioctls, in the kernist misc device's namespace */
#define KERNIST_IOC_MAGIC 'O'
#define KERNIST_IOC_SESSION     _IOR(KERNIST_IOC_MAGIC, 1, struct kernist_session)
#define KERNIST_IOC_GRANT       _IOW(KERNIST_IOC_MAGIC, 2, struct kernist_grant_req)
#define KERNIST_IOC_REVOKE      _IOW(KERNIST_IOC_MAGIC, 3, __u32)
#define KERNIST_IOC_SET_PROFILE _IOW(KERNIST_IOC_MAGIC, 4, struct kernist_grant_req)
#define KERNIST_IOC_KPM_LOAD    _IOW(KERNIST_IOC_MAGIC, 5, struct kernist_kpm_req)
#define KERNIST_IOC_KPM_UNLOAD  _IOW(KERNIST_IOC_MAGIC, 6, __u32)
#define KERNIST_IOC_CAPS        _IOR(KERNIST_IOC_MAGIC, 7, __u64)

/* The operations a backend must provide. Registration is at module_init. */
struct kernist_backend_ops {
	const char *name;
	__u64 (*caps)(void);
	int  (*session)(struct kernist_session *out);
	int  (*grant)(const struct kernist_grant_req *req);
	int  (*revoke)(__u32 appid);
	int  (*set_profile)(const struct kernist_grant_req *req);
	int  (*kpm_load)(const struct kernist_kpm_req *req);
	int  (*kpm_unload)(__u32 id);
	void (*shutdown)(void);
};

/* Backends call this once from module_init; last registration wins unless a
 * higher-priority backend (app_profile > kernelpatch > userspace) is present. */
int  kernist_register_backend(const struct kernist_backend_ops *ops);
void kernist_unregister_backend(const struct kernist_backend_ops *ops);
const struct kernist_backend_ops *kernist_active_backend(void);

/* SUSFS-adjacent hooks the userspace side expects to exist when SUSFS is built.
 * Left as weak symbols so a kernel without SUSFS still links. */
struct kernist_susfs_ops {
	int (*set_sus_path)(const char *path);
	int (*add_sus_mount)(const char *path);
	int (*hide_sus_mnts_for_non_su)(bool enable);
};
extern const struct kernist_susfs_ops *kernist_susfs __attribute__((weak));

#endif /* _KERNIST_H */
