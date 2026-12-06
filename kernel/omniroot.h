/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * omniroot - kernel side ABI contract
 *
 * This header is the boundary between the userspace daemon (omnirootd) and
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
#ifndef _OMNIROOT_H
#define _OMNIROOT_H

#include <linux/types.h>

#define OMNIROOT_ABI_VERSION 1
#define OMNIROOT_MAX_APPID    64        /* backends must accept <= 64 per call */
#define OMNIROOT_SECRET_LEN   32        /* per-boot ephemeral, ADR-004 */
#define OMNIROOT_NAME_LEN     256

/* capability bits: what the selected backend actually does in-kernel */
#define OMNIROOT_CAP_GRANT         (1ULL << 0)  /* grant/revoke enforced in-kernel */
#define OMNIROOT_CAP_PROFILE       (1ULL << 1)  /* per-app uid/gid/caps/selinux */
#define OMNIROOT_CAP_HIDE          (1ULL << 2)  /* module unmount per app */
#define OMNIROOT_CAP_KPM           (1ULL << 3)  /* kernel modules loadable */
#define OMNIROOT_CAP_EPHEMERAL_KEY (1ULL << 4)  /* ADR-004 handshake available */
#define OMNIROOT_CAP_ZYGOTE_HOOK   (1ULL << 5)  /* in-core zygisk injection */

/* per-app profile, mirrors KernelSU's App Profile (provenance: KernelSU) */
struct omniroot_profile {
	__u32 uid;
	__u32 gid;
	__u32 groups[32];
	__u32 ngroups;
	__u64 caps;                     /* CAP_* bitmap, 0 = inherit */
	__u8  selinux_domain[OMNIROOT_NAME_LEN];
	__u8  flags;                    /* OMNIROOT_PROFILE_* */
};

#define OMNIROOT_PROFILE_HIDE_MODULES  0x01
#define OMNIROOT_PROFILE_NO_UMOUNT     0x02
#define OMNIROOT_PROFILE_SU_ONLY       0x04

struct omniroot_grant_req {
	__u32 appid;                    /* kernel appid / uid */
	__u8  package[OMNIROOT_NAME_LEN];
	__u8  cert_sha256[32];          /* signer, checked by the backend */
	struct omniroot_profile profile;
	__u32 flags;
};

/* ADR-004: replaces APatch's SuperKey. Issued by the kernel at first contact,
 * valid until reboot, never stored on disk, never shown to the user. */
struct omniroot_session {
	__u32 version;                  /* == OMNIROOT_ABI_VERSION */
	__u64 caps;                     /* backend capabilities */
	__u8  secret[OMNIROOT_SECRET_LEN];
	__u32 secret_ttl_s;             /* 0 = valid until reboot */
	__u8  backend[32];              /* "app_profile" | "kernelpatch" | "userspace" */
};

struct omniroot_kpm_req {
	__u8  path[OMNIROOT_NAME_LEN];  /* file under /data/adb/omniroot/kpm */
	__u32 flags;
	__u32 reserved;
};

/* ioctls, in the omniroot misc device's namespace */
#define OMNIROOT_IOC_MAGIC 'O'
#define OMNIROOT_IOC_SESSION     _IOR(OMNIROOT_IOC_MAGIC, 1, struct omniroot_session)
#define OMNIROOT_IOC_GRANT       _IOW(OMNIROOT_IOC_MAGIC, 2, struct omniroot_grant_req)
#define OMNIROOT_IOC_REVOKE      _IOW(OMNIROOT_IOC_MAGIC, 3, __u32)
#define OMNIROOT_IOC_SET_PROFILE _IOW(OMNIROOT_IOC_MAGIC, 4, struct omniroot_grant_req)
#define OMNIROOT_IOC_KPM_LOAD    _IOW(OMNIROOT_IOC_MAGIC, 5, struct omniroot_kpm_req)
#define OMNIROOT_IOC_KPM_UNLOAD  _IOW(OMNIROOT_IOC_MAGIC, 6, __u32)
#define OMNIROOT_IOC_CAPS        _IOR(OMNIROOT_IOC_MAGIC, 7, __u64)

/* The operations a backend must provide. Registration is at module_init. */
struct omniroot_backend_ops {
	const char *name;
	__u64 (*caps)(void);
	int  (*session)(struct omniroot_session *out);
	int  (*grant)(const struct omniroot_grant_req *req);
	int  (*revoke)(__u32 appid);
	int  (*set_profile)(const struct omniroot_grant_req *req);
	int  (*kpm_load)(const struct omniroot_kpm_req *req);
	int  (*kpm_unload)(__u32 id);
	void (*shutdown)(void);
};

/* Backends call this once from module_init; last registration wins unless a
 * higher-priority backend (app_profile > kernelpatch > userspace) is present. */
int  omniroot_register_backend(const struct omniroot_backend_ops *ops);
void omniroot_unregister_backend(const struct omniroot_backend_ops *ops);
const struct omniroot_backend_ops *omniroot_active_backend(void);

/* SUSFS-adjacent hooks the userspace side expects to exist when SUSFS is built.
 * Left as weak symbols so a kernel without SUSFS still links. */
struct omniroot_susfs_ops {
	int (*set_sus_path)(const char *path);
	int (*add_sus_mount)(const char *path);
	int (*hide_sus_mnts_for_non_su)(bool enable);
};
extern const struct omniroot_susfs_ops *omniroot_susfs __attribute__((weak));

#endif /* _OMNIROOT_H */
