#include <linux/fs.h>
#include <linux/bpf-cgroup.h>

#ifdef CONFIG_CGROUP_DEVICE
extern int __devcgroup_inode_permission(struct inode *inode, int mask);
extern int devcgroup_inode_mknod(int mode, dev_t dev);
static inline int devcgroup_inode_permission(struct inode *inode, int mask)
{
	if (likely(!inode->i_rdev))
		return 0;
	if (!S_ISBLK(inode->i_mode) && !S_ISCHR(inode->i_mode))
		return 0;
	return __devcgroup_inode_permission(inode, mask);
}
#elif defined(CONFIG_CGROUP_BPF)
static inline int devcgroup_inode_permission(struct inode *inode, int mask)
{
	short type = 0, access = 0;

	if (!cgroup_bpf_enabled(CGROUP_DEVICE))
		return 0;
	if (likely(!inode->i_rdev))
		return 0;
	if (S_ISBLK(inode->i_mode))
		type = BPF_DEVCG_DEV_BLOCK;
	else if (S_ISCHR(inode->i_mode))
		type = BPF_DEVCG_DEV_CHAR;
	else
		return 0;
	if (mask & MAY_WRITE)
		access |= BPF_DEVCG_ACC_WRITE;
	if (mask & MAY_READ)
		access |= BPF_DEVCG_ACC_READ;
	return BPF_CGROUP_RUN_PROG_DEVICE_CGROUP(type, imajor(inode),
						 iminor(inode), access) ?
	       -EPERM : 0;
}

static inline int devcgroup_inode_mknod(int mode, dev_t dev)
{
	short type;

	if (!cgroup_bpf_enabled(CGROUP_DEVICE))
		return 0;
	if (!S_ISBLK(mode) && !S_ISCHR(mode))
		return 0;
	type = S_ISBLK(mode) ? BPF_DEVCG_DEV_BLOCK : BPF_DEVCG_DEV_CHAR;
	return BPF_CGROUP_RUN_PROG_DEVICE_CGROUP(type, MAJOR(dev), MINOR(dev),
						 BPF_DEVCG_ACC_MKNOD) ?
	       -EPERM : 0;
}
#else
static inline int devcgroup_inode_permission(struct inode *inode, int mask)
{ return 0; }
static inline int devcgroup_inode_mknod(int mode, dev_t dev)
{ return 0; }
#endif
