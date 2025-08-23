#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <linux/kdev_t.h>
#include <unistd.h>
#include <libcgroup.h>

#include "comm.h"
#include "cfg_parse.h"

//df -h (Filesystem "fs_name")
static char vs_get_dev_majmin(char *fs_name, char *majmin, uint32_t str_len)
{
	struct stat st;	

	//maj:min min str "1:1"
	if (NULL == fs_name 
		|| NULL == majmin
		|| str_len < 4)
		return VS_ERR;

	//S_ISBLK check block dev
	if (stat(fs_name, &st)
		|| !S_ISBLK(st.st_mode))
		return VS_ERR;

	snprintf(majmin, str_len, "%lu:%lu", MAJOR(st.st_rdev), MINOR(st.st_rdev));

	return VS_OK;
}

char vs_cgroup_set()
{
    int ret = 0;
    char blk_set[VS_PATH_MAX_LEN*2] = {0};
    struct vs_ep_cfg *cfg = NULL;
    struct cgroup_controller *cpu_controller = NULL;
    struct cgroup_controller *memory_controller = NULL;
    struct cgroup_controller *blkio_controller = NULL;
    struct cgroup *cg = NULL;
	char majmin[32] = {0};

    cfg = vs_ep_cfg_get();
    if (NULL == cfg)
        return VS_ERR;

	//1. create cgroup data struct
    ret = cgroup_init();
    if (ret)
        return VS_ERR;

    cg = cgroup_new_cgroup(VS_ED_BIN_NAME);
    if (NULL == cg)
        return VS_ERR;
	
    cpu_controller = cgroup_add_controller(cg, "cpu");
    if (NULL == cpu_controller)
        goto cg_out;
    // cfg->cpu_max = cfg->cpu_max * 1000(cpu 1%) change to millisecond
	// cfs_quota_us is microsecond
	// cpu.cfs_period_us default is 100ms
	// cfs_quota_us / cfs_period_us is cpu %. 20/100 = 20%
    ret = cgroup_set_value_uint64(cpu_controller, "cpu.cfs_quota_us", cfg->cpu_max);
    if (ret)
        goto cg_out;

    memory_controller = cgroup_add_controller(cg, "memory");
    if (NULL == memory_controller)
        goto cg_out;
    //1*1024*1024 1MB
    ret = cgroup_set_value_uint64(memory_controller, "memory.limit_in_bytes", cfg->mem_max);
    if (ret)
        goto cg_out;

#if 0
    blkio_controller = cgroup_add_controller(cg, "blkio");
    if (!blkio_controller)
        goto cg_out;
    memset(blk_set, 0, sizeof(blk_set));

	if (vs_get_dev_majmin(cfg->disk_part, majmin, sizeof(majmin)))
		goto cg_out;
    snprintf(blk_set, sizeof(blk_set), "%s %d", majmin, cfg->blk_rbps);
    ret = cgroup_set_value_string(blkio_controller, "blkio.throttle.read_bps_device", blk_set);
    if (ret)
        goto cg_out;

    memset(blk_set, 0, sizeof(blk_set));
    snprintf(blk_set, sizeof(blk_set), "%s %d", majmin, cfg->blk_wbps);
    ret = cgroup_set_value_string(blkio_controller, "blkio.throttle.write_bps_device", blk_set);
    if (ret)
        goto cg_out;
#endif
	
	// 2 
	// 2.1 create control path(/sys/fs/cgroup/cpu/vsendpoint)
	// 2.2 set value to control (/sys/fs/cgroup/cpu/vsendpoint/cpu.cfs_quota_us)
	ret = cgroup_create_cgroup(cg, 1);
    if (ret)
        goto cg_out;

	//3. add pid to cgroup, enabel cgroup
    ret = cgroup_attach_task_pid(cg, getpid());
    if (ret)
        goto cg_out;

    cgroup_free(&cg);

    return VS_OK;

cg_out:
    cgroup_free(&cg);
    return VS_ERR;
}
