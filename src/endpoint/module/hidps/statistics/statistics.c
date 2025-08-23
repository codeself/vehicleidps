#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h> 
#include <unistd.h>
#include <fcntl.h>
#include <arpa/inet.h>

#include "vsbase.h"
#include "comm.h"
#include "cmdtag.h"
#include "vs_libev.h"
#include "statistics.h"
#include "linklist.h"
#include "hashtable.h"
#include "data_process.h"
#include "vs_queue_mng.h"

linked_list_t *list_stat = NULL;
static hashtable_t *ht_stat = NULL;
static ev_timer stat_timer;
static struct ev_loop *cur_loop;
static struct vs_stat_mem stat_mem;
static uint8_t cpu_num = 0;
static double jiffy = 0.0;
static double jiffytime = 0.0;
static unsigned long long int page_size_kb = 0;
static struct vs_stat_send_timestamp stat_send_tm;

static inline void vs_stat_sys_mem(const char *meminfo)
{
   char buffer[128];
   unsigned long long int swap_free = 0;
   unsigned long long int shmem = 0;
   unsigned long long int sreclaimable = 0;

	if (NULL == meminfo)
		return;

   FILE *fp = fopen(meminfo, "r");
   if (fp == NULL)
		return;
   
	while (fgets(buffer, 128, fp)) {

      switch (buffer[0]) {
      case 'M':
         TRYREAD("MemTotal:", (&(stat_mem.total_mem)))
         TRYREAD("MemFree:", (&(stat_mem.free_mem)))
         TRYREAD("MemShared:", (&(stat_mem.shared_mem)))
         break;
      case 'B':
         TRYREAD("Buffers:", (&(stat_mem.buffers_mem)))
         break;
      case 'C':
         TRYREAD("Cached:", (&(stat_mem.cached_mem)))
         break;
      case 'S':
         switch (buffer[1]) {
         case 'w':
            TRYREAD("SwapTotal:", (&(stat_mem.total_swap)))
            TRYREAD("SwapFree:", (&swap_free))
            break;
         case 'h':
            TRYREAD("Shmem:", (&shmem))
            break;
         case 'R':
            TRYREAD("SReclaimable:", (&sreclaimable))
            break;
         }
         break;
      }
   }

   stat_mem.used_mem = stat_mem.total_mem - stat_mem.free_mem;
   stat_mem.cached_mem = stat_mem.cached_mem + sreclaimable - shmem;
   stat_mem.used_swap = stat_mem.total_swap - swap_free;

   fclose(fp);
}


static void vs_process_io_stat(struct vs_process_io *io, const char* dirname, char* name, unsigned long long now)
{
	char filename[128] = {0};
   	char buffer[1024];
   	ssize_t buflen = 0;
   	char *buf = NULL;
   	char *line = NULL;
   	unsigned long long last_read = 0;
   	unsigned long long last_write = 0;

   	snprintf(filename, sizeof(filename), "%s/%s/io", dirname, name);
   	int fd = open(filename, O_RDONLY);
   	if (fd == -1) {
   	   io->io_rate_read_bps = -1;
   	   io->io_rate_write_bps = -1;
   	   io->io_rchar = -1LL;
   	   io->io_wchar = -1LL;
   	   io->io_syscr = -1LL;
   	   io->io_syscw = -1LL;
   	   io->io_read_bytes = -1LL;
   	   io->io_write_bytes = -1LL;
   	   io->io_cancelled_write_bytes = -1LL;
   	   io->io_rate_read_time = -1LL;
   	   io->io_rate_write_time = -1LL;
   	   return;
   	}
   	
   	buflen = read(fd, buffer, 1023);
   	close(fd);
   	
	if (buflen < 1)
		return;
   	
	buffer[buflen] = '\0';

	last_read = io->io_read_bytes;
   	last_write = io->io_write_bytes;
   	buf = buffer;
   	
	while ((line = strsep(&buf, "\n")) != NULL) {
   	   switch (line[0]) {
   	   case 'r':
   	      if (line[1] == 'c' && strncmp(line+2, "har: ", 5) == 0)
   	         io->io_rchar = strtoull(line+7, NULL, 10);
   	      else if (strncmp(line+1, "ead_bytes: ", 11) == 0) {
   	         io->io_read_bytes = strtoull(line+12, NULL, 10);
   	         io->io_rate_read_bps = 
   	            ((double)(io->io_read_bytes - last_read))/(((double)(now - io->io_rate_read_time))/1000);
   	         io->io_rate_read_time = now;
   	      }
   	      break;
   	   case 'w':
   	      if (line[1] == 'c' && strncmp(line+2, "har: ", 5) == 0)
   	         io->io_wchar = strtoull(line+7, NULL, 10);
   	      else if (strncmp(line+1, "rite_bytes: ", 12) == 0) {
   	         io->io_write_bytes = strtoull(line+13, NULL, 10);
   	         io->io_rate_write_bps = 
   	            ((double)(io->io_write_bytes - last_write))/(((double)(now - io->io_rate_write_time))/1000);
   	         io->io_rate_write_time = now;
   	      }
   	      break;
   	   case 's':
   	      if (line[4] == 'r' && strncmp(line+1, "yscr: ", 6) == 0) {
   	         io->io_syscr = strtoull(line+7, NULL, 10);
   	      } else if (strncmp(line+1, "yscw: ", 6) == 0) {
   	         io->io_syscw = strtoull(line+7, NULL, 10);
   	      }
   	      break;
   	   case 'c':
   	      if (strncmp(line+1, "ancelled_write_bytes: ", 22) == 0) {
   	        io->io_cancelled_write_bytes = strtoull(line+23, NULL, 10);
   	     }
   	   }
   	}

}


static char vs_read_process_statm(struct vs_process_mem *pmem, const char *dirname, const char *name)
{
	FILE *fp = NULL;	
	char filename[128] = {0};
	char buff[2048] = {0};
	char *p = NULL;
	size_t read_size = 0;

	if (NULL == pmem || NULL == dirname || NULL == name)
		return VS_ERR; 

	snprintf(filename, sizeof(filename), "%s/%s/statm", dirname, name);
	fp = fopen(filename, "r");
	if (NULL == fp)
		return VS_ERR;

	read_size = fread(buff, 1, sizeof(buff), fp);	
	fclose(fp);
	
	p = buff;
	errno = 0;

	pmem->m_size = strtol(p, &p, 10); if (*p == ' ') p++;
	pmem->m_resident = strtol(p, &p, 10); if (*p == ' ') p++;
	pmem->m_share = strtol(p, &p, 10); if (*p == ' ') p++;
	pmem->m_trs = strtol(p, &p, 10); if (*p == ' ') p++;
	pmem->m_lrs = strtol(p, &p, 10); if (*p == ' ') p++;
	pmem->m_drs = strtol(p, &p, 10); if (*p == ' ') p++;
	pmem->m_dt = strtol(p, &p, 10);

	if (errno)
		return VS_ERR;
	else
		return VS_OK;
}

static inline unsigned long long process_adjust_time(unsigned long long t)
{
	if(0.0 == jiffy)
		jiffy = sysconf(_SC_CLK_TCK);

	if (0.0 == jiffytime)
		jiffytime = 1.0 / jiffy;

	return (unsigned long long) t * jiffytime * 100;
}

static char vs_read_process_stat(struct vs_process_stat *stat, const char *dirname, const char *name)
{
	int i = 0;
	char path[64] = {0};	
	FILE *fp = NULL;
	char buff[2048] = {0};
	size_t read_sz = 0;
	char *item = NULL;

	if (NULL == stat
		|| NULL == dirname
		|| NULL == name)
		return VS_ERR;

	snprintf(path, sizeof(path), "%s/%s/stat", dirname, name);	
	fp = fopen(path, "r");
	if (NULL == fp)
		return VS_ERR;	
	
	read_sz = fread(buff, 1, sizeof(buff), fp);
	fclose(fp);
	if (read_sz <= 0)
		return VS_ERR;

	buff[sizeof(buff) - 1] = 0;

	item = strrchr(buff, ')');
	if (NULL == item)
		return VS_ERR;	

	item += 2;
	stat->state = item[0];

   	item += 2;
   	stat->ppid = strtol(item, &item, 10);

   	item += 1;
   	stat->pgrp = strtoul(item, &item, 10);

   	item += 1;
   	stat->session = strtoul(item, &item, 10);

   	item += 1;
   	stat->tty_nr = strtoul(item, &item, 10);

   	item += 1;
   	stat->tpgid = strtol(item, &item, 10);

   	item += 1;
   	stat->flags = strtoul(item, &item, 10);

   	item += 1;
   	stat->minflt = strtoull(item, &item, 10);

   	item += 1;
   	stat->cminflt = strtoull(item, &item, 10);

   	item += 1;
   	stat->majflt = strtoull(item, &item, 10);

   	item += 1;
   	stat->cmajflt = strtoull(item, &item, 10);

   	item += 1;
   	stat->utime = process_adjust_time(strtoull(item, &item, 10));

   	item += 1;
   	stat->stime = process_adjust_time(strtoull(item, &item, 10));

   	item += 1;
   	stat->cutime = process_adjust_time(strtoull(item, &item, 10));

   	item += 1;
   	stat->cstime = process_adjust_time(strtoull(item, &item, 10));

   	item += 1;
   	stat->priority = strtol(item, &item, 10);

   	item += 1;
   	stat->nice = strtol(item, &item, 10);

   	item += 1;
   	stat->nlwp = strtol(item, &item, 10);

   	item += 1;
   	item = strchr(item, ' ')+1;
   	stat->starttime = strtoll(item, &item, 10);
	   	
   	stat->time = stat->utime + stat->stime;

	return VS_OK;
}

//dirname is PROCDIR. end with '/' 
static char vs_stat_procee_hidden_mode(const char *dirname, const char *process_id_str)
{
	FILE *fp = NULL;
	char buff[2048] = {0};
	char mode = VS_PROCESS_HIDDEN_OTHER; 
	char path[64] = {0};

	//dirname is PROCDIR. end with '/' 
	snprintf(path, sizeof(path), "%s%s", dirname, process_id_str);

	fp = fopen("/proc/mounts", "r");
	if (NULL == fp)
		return mode;

	while (fgets(buff, sizeof(buff), fp)) {
        if (buff[strlen(buff) - 1] == '\n')
            buff[strlen(buff) - 1] = '\0';

		if (strstr(buff, path)) {
			mode = VS_PROCESS_HIDDEN_MOUNT;
			break;
		}
	}

	fclose(fp);

	return mode;	
}

static void vs_clear_unprint_char(char *str, size_t len)
{
	int i = 0;

	for (i = 0; i < len; i++)
		if (str[i] < 31 || str[i] == 127)
			str[i] = 0;
}

static char vs_stat_hidden_ignore(char *cmdline)
{
#define VS_IGNORE_BASH	7
	int i = 0;
	char buff[128] = {0};
	char *target[VS_IGNORE_BASH] = {"bash", "sh", "dash", "csh", "tcsh", "ksh", "zsh"};
	char *last_slash = NULL;
	struct stat file_stat;

	if (NULL == cmdline)
		return 0;

	if (0 == lstat(cmdline, &file_stat))
		if (S_ISLNK(file_stat.st_mode))
			return 0;
	
	last_slash = strrchr(cmdline, '/');
	if (NULL == last_slash)
		return 1;

	if ((last_slash - cmdline) <= 1)
		return 0;

	last_slash += 1;
	snprintf(buff, sizeof(buff), "%s", last_slash);
	for (i = 0; i < VS_IGNORE_BASH; i++) 
		if (strlen(buff) == strlen(target[i]) && (0 == strncmp(buff, target[i], strlen(buff))))
			return 0;	

	return 1;
}

static char vs_read_process_exe(const char *dirname, const char *process_id_str,
								char *exe, size_t max_len, char *kf,
								char *cmdline, size_t cmdline_max_len,
								char *comm, size_t comm_max_len,
								char *is_hidden_process, char *hidden_mode)
{
	int i = 0;
	char proc[128] = {0};
	char link_to[1024] = {0};
	size_t len = 0;
	char *p = NULL;
	FILE *fp = NULL;

	//default userspace process
	*kf = 0;

	snprintf(proc, sizeof(proc), "%s/%s/cmdline", dirname, process_id_str);
	fp = fopen(proc, "r");
	if (NULL == fp)
		return VS_ERR;
	len = fread(link_to, 1, (sizeof(link_to) - 1), fp);
	if (len <= 0)
		*kf = 1;
	else
		memcpy(cmdline, link_to, strlen(link_to));
	fclose(fp);

	memset(proc, 0, sizeof(proc));
	memset(link_to, 0, sizeof(link_to));
	snprintf(proc, sizeof(proc), "%s/%s/comm", dirname, process_id_str);
	fp = fopen(proc, "r");
	if (NULL == fp)
		return VS_ERR;
	len = fread(link_to, 1, sizeof(link_to), fp);
	if (len <= 0) {
		fclose(fp);
		return VS_ERR;
	}
	fclose(fp);

	//hidden process
	vs_clear_unprint_char(link_to, strlen(link_to));
	if (0 == *kf && vs_stat_hidden_ignore(cmdline) && NULL == strstr((const char *)cmdline, (const char *)link_to)) {
		memcpy(comm, link_to, strlen(link_to));
		*is_hidden_process = 1;
		*hidden_mode = vs_stat_procee_hidden_mode(dirname, process_id_str); 
	}

	if (0 == *kf) {
		//userspace process
		memset(proc, 0, sizeof(proc));
		memset(link_to, 0, sizeof(link_to));
		snprintf(proc, sizeof(proc), "%s/%s/exe", dirname, process_id_str);
		len = readlink(proc, link_to, sizeof(link_to)-1);
		if (len < 0)
			return VS_ERR;
	}

	for (i = 0; i < len; i++)
		if (link_to[i] < 31 || link_to[i] == 127)
			link_to[i] = 0;	

	len = strlen(link_to);
	if (len <= max_len) {
		memcpy((void *)exe, (void *)link_to, len);
	} else {
		p = (link_to + (len - 1)) - (max_len - 1);
		memcpy((void *)exe, (void *)p, max_len);
	}

	return VS_OK;
}

static inline void vs_read_process_proc(const char *dirname, const char *process_id_str, double period, unsigned long long now)
{
	size_t exe_len = 0; 
	char exe[VS_STAT_PATH_MAX] = {0};
	char cmdline[VS_STAT_PATH_MAX] = {0};
	char comm[VS_STAT_PATH_MAX] = {0};
	struct vs_process_data *ps = NULL;
	float percent_cpu = 0.0;
	unsigned long long int lasttimes = 0;
	char kernel_pthread_flag = 0;
	char is_hidden_process = 0;
	char hidden_mode = 0;

	if (NULL == dirname
		|| NULL == process_id_str
		|| period <= 0.001)
		return;

	if (vs_read_process_exe(dirname, process_id_str, 
							(char *)exe, (sizeof(exe) - 1),
							&kernel_pthread_flag,
							(char *)cmdline, (sizeof(cmdline) - 1),
							(char *)comm, (sizeof(comm) - 1),
							&is_hidden_process, &hidden_mode))
		return;
	
	exe_len = strlen(exe);
	ps = (struct vs_process_data *)ht_get(ht_stat, (void *)process_id_str, strlen(process_id_str), NULL);
	if (NULL == ps) {
		ps = malloc(sizeof(struct vs_process_data));
		if (NULL == ps)
			return;

		memset(ps, 0, sizeof(struct vs_process_data));
		ht_set(ht_stat, (void *)process_id_str, strlen(process_id_str), (void *)ps, sizeof(struct vs_process_data));
		memcpy(ps->exe, exe, exe_len);
		memcpy(ps->cmdline, cmdline, strlen(cmdline));
		memcpy(ps->comm, comm, strlen(comm));
	}

	ps->hidden_process_mode = hidden_mode; 
	ps->is_hidden_process = is_hidden_process;
	ps->update = 1;

	if (0 == ps->push2list) {
		list_push_value(list_stat, ps);
		ps->push2list = 1;
	}	

    lasttimes = (ps->stat.utime + ps->stat.stime);

	//process mem
	if (vs_read_process_statm(&(ps->mem), dirname, process_id_str))
		return;

	//process cpu
	if (vs_read_process_stat(&(ps->stat), dirname, process_id_str))
		return;

	//process io 
	vs_process_io_stat(&(ps->io), dirname, (char *)process_id_str, now);

	ps->stat.kernel_thread = kernel_pthread_flag; 
	percent_cpu = (ps->stat.utime + ps->stat.stime - lasttimes) / period * 100.0;
	if (percent_cpu < 0.0)
		ps->percent_cpu = 0.0;
	else if (percent_cpu > (cpu_num * 100.0))
		ps->percent_cpu = cpu_num * 100.0;
	else
		ps->percent_cpu = percent_cpu;	

	ps->mem_kB = ps->mem.m_resident * page_size_kb;
	ps->percent_mem = ps->mem_kB / (float)(stat_mem.total_mem);

#if 0
	printf("[%s %d] process = %s, pid = %s, ps->percent_cpu = %f, ps->percent_mem = %f, ps->mem_kB = %lu, %f, %f\n",
				__func__, __LINE__, ps->exe, process_id_str, ps->percent_cpu, ps->percent_mem, ps->mem_kB,
				ps->io.io_rate_read_bps, ps->io.io_rate_write_bps);
#endif	
}

static int vs_list_stat_comp_cpu(void *v1, void *v2)
{
	if (((struct vs_process_data *)(v1))->percent_cpu >=
		((struct vs_process_data *)(v2))->percent_cpu)
		return 1;
	else 
		return -1;
}

static int vs_list_stat_comp_mem(void *v1, void *v2)
{
	if (((struct vs_process_data *)(v1))->percent_mem >=
		((struct vs_process_data *)(v2))->percent_mem)
		return 1;
	else 
		return -1;
}

static int vs_list_stat_comp_diski(void *v1, void *v2)
{
	if (((struct vs_process_data *)(v1))->io.io_rate_read_bps >=
		((struct vs_process_data *)(v2))->io.io_rate_read_bps)
		return 1;
	else 
		return -1;
}


static int vs_list_stat_comp_disko(void *v1, void *v2)
{
	if (((struct vs_process_data *)(v1))->io.io_rate_write_bps >=
		((struct vs_process_data *)(v2))->io.io_rate_write_bps)
		return 1;
	else 
		return -1;
}

static void vs_send_stat_cpu(unsigned long long int now)
{
	char flag = 0;
	int i = 0;
	size_t len = 0;
	struct vs_process_data *ps = NULL; 
	char buff[VS_STAT_DATA_MAX_LEN] = {0};
	uint16_t total_data_len = 0;
	struct vs_audit_data *tlv = NULL;
	static uint8_t stat_cpu_first = 1;
	static unsigned long long int cpu_send_timestamp = 0;
	
	if (NULL == list_stat)
		return;

	len = list_count(list_stat);
	
	for (i = 0; (i < STAT_AUDIT_TOP && i < len); i++) {
		ps = (struct vs_process_data *)(list_pick_value(list_stat, i));
		if (NULL == ps)
			continue;

		if (ps->percent_cpu > ((ps->percent_cpu_last) + STAT_UP_DIFF))
			flag = 1;
		
		if (stat_cpu_first) {
			flag = 1;
			stat_cpu_first = 0;
		}
	
		if (flag)
			break;
	}

	if (now - cpu_send_timestamp > (2 * STAT_TM_DIFF_MAX))
		flag = 1;

	if (0 == flag)
		return;
	
	for (i = 0; (i < STAT_AUDIT_TOP && i < len); i++) {
		ps = (struct vs_process_data *)(list_pick_value(list_stat, i));
		if (NULL == ps)
			continue;

		tlv = (struct vs_audit_data *)(buff + total_data_len);
		tlv->tag = HIDPS_CPU_PERCENT_TAG;
		
		*(uint16_t *)(tlv->len) = sizeof(struct vs_audit_data) - sizeof(struct vs_msg_tl) + strlen(ps->exe);
		*(uint16_t *)(tlv->len) = htons(*(uint16_t *)(tlv->len));

		tlv->is_kernel = ps->stat.kernel_thread;

		tlv->rank = (i + 1);

		memcpy((void *)(tlv->percent), (const void *)(&(ps->percent_cpu)), sizeof(tlv->percent));
		*(uint32_t *)(tlv->percent) = htonl(*(uint32_t *)(tlv->percent));

		tlv->exelen = strlen(ps->exe);
	
		memcpy((void *)(buff + total_data_len + sizeof(struct vs_audit_data)), (const void *)(ps->exe), tlv->exelen);
		
		total_data_len += (sizeof(struct vs_audit_data) + tlv->exelen);

		//update last diff obj
		ps->percent_cpu_last = ps->percent_cpu;
		ps->tm = now;	
	}

	cpu_send_timestamp = now;

	send_process(HIDPS_EVENT_CMD, buff, total_data_len, 0);
}

static void vs_send_stat_mem(unsigned long long int now)
{
	char flag = 0;
	int i = 0;
	size_t len = 0;
	struct vs_process_data *ps = NULL; 
	char buff[VS_STAT_MEM_MAX_LEN] = {0};
	uint16_t total_data_len = 0;
	struct vs_audit_mem_data *tlv = NULL;
	static uint8_t stat_mem_first = 1;
	static unsigned long long int mem_send_timestamp = 0;

	if (NULL == list_stat)
		return;

	len = list_count(list_stat);
	
	for (i = 0; (i < STAT_AUDIT_TOP && i < len); i++) {
		ps = (struct vs_process_data *)(list_pick_value(list_stat, i));
		if (NULL == ps)
			continue;

		if (ps->percent_mem > ((ps->percent_mem_last) + STAT_UP_DIFF))
			flag = 1;
		
		if (stat_mem_first) {	
			flag = 1;
			stat_mem_first = 0;
		}

		if (flag)
			break;
	}

	if (now - mem_send_timestamp > (2 * STAT_TM_DIFF_MAX))
		flag = 1;

	if (0 == flag)
		return;

	for (i = 0; (i < STAT_AUDIT_TOP && i < len); i++) {
		ps = (struct vs_process_data *)(list_pick_value(list_stat, i));
		if (NULL == ps)
			continue;
		
		tlv = (struct vs_audit_mem_data *)(buff + total_data_len);
		tlv->tag = HIDPS_MEM_PERCENT_TAG;
		
		*(uint16_t *)(tlv->len) = sizeof(struct vs_audit_mem_data) - sizeof(struct vs_msg_tl) + strlen(ps->exe);
		*(uint16_t *)(tlv->len) = htons(*(uint16_t *)(tlv->len));

		tlv->is_kernel = ps->stat.kernel_thread;

		tlv->rank = (i + 1);

		memcpy((void *)(tlv->percent), (const void *)(&(ps->percent_mem)), sizeof(tlv->percent));
		*(uint32_t *)(tlv->percent) = htonl(*(uint32_t *)(tlv->percent));

		*(uint32_t *)(tlv->mem_kB) = htonl(ps->mem_kB);

		tlv->exelen = strlen(ps->exe);
		
		memcpy((void *)(buff + total_data_len + sizeof(struct vs_audit_mem_data)), (const void *)(ps->exe), tlv->exelen);
		
		total_data_len += (sizeof(struct vs_audit_mem_data) + tlv->exelen);	
		
		//update last diff obj
		ps->percent_mem_last = ps->percent_mem;
		ps->tm = now;	
	}

	mem_send_timestamp = now;	

	send_process(HIDPS_EVENT_CMD, buff, total_data_len, 0);

}

static void vs_send_stat_diski(unsigned long long int now)
{
	char flag = 0;
	int i = 0;
	size_t len = 0;
	struct vs_process_data *ps = NULL; 
	char buff[VS_STAT_DATA_MAX_LEN] = {0};
	uint16_t total_data_len = 0;
	struct vs_audit_data *tlv = NULL;	
	static uint8_t stat_diski_first = 1;
	static unsigned long long int diski_send_timestamp = 0;

	if (NULL == list_stat)
		return;

	len = list_count(list_stat);
	
	for (i = 0; (i < STAT_AUDIT_TOP && i < len); i++) {
		ps = (struct vs_process_data *)(list_pick_value(list_stat, i));
		if (NULL == ps)
			continue;
		if (ps->io.io_rate_read_bps > ((ps->io_rate_read_bps_last) + STAT_DISK_IO_DIFF))
			flag = 1;
		
		if (stat_diski_first) {
			flag = 1;
			stat_diski_first = 0;
		}

		if (flag)
			break;
	}

	if (now - diski_send_timestamp > (2 * STAT_TM_DIFF_MAX))
		flag = 1;

	if (0 == flag)
		return;

	for (i = 0; (i < STAT_AUDIT_TOP && i < len); i++) {
		ps = (struct vs_process_data *)(list_pick_value(list_stat, i));
		if (NULL == ps)
			continue;
		tlv = (struct vs_audit_data *)(buff + total_data_len);
		tlv->tag = HIDPS_DISKI_PERCENT_TAG;
		
		*(uint16_t *)(tlv->len) = sizeof(struct vs_audit_data) - sizeof(struct vs_msg_tl) + strlen(ps->exe);
		*(uint16_t *)(tlv->len) = htons(*(uint16_t *)(tlv->len));

		tlv->is_kernel = ps->stat.kernel_thread;

		tlv->rank = (i + 1);

		memcpy((void *)(tlv->percent), (const void *)(&(ps->io.io_rate_read_bps)), sizeof(tlv->percent));
		*(uint32_t *)(tlv->percent) = htonl(*(uint32_t *)(tlv->percent));

		tlv->exelen = strlen(ps->exe);
		
		memcpy((void *)(buff + total_data_len + sizeof(struct vs_audit_data)), (const void *)(ps->exe), tlv->exelen);
		
		total_data_len += (sizeof(struct vs_audit_data) + tlv->exelen);

		//update last diff obj
		ps->io_rate_read_bps_last = ps->io.io_rate_read_bps;
		ps->tm = now;	
	}

	diski_send_timestamp = now;

	send_process(HIDPS_EVENT_CMD, buff, total_data_len, 0);

}

static void vs_send_stat_disko(unsigned long long int now)
{
	char flag = 0;
	int i = 0;
	size_t len = 0;
	struct vs_process_data *ps = NULL; 
	char buff[VS_STAT_DATA_MAX_LEN] = {0};
	uint16_t total_data_len = 0;
	struct vs_audit_data *tlv = NULL;	
	static uint8_t stat_disko_first = 1;
	static unsigned long long int disko_send_timestamp = 0;

	if (NULL == list_stat)
		return;

	len = list_count(list_stat);
	
	for (i = 0; (i < STAT_AUDIT_TOP && i < len); i++) {
		ps = (struct vs_process_data *)(list_pick_value(list_stat, i));
		if (NULL == ps)
			continue;

		if (ps->io.io_rate_write_bps > ((ps->io_rate_write_bps_last) + STAT_DISK_IO_DIFF))
			flag = 1;
		
		if (stat_disko_first) {
			flag = 1;
			stat_disko_first = 0;
		}

		if (flag)
			break;
	}

	if (now - disko_send_timestamp > (2 * STAT_TM_DIFF_MAX))
		flag = 1;

	if (0 == flag)
		return;

	for (i = 0; (i < STAT_AUDIT_TOP && i < len); i++) {
		ps = (struct vs_process_data *)(list_pick_value(list_stat, i));
		if (NULL == ps)
			continue;
		
		tlv = (struct vs_audit_data *)(buff + total_data_len);
		tlv->tag = HIDPS_DISKO_PERCENT_TAG;
		
		*(uint16_t *)(tlv->len) = sizeof(struct vs_audit_data) - sizeof(struct vs_msg_tl) + strlen(ps->exe);
		*(uint16_t *)(tlv->len) = htons(*(uint16_t *)(tlv->len));

		tlv->is_kernel = ps->stat.kernel_thread;

		tlv->rank = (i + 1);

		memcpy((void *)(tlv->percent), (const void *)(&(ps->io.io_rate_write_bps)), sizeof(tlv->percent));
		*(uint32_t *)(tlv->percent) = htonl(*(uint32_t *)(tlv->percent));

		tlv->exelen = strlen(ps->exe);
		
		memcpy((void *)(buff + total_data_len + sizeof(struct vs_audit_data)), (const void *)(ps->exe), tlv->exelen);
		
		total_data_len += (sizeof(struct vs_audit_data) + tlv->exelen);

		//update last diff obj
		ps->io_rate_write_bps_last = ps->io.io_rate_write_bps;
		ps->tm = now;	
	}

	disko_send_timestamp = now;

	send_process(HIDPS_EVENT_CMD, buff, total_data_len, 0);

}

static int vs_hidden_process_item_handler(void *item, size_t idx, void *user)
{
	unsigned char *cache = NULL;
	unsigned char buff[512] = {0};
	struct vs_process_data *ps = (struct vs_process_data *)item;
	struct vs_audit_hidden_process_data *data = NULL;
	uint16_t str_len = 0;
	uint16_t data_len = 0;

	if (NULL == item)
		return 1;
	
	if (0 == ps->is_hidden_process
		|| ps->hidden_process_send)
		return 1;

	data = (struct vs_audit_hidden_process_data *)buff;
	data->tag = HIDPS_HIDDEN_PROCESS_TAG;
	//"mode" size
	*(uint16_t *)(data->len) = 1;
	data->mode = ps->hidden_process_mode;

	str_len = strlen(ps->cmdline);
	if (str_len >= VS_STAT_PATH_MAX)
		return 1;
	cache = buff + sizeof(struct vs_audit_hidden_process_data);
	*cache = str_len;
	cache += 1;
	memcpy(cache, ps->cmdline, str_len);
	*(uint16_t *)(data->len) += 1;
	*(uint16_t *)(data->len) += str_len;

	cache += str_len;
	str_len = strlen(ps->exe);
	if (str_len >= VS_STAT_PATH_MAX)
		return 1;
	*cache = str_len;
	cache += 1;
	memcpy(cache, ps->exe, str_len);
	*(uint16_t *)(data->len) += 1;
	*(uint16_t *)(data->len) += str_len;

	//tag + len = 3 bytes
	data_len = *(uint16_t *)(data->len) + 3;
	
	send_process(HIDPS_EVENT_CMD, buff, data_len, 0);

	ps->hidden_process_send = 1;

	return 0;
}

static void vs_send_stat_hidden_process()
{
	list_foreach_value(list_stat, vs_hidden_process_item_handler, NULL);
}

static void vs_send_stat_data(unsigned long long int now)
{
	list_sort(list_stat, vs_list_stat_comp_cpu);
	vs_send_stat_cpu(now);		
		
	list_sort(list_stat, vs_list_stat_comp_mem);
	vs_send_stat_mem(now);

	list_sort(list_stat, vs_list_stat_comp_diski);
	vs_send_stat_diski(now);
	
	list_sort(list_stat, vs_list_stat_comp_disko);
	vs_send_stat_disko(now);

	vs_send_stat_hidden_process();
}

static inline void vs_stat_process(const char *dirname, double period)
{
	struct timeval tv;
	char *name = NULL;
	DIR *dir = NULL;
	struct dirent *entry = NULL;
	unsigned long long int now = 0;

	gettimeofday(&tv, NULL);
	now = tv.tv_sec*1000LL+tv.tv_usec/1000LL;

	dir = opendir(dirname);
	if (NULL == dir)
		return;
	
	while (NULL != (entry = readdir(dir))) {
		name = entry->d_name;

		//skip no-number dir	
		if (name[0] < '0' || name[0] > '9')
			continue;

		vs_read_process_proc(dirname, name, period, now);
	}

	closedir(dir);

	vs_send_stat_data(now);
}

static double vs_get_cpu_period(const char *stat)
{
	FILE *fp = NULL;
	char *success = NULL;
	double period = 0.0; 
	char buffer[4096 + 1] = {0};
	unsigned long long int totaltime = 0;
	static unsigned long long int totaltime_cache = 1;
	static unsigned long long int total_period = 1;
	unsigned long long int usertime, nicetime, systemtime, idletime;
	unsigned long long int ioWait, irq, softIrq, steal, guest, guestnice;
    unsigned long long int systemalltime = 0;
    unsigned long long int virtalltime = 0;
    unsigned long long int idlealltime = 0;
 
	ioWait = irq = softIrq = steal = guest = guestnice = 0;

	if (NULL == stat)
		return 0.0;

	fp = fopen(stat, "r");
	if (fp == NULL)
		return 0.0;

	success = fgets(buffer, sizeof(buffer), fp);
	if (NULL == success) {
		fclose(fp);
		return 0.0;
	}

	sscanf(buffer, "cpu  %16llu %16llu %16llu %16llu %16llu %16llu %16llu %16llu %16llu %16llu",
						&usertime, &nicetime, &systemtime, &idletime,
						&ioWait, &irq, &softIrq, &steal,
						&guest, &guestnice);

	fclose(fp);

	
    usertime = usertime - guest;
    nicetime = nicetime - guestnice;
	
    systemalltime = systemtime + irq + softIrq;
    virtalltime = guest + guestnice;
    idlealltime = idletime + ioWait;
    totaltime = usertime + nicetime + systemalltime + idlealltime + steal + virtalltime;
	if (totaltime > totaltime_cache) {
		total_period = totaltime - totaltime_cache;
	} else {
		total_period = 0;
	}

	totaltime_cache = totaltime;

	return (double)(total_period/cpu_num);	
}

/*
 * return value define see: linklist.h
 * typedef int (*item_handler_t)(void *item, size_t idx, void *user)
*/
static int vs_list_item_handler(void *item, size_t idx, void *user)
{
	if (NULL == item || NULL == user)
		return 1;

	if (item == user)
		return -2;

	return 1;
}

static void vs_delete_item_from_list(void *item)
{
	list_foreach_value(list_stat, vs_list_item_handler, item);
}

ht_iterator_status_t vs_free_process_data(hashtable_t *table, void *value, size_t vlen, void *user)
{
	struct vs_process_data *ps = (struct vs_process_data *)value;	

	if (NULL == value)
		return HT_ITERATOR_REMOVE;

	if (0 == ps->update) {
		//first delete it from list, hashtable free it
		vs_delete_item_from_list(value); 
		return HT_ITERATOR_REMOVE;	
	} else {
		ps->update = 0;
	}

	return HT_ITERATOR_CONTINUE;	
}

static void vs_free_exited_process_data()
{
	if (ht_stat)
		ht_foreach_value(ht_stat, vs_free_process_data, NULL);
}

static void vs_statistics(EV_P_ ev_timer *w, int revents)
{
	double period = 0.0;

	vs_free_exited_process_data();

	vs_stat_sys_mem(PROCMEMINFOFILE);
	
	period = vs_get_cpu_period(PROCSTATFILE);
	if (period < 0.001)
		return;

	vs_stat_process(PROCDIR, period);
}

static void vs_stat_cpu_num(const char *stat)
{
	int cpus = 0;
	char buff[4096 + 1];
	FILE *fp = NULL;

	if (NULL == stat)
		return;
	
	fp = fopen(stat, "r");
	if (NULL == fp)
		return;
   
	do {
		if (fgets(buff, sizeof(buff), fp)) {
			if (STRSTARTWHITH(buff, "cpu"))
				cpus++;
			
			if (STRSTARTWHITH(buff, "btime"))
				break;
		}
	} while(true);
   
	fclose(fp);

	if (cpus >= 1)
		cpu_num = cpus - 1;
	else 
		cpu_num = 1;
} 

void vs_calc_page_size_kb()
{
	page_size_kb = sysconf(_SC_PAGESIZE)/1024;
}

int vs_stat_init()
{
	memset(&stat_send_tm, 0, sizeof(struct vs_stat_send_timestamp));

	cur_loop = vs_libev_get_loop();
	
	ht_stat = ht_create(128, 0, free);
	if (NULL == ht_stat)
		return VS_ERR;
	
    list_stat = list_create();
	if (NULL == list_stat) {
		ht_destroy(ht_stat);
		ht_stat = NULL;
		return VS_ERR;
	}

	vs_calc_page_size_kb();

	vs_stat_cpu_num(PROCSTATFILE);

	ev_timer_init(&stat_timer, vs_statistics, 3.0, 30);
	ev_timer_start(cur_loop, &stat_timer);

    return VS_OK; 
}
