#ifndef _STATISTICS_H_
#define _STATISTICS_H_

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/time.h>

#define STAT_AUDIT_TOP		10
//5min = 300000ms
#define STAT_TM_DIFF_MAX	900000
#define STAT_UP_DIFF		(5.0)

//1024*1024: 1MB
#define STAT_DISK_IO_DIFF	(1048576)

#define PROCDIR				"/proc/"
#define PROCSTATFILE		PROCDIR "/stat"
#define PROCMEMINFOFILE		PROCDIR "/meminfo"

#define STRSTARTWHITH(s, match) (strncmp((s),(match),strlen(match)) == 0)

#define TRYREAD(label, variable) if (STRSTARTWHITH(buffer, label) && sscanf(buffer + strlen(label), " %32llu kB", variable)) { break;}

//system mem
struct vs_stat_mem {
	unsigned long long int total_mem;
   	unsigned long long int used_mem;
   	unsigned long long int free_mem;
   	unsigned long long int shared_mem;
   	unsigned long long int buffers_mem;
   	unsigned long long int cached_mem;
   	unsigned long long int total_swap;
   	unsigned long long int used_swap;
   	unsigned long long int free_swap;
};

struct vs_process_io {

	unsigned long long io_rchar;
	unsigned long long io_wchar;
	unsigned long long io_syscr;
	unsigned long long io_syscw;
	unsigned long long io_read_bytes;
	unsigned long long io_write_bytes;
   	unsigned long long io_cancelled_write_bytes;
   	unsigned long long io_rate_read_time;
   	unsigned long long io_rate_write_time;   
   	float io_rate_read_bps;
   	float io_rate_write_bps;
};

struct vs_process_mem {
	long m_size;
	long m_resident;

	long m_share;
	long m_trs;
	long m_drs;
	long m_lrs;
	long m_dt;
};

struct vs_process_stat {
	char kernel_thread;

	char state;
	pid_t ppid;
	unsigned int pgrp;
	unsigned int session;
	unsigned int tty_nr;
	int tpgid;
	unsigned long int flags;
	unsigned long int minflt;
	unsigned long int majflt;
	long int priority;
	long int nice;
	long int nlwp;
	unsigned long long int time;
   

	unsigned long int cminflt;
   	unsigned long int cmajflt;
   	unsigned long long int utime;
   	unsigned long long int stime;
   	unsigned long long int cutime;
   	unsigned long long int cstime;
	unsigned long long starttime;
};

#define VS_PROCESS_HIDDEN_MOUNT	1
#define VS_PROCESS_HIDDEN_OTHER	2
#define VS_STAT_PATH_MAX		(128+1)
struct vs_process_data {
	struct vs_process_mem mem;
	struct vs_process_stat stat;
	struct vs_process_io io;

	char exe[VS_STAT_PATH_MAX];
	char cmdline[VS_STAT_PATH_MAX];
	char comm[VS_STAT_PATH_MAX];

	float percent_cpu;
	float percent_mem;
	unsigned long mem_kB;

	float percent_cpu_last;
	float percent_mem_last;
	unsigned long mem_kB_last;
   	float io_rate_read_bps_last;
   	float io_rate_write_bps_last;

	char is_hidden_process;
	char hidden_process_send;
	char hidden_process_mode;
	char update;
	char push2list;
	unsigned long long tm;
};

struct vs_stat_send_timestamp
{
	unsigned long long int cpu_tm;
	unsigned long long int mem_tm;
	unsigned long long int diski_tm;
	unsigned long long int disko_tm;
};

struct vs_audit_data {
	unsigned char tag;
	unsigned char len[2];
	unsigned char is_kernel;
	unsigned char rank;
	unsigned char percent[4];
	//exe len
	unsigned char exelen;
	//exe	
};

struct vs_audit_mem_data {
	unsigned char tag;
	unsigned char len[2];
	unsigned char is_kernel;
	unsigned char rank;
	unsigned char percent[4];
	unsigned char mem_kB[4];
	//exe len
	unsigned char exelen;
	//exe	
};

struct vs_audit_hidden_process_data {
	unsigned char tag;
	unsigned char len[2];
	unsigned char mode;
	//fake_process_len
	//fake_process
	//real_prcess_len
	//real_process
};


#define VS_STAT_DATA_MAX_LEN		((sizeof(struct vs_audit_data) + VS_STAT_PATH_MAX) * STAT_AUDIT_TOP)
#define VS_STAT_MEM_MAX_LEN			((sizeof(struct vs_audit_mem_data) + VS_STAT_PATH_MAX) * STAT_AUDIT_TOP)

#endif
