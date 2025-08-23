#include "comm.h"

#if VS_NIDPS_BLUETOOTH_ENABLE
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <errno.h>

#include "srwc.h"
#include "bluetooth.h"

#include "vs_libev.h"
#include "cmdtag.h"
#include "data_process.h"
#include "data_deduplication.h"

#define VS_HCI_INIT_OK  0
#define VS_HCI_INIT_ERR 1

#define MAX_INDEX		16
#define HCI_DEV_NONE    0xffff

#define BTSNOOP_OPCODE_COMMAND_PKT  2
#define BTSNOOP_OPCODE_EVENT_PKT    3

#define HCI_MAX_EVENT_SIZE			1500

static int vs_hci_sock = -1;
static struct ev_io vs_hci_watcher;
static struct ev_loop *hci_loop = NULL;

static int vs_hci_socket_create();

struct mgmt_hdr {
	uint16_t opcode;
	uint16_t index;
	uint16_t len;
} __packed;
#define MGMT_HDR_SIZE   6

typedef struct {
	uint16_t	opcode;		/* OCF & OGF */
	uint8_t		plen;
} __attribute__ ((packed))	hci_command_hdr;


#define VS_BLUETOOTH_MAGIC_DATA		0x4a7f3e3d9c0b5a86
struct vs_bluetooth_dedupkey {
	uint8_t magic[8];
	uint8_t opcode[2];
};

struct vs_bluetooth_dedupdata {
	uint8_t first_time[8];
	uint8_t start_time[8];
	uint8_t end_time[8];
	uint16_t times;
};

struct sockaddr_hci {
	sa_family_t	hci_family;
	unsigned short	hci_dev;
	unsigned short  hci_channel;
};
#define HCI_DEV_NONE	0xffff

#define HCI_CHANNEL_RAW		0
#define HCI_CHANNEL_USER	1
#define HCI_CHANNEL_MONITOR	2
#define HCI_CHANNEL_CONTROL	3
#define HCI_CHANNEL_LOGGING	4


static void vs_bluetooth_audit_dedup_reset(struct vs_bluetooth_dedupdata *btdd)
{
	if (NULL == btdd)
		return;

	*(uint64_t *)(btdd->start_time) = *(uint64_t *)(btdd->end_time);
	memset(btdd->end_time, 0, sizeof(btdd->end_time));

	btdd->times = 0;
}

static void vs_bluetooth_audit_data_callback(void *key, size_t klen, void *data, size_t dlen)
{
	uint8_t *pu8 = NULL;
	uint64_t utime = 0;
	struct timeval time;
	uint16_t data_len = 0;
	uint8_t audit_data[1024] = {0};
	struct vs_msg_tl *tl = NULL;
	uint16_t *out_l = NULL;
	struct vs_bluetooth_dedupkey *btdk = (struct vs_bluetooth_dedupkey *)key;
	struct vs_bluetooth_dedupdata *btdd = (struct vs_bluetooth_dedupdata *)data;

	if (NULL == key || klen != sizeof(struct vs_bluetooth_dedupkey)
		|| NULL == data || dlen != sizeof(struct vs_bluetooth_dedupdata))
		return;

	if (0 == btdd->times)
		return;

	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_BLUETOOTH_TAG;
	out_l = (uint16_t *)(tl->len); 
	data_len = sizeof(struct vs_msg_tl);

	pu8 = (uint8_t *)(&audit_data[data_len]);
	utime = *((uint64_t *)btdd->first_time);
	*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
	data_len += sizeof(btdd->first_time);

	//cache in network order
	*(uint16_t *)(&(audit_data[data_len])) = *(uint16_t*)(btdk->opcode);
	data_len += sizeof(uint16_t);

	//dupdata 
	pu8 = (uint8_t *)(&audit_data[data_len]);
	utime = *((uint64_t *)btdd->start_time);
	*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
	data_len += sizeof(btdd->start_time);

	pu8 = (uint8_t *)(&audit_data[data_len]);
	utime = *((uint64_t *)btdd->end_time);
	*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
	data_len += sizeof(btdd->end_time);

	pu8 = (uint8_t *)(&audit_data[data_len]);
	*((uint16_t *)pu8) = htons(btdd->times);
	data_len += sizeof(btdd->times);

	*out_l = htons(data_len - sizeof(struct vs_msg_tl));

	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);
}

/* 0: send to vsoc */
static uint8_t vs_bluetooth_audit_data_dedup(struct vs_bluetooth_dedupkey dedup_key,
											struct vs_bluetooth_dedupdata **rt_btdd,
											uint64_t *first_time)
{
	uint64_t utime = 0;
	struct timeval time;
	void *value = NULL;
	struct vs_bluetooth_dedupdata *btdd = NULL;

	gettimeofday(&time, NULL);
	utime = time.tv_sec * 1000 + time.tv_usec/1000;

	value = data_dedup_ht_get((void *)(&dedup_key), sizeof(struct vs_bluetooth_dedupkey));
	if (NULL == value) {
		value = data_dedup_malloc(sizeof(struct vs_bluetooth_dedupdata), vs_bluetooth_audit_data_callback);
		if (NULL == value)
			return 0;

		btdd = (struct vs_bluetooth_dedupdata *)value;
		btdd->times = 0;

		*(uint64_t *)(btdd->start_time) = utime;
		*(uint64_t *)(btdd->first_time) = utime;
		*first_time = utime;
		
		data_dedup_ht_set((void *)(&dedup_key), sizeof(struct vs_bluetooth_dedupkey),
							value, sizeof(struct vs_bluetooth_dedupdata));

		return 0;
	}

	data_dedup_active(value);

	btdd = (struct vs_bluetooth_dedupdata *)value;
	/* vs_bluetooth_audit_dedup_reset(). recount*/
	if (0 == *(uint64_t *)(btdd->start_time)) {
		*(uint64_t *)(btdd->start_time) = utime;
		*first_time = *(uint64_t *)(btdd->first_time);
		return 0;
	}

	btdd->times += 1;

	*first_time = *(uint64_t *)(btdd->first_time);	
	*rt_btdd = btdd;

	if (utime > (*(uint64_t *)(btdd->start_time) + VS_SRCW_INTERVAL_TIME*1000)) {
		*(uint64_t *)(btdd->end_time) = utime;
		return 0;
	} else {
		return 1;
	}

	return 1;
}

/*
reset bluetooth:
	HCI Command: Reset (0x0C03)
	HCI Event: Command Complete (0x0E)

bluetooth classic connect
	HCI_Create_Connection	0x0405
BLE connect
	HCI_LE_Create_Connection	0x200D
disconnect
	HCI_Disconnect	0x0406

scan discovery
	HCI_Inquiry (0x0401)			//discovery request pkt
	CI_Extended_Inquiry (0x042D)	//discovery request pkt 
	HCI_Write_Scan_Enable (0x0C1A)	//discovery switch

*/
static void vs_hci_cmd_handle(unsigned char *buff)
{
	uint8_t *pu8 = NULL;
	uint16_t data_len = 0;
	uint64_t utime = 0;
	uint64_t first_time = 0;
	struct timeval time;
	const hci_command_hdr *hdr = (hci_command_hdr *)buff;
	struct vs_bluetooth_dedupkey btdk;
	struct vs_bluetooth_dedupdata *btdd = NULL;
	uint8_t audit_data[1024] = {0};
	struct vs_msg_tl *tl = NULL;
	uint16_t *out_l = NULL;

	memset(&btdk, 0, sizeof(struct vs_bluetooth_dedupkey));
	*(uint64_t *)(&btdk.magic) = VS_BLUETOOTH_MAGIC_DATA;
	//network byte order
	*(uint16_t *)(btdk.opcode) = hdr->opcode;

	if (vs_bluetooth_audit_data_dedup(btdk, &btdd, &utime))
		return;

	if (0 == utime) {
		gettimeofday(&time, NULL);
		utime = time.tv_sec * 1000 + time.tv_usec/1000;
	}

	first_time = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32); 

	tl = (struct vs_msg_tl *)audit_data;
	tl->tag = AUDIT_BLUETOOTH_TAG;
	out_l = (uint16_t *)(tl->len); 
	data_len = sizeof(struct vs_msg_tl);
	
	*(uint64_t *)(&(audit_data[data_len])) = first_time;
	data_len += sizeof(uint64_t);	

	*(uint16_t *)(&(audit_data[data_len])) = hdr->opcode;
	data_len += sizeof(uint16_t);

	if (btdd) {	
		pu8 = (uint8_t *)(&audit_data[data_len]);
		utime = *((uint64_t *)btdd->start_time);
		*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);	
		data_len += sizeof(btdd->start_time);
	
		pu8 = (uint8_t *)(&audit_data[data_len]);
		utime = *((uint64_t *)btdd->end_time);
		*((uint64_t *)pu8) = (((uint64_t) htonl(utime)) << 32) + htonl(utime >> 32);
		data_len += sizeof(btdd->end_time);
	
		pu8 = (uint8_t *)(&audit_data[data_len]);
		*((uint16_t *)pu8) = htons(btdd->times);
		data_len += sizeof(btdd->times);

		vs_bluetooth_audit_dedup_reset(btdd);
	}
	
	*out_l = htons(data_len - sizeof(struct vs_msg_tl));

	if (data_len)
		send_process(AUDIT_CMD, (char *)audit_data, data_len, 0);
}

static void vs_hci_event_handle(unsigned char *buff)
{

} 
                                                           
static void vs_hci_packet_handle(struct mgmt_hdr hdr, unsigned char *buff)   
{                                                                    
    uint8_t event_type = 0;                                          
	uint16_t index = 0;    
	uint16_t opcode = 0;    
                                            
    if (NULL == buff)
        return;
	
	index = ntohs(hdr.index);
	if (index != HCI_DEV_NONE && index >= MAX_INDEX)
		return;

	opcode = ntohs(hdr.opcode);
	switch (opcode) {
	case BTSNOOP_OPCODE_COMMAND_PKT:
		vs_hci_cmd_handle(buff);
		break;
	case BTSNOOP_OPCODE_EVENT_PKT:
		vs_hci_event_handle(buff);
		break;
	default:
		break;		
	}
}

static void vs_hci_read_cb(struct ev_loop *loop, ev_io *watcher, int revents)
{
    int len = 0;
	struct mgmt_hdr hdr;
	struct msghdr msg;
	struct iovec iov[2];
    unsigned char buff[HCI_MAX_EVENT_SIZE] = {0};
   
	iov[0].iov_base = &hdr;
	iov[0].iov_len = MGMT_HDR_SIZE;
	iov[1].iov_base = buff;
	iov[1].iov_len = sizeof(buff);
	
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = iov;
	msg.msg_iovlen = 2;
	msg.msg_control = buff;
	msg.msg_controllen = sizeof(buff);

	len = recvmsg(watcher->fd, &msg, MSG_DONTWAIT);
	if (len < 0) {
		ev_io_stop(hci_loop, &vs_hci_watcher);
        vs_hci_socket_create(); 
		return;
	}

	if (len < MGMT_HDR_SIZE)
		return;

    vs_hci_packet_handle(hdr, buff);
}

/*
 *  bluez-master/monitor/control.c
 *  open_socket()/data_callback()
 *
 */
static int vs_hci_socket_create()                                               
{                                                                               
	struct sockaddr_hci addr;                                                       
                                                                                
	memset(&addr, 0, sizeof(struct sockaddr_hci));                                  
	addr.hci_family = AF_BLUETOOTH;                                               
	/* hci0 */                                                                      
	addr.hci_dev = HCI_DEV_NONE;                                                            
	/* NOTICE hci_channel*/                                              
	//addr.hci_channel = HCI_CHANNEL_USER;                                            
	addr.hci_channel = HCI_CHANNEL_MONITOR; 
                                                                                
    if (vs_hci_sock >= 0) {                                                     
        vs_hci_sock = -1;                                                       
        close(vs_hci_sock);                                                     
    }                                                                           
                                                                                
    vs_hci_sock = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_NONBLOCK, BTPROTO_HCI);  
    if (vs_hci_sock < 0)                                                        
        return VS_HCI_INIT_ERR;                                                 
                                                                                
    if (bind(vs_hci_sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {        
        close(vs_hci_sock);                                                     
        return VS_HCI_INIT_ERR;                                                 
    }                                                                           
                                                                                
    ev_io_init(&vs_hci_watcher, vs_hci_read_cb, vs_hci_sock, EV_READ);          
    ev_io_start(hci_loop, &vs_hci_watcher);                                     
                                                                                
    return VS_HCI_INIT_OK;                                                      
}

int vs_nidps_bluetooth_init(void)  
{                                  
    hci_loop = vs_libev_get_loop();
    if (NULL == hci_loop)          
        return VS_HCI_INIT_ERR;    
                                   
    vs_hci_socket_create();
    
    return VS_HCI_INIT_OK;
}

#endif
